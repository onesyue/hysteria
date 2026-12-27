package server

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

var errDisconnect = errors.New("traffic logger requested disconnect")

// errStreamRejected ends one TCP stream at a TrafficVerdictLogger's
// TrafficReject. Unlike errDisconnect it never closes the QUIC connection.
var errStreamRejected = errors.New("traffic logger rejected stream")

const (
	copyBufMinShift = 12 // 4 KiB
	copyBufLevels   = 5  // 4, 8, 16, 32, 64 KiB
	copyGrowReads   = 1
)

// Most proxy streams are idle or interactive. Start them at 4 KiB and grow
// immediately on full reads; bulk streams reach 64 KiB in four reads.
var copyBufPools = [copyBufLevels]sync.Pool{
	{New: func() any { b := make([]byte, 1<<copyBufMinShift); return &b }},
	{New: func() any { b := make([]byte, 2<<copyBufMinShift); return &b }},
	{New: func() any { b := make([]byte, 4<<copyBufMinShift); return &b }},
	{New: func() any { b := make([]byte, 8<<copyBufMinShift); return &b }},
	{New: func() any { b := make([]byte, 16<<copyBufMinShift); return &b }},
}

func copyBufferLog(dst io.Writer, src io.Reader, log func(n uint64) bool) error {
	if log == nil {
		return errors.New("missing traffic logger")
	}
	return copyBufferCheck(dst, src, func(n uint64) error {
		if !log(n) {
			// Log returns false, which means that the client should be disconnected
			return errDisconnect
		}
		return nil
	})
}

// copyBufferCheck is copyBufferLog with a three-way check: a non-nil error
// from check ends the copy with that error before the chunk is written.
func copyBufferCheck(dst io.Writer, src io.Reader, check func(n uint64) error) error {
	if dst == nil || src == nil || check == nil {
		return errors.New("missing copy endpoint or check")
	}
	level := 0
	bufp := borrowCopyBuf(level)
	buf := *bufp
	defer func() { returnCopyBuf(level, bufp) }()
	fullReads := 0

	for {
		nr, er := src.Read(buf)
		if nr < 0 || nr > len(buf) {
			return errors.New("invalid read count")
		}
		if nr > 0 {
			if err := check(uint64(nr)); err != nil {
				return err
			}
			nw, ew := dst.Write(buf[0:nr])
			if ew != nil {
				return ew
			}
			if nw != nr {
				return io.ErrShortWrite
			}

			if nr == len(buf) {
				fullReads++
			} else {
				fullReads = 0
			}
			if fullReads >= copyGrowReads && level+1 < len(copyBufPools) {
				returnCopyBuf(level, bufp)
				level++
				bufp = borrowCopyBuf(level)
				buf = *bufp
				fullReads = 0
			}
		}
		if er != nil {
			if er == io.EOF {
				// EOF should not be considered as an error
				return nil
			}
			return er
		}
	}
}

// copyTwoWayEx proxies with per-chunk traffic logging. stats may be nil, in
// which case only LogTraffic runs per chunk (see StreamStatsOptOut). An
// optional single closeRemote callback (handleTCPStream's sync.OnceFunc target
// closer) tears down the outbound target at most once when upstream exits first.
func copyTwoWayEx(ctx context.Context, id string, serverRw, remoteRw io.ReadWriter, l TrafficLogger, stats *StreamStats, closeRemote ...func()) error {
	var closeFn func()
	if len(closeRemote) > 0 {
		closeFn = closeRemote[0]
	}
	if serverRw == nil || remoteRw == nil {
		return errors.New("missing copy endpoint")
	}
	if l == nil {
		return copyTwoWayWithClose(serverRw, remoteRw, closeFn)
	}
	if vl, ok := l.(TrafficVerdictLogger); ok {
		return copyTwoWayVerdictWithClose(ctx, id, serverRw, remoteRw, vl, stats, closeFn)
	}
	return copyTwoWayCheckedOnExit(serverRw, remoteRw, stats, nil, closeFn, func(tx, rx uint64) error {
		if !l.LogTraffic(id, tx, rx) {
			return errDisconnect
		}
		return nil
	})
}

// streamVerdictError maps a TrafficVerdict to the copy loop's result.
func streamVerdictError(v TrafficVerdict) error {
	switch v {
	case TrafficAccept:
		return nil
	case TrafficReject:
		return errStreamRejected
	default:
		return errDisconnect
	}
}

var copyInterruptDeadline = time.Unix(1, 0)

// copyBufBorrowHook is an optional nil-in-production observer used by unit tests
// to verify adaptive copy buffer borrowing and return before copyTwoWayEx exits.
var copyBufBorrowHook atomic.Pointer[func(level, delta int)]

func borrowCopyBuf(level int) *[]byte {
	if h := copyBufBorrowHook.Load(); h != nil {
		(*h)(level, 1)
	}
	return copyBufPools[level].Get().(*[]byte)
}

func returnCopyBuf(level int, bufp *[]byte) {
	copyBufPools[level].Put(bufp)
	if h := copyBufBorrowHook.Load(); h != nil {
		(*h)(level, -1)
	}
}

// interruptDownstream unblocks the inline downstream copy (src=remoteRw ->
// dst=serverRw) after the child upstream goroutine has finished first.
//
// Target outbound connections (src) are torn down via Close (using the owner's
// sync.OnceFunc closeSrc when supplied by handleTCPStream so Close runs at most
// once, matching Outbound.TCP / mock net.Conn contracts where Read unblocks on
// Close rather than SetReadDeadline). The QUIC server stream (dst) is woken via
// SetWriteDeadline first because quic.SendStream.Close must not run
// concurrently with SendStream.Write; handleTCPStream closes dst after the
// inline Write has returned.
func interruptDownstream(dst io.Writer, src io.Reader, closeSrc func()) {
	if closeSrc != nil {
		closeSrc()
	} else if c, ok := src.(io.Closer); ok {
		_ = c.Close()
	} else if rd, ok := src.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = rd.SetReadDeadline(copyInterruptDeadline)
	} else if d, ok := src.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(copyInterruptDeadline)
	}

	if wd, ok := dst.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if wd.SetWriteDeadline(copyInterruptDeadline) != nil {
			if c, ok := dst.(io.Closer); ok {
				_ = c.Close()
			}
		}
	} else if d, ok := dst.(interface{ SetDeadline(time.Time) error }); ok {
		if d.SetDeadline(copyInterruptDeadline) != nil {
			if c, ok := dst.(io.Closer); ok {
				_ = c.Close()
			}
		}
	} else if c, ok := dst.(io.Closer); ok {
		_ = c.Close()
	}
}

// interruptUpstream unblocks the child upstream copy (src=serverRw ->
// dst=remoteRw) after the inline downstream copy has finished first.
//
// Target outbound connections (dst) are torn down via Close (using the owner's
// sync.OnceFunc closeDst when supplied by handleTCPStream so Close runs at most
// once without calling SetWriteDeadline/SetDeadline on target net.Conn). The
// QUIC server stream (src) is woken via SetReadDeadline first so blocked Reads
// exit immediately while handleTCPStream owns final stream.Close teardown.
func interruptUpstream(dst io.Writer, src io.Reader, closeDst func()) {
	if closeDst != nil {
		closeDst()
	} else if c, ok := dst.(io.Closer); ok {
		_ = c.Close()
	} else if wd, ok := dst.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(copyInterruptDeadline)
	} else if d, ok := dst.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(copyInterruptDeadline)
	}

	if rd, ok := src.(interface{ SetReadDeadline(time.Time) error }); ok {
		if rd.SetReadDeadline(copyInterruptDeadline) != nil {
			if c, ok := src.(io.Closer); ok {
				_ = c.Close()
			}
		}
	} else if d, ok := src.(interface{ SetDeadline(time.Time) error }); ok {
		if d.SetDeadline(copyInterruptDeadline) != nil {
			if c, ok := src.(io.Closer); ok {
				_ = c.Close()
			}
		}
	} else if c, ok := src.(io.Closer); ok {
		_ = c.Close()
	}
}

// copyTwoWayVerdict is copyTwoWayEx for a TrafficVerdictLogger (yue fork):
// TrafficReject ends only this stream (errStreamRejected), TrafficDisconnect
// the connection (errDisconnect). stats may be nil as in copyTwoWayEx.
func copyTwoWayVerdict(ctx context.Context, id string, serverRw, remoteRw io.ReadWriter, l TrafficVerdictLogger, stats *StreamStats) error {
	return copyTwoWayVerdictWithClose(ctx, id, serverRw, remoteRw, l, stats, nil)
}

func copyTwoWayVerdictWithClose(ctx context.Context, id string, serverRw, remoteRw io.ReadWriter, l TrafficVerdictLogger, stats *StreamStats, closeRemote func()) error {
	logTraffic := l.LogStreamTraffic
	var cancel context.CancelFunc
	if contextual, ok := l.(ContextTrafficVerdictLogger); ok {
		// The first completed copy causes its caller to close both transports.
		// Cancel the other direction's limiter wait at that same boundary,
		// including when only one peer closed and the QUIC connection survives.
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		logTraffic = func(id string, tx, rx uint64) TrafficVerdict {
			return contextual.LogStreamTrafficContext(ctx, id, tx, rx)
		}
	}
	return copyTwoWayCheckedOnExit(serverRw, remoteRw, stats, cancel, closeRemote, func(tx, rx uint64) error {
		return streamVerdictError(logTraffic(id, tx, rx))
	})
}

func copyTwoWayChecked(serverRw, remoteRw io.ReadWriter, stats *StreamStats, log func(tx, rx uint64) error) error {
	return copyTwoWayCheckedOnExit(serverRw, remoteRw, stats, nil, nil, log)
}

func copyTwoWayCheckedOnExit(serverRw, remoteRw io.ReadWriter, stats *StreamStats, onFirstExit, closeRemote func(), log func(tx, rx uint64) error) error {
	var (
		check      func(tx, rx uint64) error
		freezeOnce sync.Once
		freeze     func()
	)
	if stats == nil {
		// Opting out of stats must not bill late reads either.
		var stopped atomic.Bool
		freeze = func() {
			freezeOnce.Do(func() {
				stopped.Store(true)
				if onFirstExit != nil {
					onFirstExit()
				}
			})
		}
		check = func(tx, rx uint64) error {
			if stopped.Load() {
				return io.ErrClosedPipe
			}
			return log(tx, rx)
		}
	} else {
		// The caller closes the transports after the first result, so the
		// other Read may return after UntraceStream. Freeze the counters
		// before returning, without waiting on I/O or a blocking logger.
		var mu sync.Mutex
		freeze = func() {
			freezeOnce.Do(func() {
				mu.Lock()
				stats = nil
				mu.Unlock()
				if onFirstExit != nil {
					onFirstExit()
				}
			})
		}
		check = func(tx, rx uint64) error {
			mu.Lock()
			if stats == nil {
				mu.Unlock()
				return io.ErrClosedPipe
			}
			stats.LastActiveTime.Store(time.Now())
			if tx != 0 {
				stats.Tx.Add(tx)
			} else {
				stats.Rx.Add(rx)
			}
			mu.Unlock()
			return log(tx, rx)
		}
	}
	defer freeze()

	// Run downstream inline on the caller goroutine and spawn only one child
	// goroutine for upstream, cutting per-stream active goroutines from 3 to 2.
	var (
		firstExit atomic.Bool
		upErr     error
		upDone    = make(chan struct{})
	)
	go func() {
		defer close(upDone)
		upErr = copyBufferCheck(remoteRw, serverRw, func(n uint64) error {
			return check(n, 0)
		})
		if firstExit.CompareAndSwap(false, true) {
			freeze()
			interruptDownstream(serverRw, remoteRw, closeRemote)
		}
	}()
	downErr := copyBufferCheck(serverRw, remoteRw, func(n uint64) error {
		return check(0, n)
	})
	downFirst := firstExit.CompareAndSwap(false, true)
	if downFirst {
		freeze()
		interruptUpstream(remoteRw, serverRw, closeRemote)
	}
	<-upDone
	if downErr == errDisconnect || upErr == errDisconnect {
		return errDisconnect
	}
	if downFirst {
		return downErr
	}
	return upErr
}

// copyTwoWay is the "fast-path" version of copyTwoWayEx that does not log traffic or update stream stats.
// It uses the built-in io.Copy instead of our own copyBufferLog.
func copyTwoWay(serverRw, remoteRw io.ReadWriter) error {
	return copyTwoWayWithClose(serverRw, remoteRw, nil)
}

func copyTwoWayWithClose(serverRw, remoteRw io.ReadWriter, closeRemote func()) error {
	var (
		firstExit atomic.Bool
		upErr     error
		upDone    = make(chan struct{})
	)
	go func() {
		defer close(upDone)
		_, upErr = io.Copy(remoteRw, serverRw)
		if firstExit.CompareAndSwap(false, true) {
			interruptDownstream(serverRw, remoteRw, closeRemote)
		}
	}()
	_, downErr := io.Copy(serverRw, remoteRw)
	downFirst := firstExit.CompareAndSwap(false, true)
	if downFirst {
		interruptUpstream(remoteRw, serverRw, closeRemote)
	}
	<-upDone
	if downFirst {
		return downErr
	}
	return upErr
}
