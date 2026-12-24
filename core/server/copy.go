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
	bufp := copyBufPools[level].Get().(*[]byte)
	buf := *bufp
	defer func() { copyBufPools[level].Put(bufp) }()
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
				copyBufPools[level].Put(bufp)
				level++
				bufp = copyBufPools[level].Get().(*[]byte)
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
// which case only LogTraffic runs per chunk (see StreamStatsOptOut).
func copyTwoWayEx(ctx context.Context, id string, serverRw, remoteRw io.ReadWriter, l TrafficLogger, stats *StreamStats) error {
	if serverRw == nil || remoteRw == nil {
		return errors.New("missing copy endpoint")
	}
	if l == nil {
		return copyTwoWay(serverRw, remoteRw)
	}
	if vl, ok := l.(TrafficVerdictLogger); ok {
		return copyTwoWayVerdict(ctx, id, serverRw, remoteRw, vl, stats)
	}
	return copyTwoWayChecked(serverRw, remoteRw, stats, func(tx, rx uint64) error {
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

// copyTwoWayVerdict is copyTwoWayEx for a TrafficVerdictLogger (yue fork):
// TrafficReject ends only this stream (errStreamRejected), TrafficDisconnect
// the connection (errDisconnect). stats may be nil as in copyTwoWayEx.
func copyTwoWayVerdict(ctx context.Context, id string, serverRw, remoteRw io.ReadWriter, l TrafficVerdictLogger, stats *StreamStats) error {
	logTraffic := l.LogStreamTraffic
	if contextual, ok := l.(ContextTrafficVerdictLogger); ok {
		// The first completed copy causes its caller to close both transports.
		// Cancel the other direction's limiter wait at that same boundary,
		// including when only one peer closed and the QUIC connection survives.
		var cancel context.CancelFunc
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		logTraffic = func(id string, tx, rx uint64) TrafficVerdict {
			return contextual.LogStreamTrafficContext(ctx, id, tx, rx)
		}
	}
	return copyTwoWayChecked(serverRw, remoteRw, stats, func(tx, rx uint64) error {
		return streamVerdictError(logTraffic(id, tx, rx))
	})
}

func copyTwoWayChecked(serverRw, remoteRw io.ReadWriter, stats *StreamStats, log func(tx, rx uint64) error) error {
	var check func(tx, rx uint64) error
	if stats == nil {
		// Opting out of stats must not bill late reads either.
		var stopped atomic.Bool
		defer stopped.Store(true)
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
		defer func() {
			mu.Lock()
			stats = nil
			mu.Unlock()
		}()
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
	errChan := make(chan error, 2)
	go func() {
		errChan <- copyBufferCheck(serverRw, remoteRw, func(n uint64) error {
			return check(0, n)
		})
	}()
	go func() {
		errChan <- copyBufferCheck(remoteRw, serverRw, func(n uint64) error {
			return check(n, 0)
		})
	}()
	// Block until one of the two goroutines returns
	return <-errChan
}

// copyTwoWay is the "fast-path" version of copyTwoWayEx that does not log traffic or update stream stats.
// It uses the built-in io.Copy instead of our own copyBufferLog.
func copyTwoWay(serverRw, remoteRw io.ReadWriter) error {
	errChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(serverRw, remoteRw)
		errChan <- err
	}()
	go func() {
		_, err := io.Copy(remoteRw, serverRw)
		errChan <- err
	}()
	// Block until one of the two goroutines returns
	return <-errChan
}
