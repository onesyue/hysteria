package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"github.com/apernet/hysteria/core/v2/internal/frag"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

// barrierEndpoint blocks inside Read until release is closed, letting a test
// observe the exact live goroutine count while both copy directions are active.
type barrierEndpoint struct {
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
	closed  atomic.Bool
}

func (e *barrierEndpoint) Read([]byte) (int, error) {
	e.once.Do(func() { close(e.entered) })
	<-e.release
	return 0, io.EOF
}

func (e *barrierEndpoint) Write(p []byte) (int, error) {
	if e.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func (e *barrierEndpoint) Close() error {
	e.closed.Store(true)
	return nil
}

func TestCopyTwoWayHalvesPerStreamGoroutineSpawns(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	const streams = 32
	for _, tc := range []struct {
		name   string
		logger TrafficLogger
		stats  bool
	}{
		{name: "logged_optout", logger: &meterLogger{optOut: true}, stats: false},
		{name: "logged_with_stats", logger: &meterLogger{optOut: false}, stats: true},
		{name: "verdict_context", logger: &sentVerdictLogger{}, stats: false},
		{name: "fast_path_nil_logger", logger: nil, stats: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.GC()
			time.Sleep(10 * time.Millisecond)
			baseGoroutines := runtime.NumGoroutine()

			release := make(chan struct{})
			var handlersWG sync.WaitGroup
			serverReads := make([]*barrierEndpoint, streams)
			remoteReads := make([]*barrierEndpoint, streams)

			for i := range streams {
				srv := &barrierEndpoint{entered: make(chan struct{}), release: release}
				rem := &barrierEndpoint{entered: make(chan struct{}), release: release}
				serverReads[i] = srv
				remoteReads[i] = rem

				var st *StreamStats
				if tc.stats {
					st = &StreamStats{}
				}
				// Simulate the 1 handler goroutine per proxied TCP stream (handleTCPRequest).
				handlersWG.Add(1)
				go func() {
					defer handlersWG.Done()
					_ = copyTwoWayEx(context.Background(), "u", srv, rem, tc.logger, st)
				}()
			}

			// Wait until BOTH directions of all 32 streams are actively executing Read.
			for i := range streams {
				select {
				case <-serverReads[i].entered:
				case <-time.After(2 * time.Second):
					t.Fatalf("stream %d upstream read never started", i)
				}
				select {
				case <-remoteReads[i].entered:
				case <-time.After(2 * time.Second):
					t.Fatalf("stream %d downstream read never started", i)
				}
			}

			// 1 handler goroutine + 1 child goroutine = 2 active goroutines per stream
			// (64 total for 32 streams), down from 3 per stream (96 total).
			activeDelta := runtime.NumGoroutine() - baseGoroutines
			close(release)
			handlersWG.Wait()

			// Allow a small margin (+4) for runtime background goroutines, while
			// strictly failing if 3 goroutines/stream (96) were spawned.
			if activeDelta < 2*streams-2 || activeDelta > 2*streams+6 {
				t.Fatalf("active goroutine delta for %d streams = %d, want ~%d (2 per stream, never %d)",
					streams, activeDelta, 2*streams, 3*streams)
			}
		})
	}
}

type closerPipeEndpoint struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (c *closerPipeEndpoint) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *closerPipeEndpoint) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *closerPipeEndpoint) Close() error {
	_ = c.r.Close()
	return c.w.Close()
}

func TestCopyTwoWayFirstExitPropagationAndNoDeadlineFallback(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	boom := errors.New("upstream fatal read")
	t.Run("upstream_error_unblocks_inline_downstream", func(t *testing.T) {
		serverSide, serverPeer := net.Pipe()
		remoteSide, remotePeer := net.Pipe()
		defer func() {
			_ = serverSide.Close()
			_ = serverPeer.Close()
			_ = remoteSide.Close()
			_ = remotePeer.Close()
		}()

		errReadServer := &errAfterPayloadConn{Conn: serverSide, err: boom}
		logger := &meterLogger{optOut: false}
		stats := &StreamStats{}
		done := make(chan error, 1)
		go func() {
			done <- copyTwoWayEx(context.Background(), "u", errReadServer, remoteSide, logger, stats)
		}()

		// Trigger upstream read -> write -> next read returns boom, while
		// downstream (remoteSide.Read) remains blocked on remotePeer.
		go func() { _, _ = serverPeer.Write([]byte("ping")) }()
		buf := make([]byte, 4)
		_, err := io.ReadFull(remotePeer, buf)
		require.NoError(t, err)
		require.Equal(t, "ping", string(buf))

		select {
		case gotErr := <-done:
			require.ErrorIs(t, gotErr, boom)
		case <-time.After(2 * time.Second):
			t.Fatal("upstream error did not unblock inline downstream copy")
		}
		require.Equal(t, uint64(4), stats.Tx.Load())
		require.Zero(t, stats.Rx.Load())
	})

	t.Run("downstream_error_wins_and_freezes_stats", func(t *testing.T) {
		serverSide, serverPeer := net.Pipe()
		remoteSide, remotePeer := net.Pipe()
		defer func() {
			_ = serverSide.Close()
			_ = serverPeer.Close()
			_ = remoteSide.Close()
			_ = remotePeer.Close()
		}()

		downBoom := errors.New("downstream fatal read")
		errReadRemote := &errAfterPayloadConn{Conn: remoteSide, err: downBoom}
		logger := &meterLogger{optOut: false}
		stats := &StreamStats{}
		done := make(chan error, 1)
		go func() {
			done <- copyTwoWayEx(context.Background(), "u", serverSide, errReadRemote, logger, stats)
		}()

		go func() { _, _ = remotePeer.Write([]byte("pong")) }()
		buf := make([]byte, 4)
		_, err := io.ReadFull(serverPeer, buf)
		require.NoError(t, err)
		require.Equal(t, "pong", string(buf))

		select {
		case gotErr := <-done:
			require.ErrorIs(t, gotErr, downBoom)
		case <-time.After(2 * time.Second):
			t.Fatal("downstream error did not return immediately")
		}
		_ = serverSide.Close()
		_ = remoteSide.Close()
		require.Equal(t, uint64(4), stats.Rx.Load())
		require.Zero(t, stats.Tx.Load())
	})

	t.Run("closer_fallback_without_deadline_methods", func(t *testing.T) {
		sr1, sw1 := io.Pipe()
		sr2, sw2 := io.Pipe()
		rr1, rw1 := io.Pipe()
		rr2, rw2 := io.Pipe()
		serverEP := &closerPipeEndpoint{r: sr1, w: sw2}
		clientPeer := &closerPipeEndpoint{r: sr2, w: sw1}
		remoteEP := &closerPipeEndpoint{r: rr1, w: rw2}
		targetPeer := &closerPipeEndpoint{r: rr2, w: rw1}
		defer func() {
			_ = clientPeer.Close()
			_ = targetPeer.Close()
			_ = serverEP.Close()
			_ = remoteEP.Close()
		}()

		done := make(chan error, 1)
		go func() {
			done <- copyTwoWayEx(context.Background(), "u", serverEP, remoteEP, &meterLogger{optOut: true}, nil)
		}()
		// Close upstream client writer -> upstream hits EOF while downstream pipe
		// has no SetReadDeadline method and must wake via io.Closer fallback.
		_ = sw1.Close()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("non-deadline io.Closer fallback hung on upstream EOF")
		}
	})

	t.Run("handle_tcp_stream_closes_target_once_without_target_deadline", func(t *testing.T) {
		for _, logged := range []bool{false, true} {
			target := &strictCloseOnlyTargetConn{closed: make(chan struct{})}
			cfg := &Config{Outbound: &staticTCPOutbound{conn: target}}
			if logged {
				cfg.TrafficLogger = &meterLogger{optOut: true}
			}
			wire := append(encodeTCPRequestBody("strict-target:443"), []byte("hello")...)
			stream := &memTCPStream{ctx: context.Background()}
			stream.reset(wire)

			done := make(chan struct{})
			go func() {
				defer close(done)
				(&h3sHandler{config: cfg}).handleTCPStream(context.Background(), stream, "user")
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("logged=%v: handleTCPStream hung when upstream EOF finished first", logged)
			}
			require.False(t, target.deadlineCalled.Load(), "logged=%v: SetReadDeadline/SetDeadline must not be called on outbound target net.Conn", logged)
			require.Equal(t, int32(1), target.closes.Load(), "logged=%v: outbound target Close must run exactly once", logged)
			require.Equal(t, "hello", target.written.String())
		}
	})
}

type strictCloseOnlyTargetConn struct {
	written        bytes.Buffer
	closed         chan struct{}
	closeOnce      sync.Once
	closes         atomic.Int32
	deadlineCalled atomic.Bool
}

func (c *strictCloseOnlyTargetConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *strictCloseOnlyTargetConn) Write(p []byte) (int, error) {
	return c.written.Write(p)
}

func (c *strictCloseOnlyTargetConn) Close() error {
	c.closes.Add(1)
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *strictCloseOnlyTargetConn) LocalAddr() net.Addr  { return nil }
func (c *strictCloseOnlyTargetConn) RemoteAddr() net.Addr { return nil }
func (c *strictCloseOnlyTargetConn) SetDeadline(time.Time) error {
	c.deadlineCalled.Store(true)
	return errors.New("unexpected SetDeadline on target")
}

func (c *strictCloseOnlyTargetConn) SetReadDeadline(time.Time) error {
	c.deadlineCalled.Store(true)
	return errors.New("unexpected SetReadDeadline on target")
}

func (c *strictCloseOnlyTargetConn) SetWriteDeadline(time.Time) error {
	c.deadlineCalled.Store(true)
	return errors.New("unexpected SetWriteDeadline on target")
}

type errAfterPayloadConn struct {
	net.Conn
	readOnce atomic.Bool
	err      error
}

func (c *errAfterPayloadConn) Read(p []byte) (int, error) {
	if !c.readOnce.CompareAndSwap(false, true) {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func BenchmarkCopyTwoWayChecked(b *testing.B) {
	payload := bytes.Repeat([]byte("X"), 64<<10)
	for _, tc := range []struct {
		name   string
		logger TrafficLogger
		stats  bool
	}{
		{name: "OptOut", logger: &meterLogger{optOut: true}, stats: false},
		{name: "WithStats", logger: &meterLogger{optOut: false}, stats: true},
		{name: "FastNilLogger", logger: nil, stats: false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var st *StreamStats
				if tc.stats {
					st = &StreamStats{}
				}
				srv := copyEndpoint{Reader: bytes.NewReader(nil), Writer: io.Discard}
				rem := copyEndpoint{Reader: bytes.NewReader(payload), Writer: io.Discard}
				if err := copyTwoWayEx(context.Background(), "bench", srv, rem, tc.logger, st); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestUDPReceiveLoopZeroIdleBufferRetentionAndImmediateClose(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var inFlightBorrows atomic.Int64
	var totalBorrows atomic.Int64
	hook := func(delta int) {
		inFlightBorrows.Add(int64(delta))
		if delta > 0 {
			totalBorrows.Add(1)
		}
	}
	udpBufBorrowHook.Store(&hook)
	t.Cleanup(func() { udpBufBorrowHook.Store(nil) })

	// Create a real UDP echo/sender peer so sessions open real *net.UDPConn
	// sockets implementing syscall.Conn via defaultOutbound. Keep each burst wave
	// well below macOS lo0 net.inet.ip.intr_queue_maxlen (50 packets) so loaded
	// test runners never drop a loopback UDP datagram in the kernel queue.
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = peer.Close() }()
	_ = peer.SetReadBuffer(1 << 20)
	_ = peer.SetWriteBuffer(1 << 20)
	peerAddr := peer.LocalAddr().String()

	const numSessions = 16
	capture := &concurrentQUICDatagramCapture{maxDatagram: 1200}
	logger := &meterLogger{optOut: true}
	udpIO := &udpIOImpl{
		Conn:          capture,
		AuthID:        "u-idle-zero",
		TrafficLogger: logger,
		Outbound:      &defaultOutbound{},
		RequestInfo:   &RequestInfo{AuthID: "u-idle-zero"},
	}
	sm := newUDPSessionManager(udpIO, &idleTestEvents{}, time.Minute, numSessions)
	defer sm.cleanup(false)

	// Drain all numSessions client-to-peer packets on peer and record each
	// session's local UDP socket address.
	sessionAddrs := make([]*net.UDPAddr, 0, numSessions)
	peerReadDone := make(chan struct{})
	go func() {
		defer close(peerReadDone)
		buf := make([]byte, 64)
		for range numSessions {
			_, addr, rerr := peer.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			sessionAddrs = append(sessionAddrs, addr)
		}
	}()

	for s := uint32(1); s <= numSessions; s++ {
		var initPayload [4]byte
		binary.BigEndian.PutUint32(initPayload[:], s)
		sm.feed(&protocol.UDPMessage{
			SessionID: s,
			FragCount: 1,
			Addr:      peerAddr,
			Data:      initPayload[:],
		})
	}
	<-peerReadDone
	require.Len(t, sessionAddrs, numSessions)

	// Give all receiveLoop goroutines a brief moment to enter rawConn.Read.
	time.Sleep(25 * time.Millisecond)

	// 1. Before any downstream packet arrives, newly opened idle sessions must
	// neither hold nor warm a single 64 KiB pooled buffer!
	require.Zero(t, inFlightBorrows.Load(), "idle UDP sessions retained pooled buffers before downstream traffic")
	require.Zero(t, totalBorrows.Load(), "idle UDP sessions warmed 64 KiB buffers before any downstream datagram arrived")

	// 2. Send downstream packets in two waves (400 B single-frame, then 2400 B
	// fragmented) so loopback lo0 queue depth never exceeds 16 packets, and
	// verify all pooled buffers are returned once sessions return to idle.
	smallPkt := bytes.Repeat([]byte("S"), 400)
	var wantRxBytes uint64
	for _, dst := range sessionAddrs {
		_, werr := peer.WriteToUDP(smallPkt, dst)
		require.NoError(t, werr)
		wantRxBytes += uint64(len(smallPkt))
	}
	waitFor(t, "wave 1 downstream packets delivered", 5*time.Second, func() bool {
		return logger.rx.Load() == wantRxBytes
	})

	largePkt := bytes.Repeat([]byte("L"), 2400)
	for _, dst := range sessionAddrs {
		_, werr := peer.WriteToUDP(largePkt, dst)
		require.NoError(t, werr)
		wantRxBytes += uint64(len(largePkt))
	}
	waitFor(t, "wave 2 fragmented downstream packets delivered", 5*time.Second, func() bool {
		return logger.rx.Load() == wantRxBytes
	})
	waitFor(t, "zero in-flight pooled buffers while sessions return to idle", 2*time.Second, func() bool {
		return inFlightBorrows.Load() == 0
	})
	require.Positive(t, totalBorrows.Load(), "expected pooled buffers to be borrowed during active downstream reads")

	// Sample weak pointers to any buffers currently cached inside udpMsgBufPool,
	// put them back, and run two GC cycles while all 48 sessions remain open and
	// parked in rawConn.Read: no live receiveLoop stack may retain a buffer!
	var weakRefs []weak.Pointer[[protocol.MaxUDPSize]byte]
	var drained []*[protocol.MaxUDPSize]byte
	for range 16 {
		b := udpMsgBufPool.Get().(*[protocol.MaxUDPSize]byte)
		weakRefs = append(weakRefs, weak.Make(b))
		drained = append(drained, b)
	}
	for _, b := range drained {
		udpMsgBufPool.Put(b)
	}
	drained = nil
	runtime.GC()
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	retained := 0
	for _, wp := range weakRefs {
		if wp.Value() != nil {
			retained++
		}
	}
	require.Zero(t, retained, "GC failed to reclaim %d pooled 64 KiB buffers while %d UDP sessions were idle", retained, sm.Count())
	require.Equal(t, numSessions, sm.Count())

	// Verify reassembled wire payloads and source addresses match peerAddr.
	capture.mu.Lock()
	frames := append([][]byte(nil), capture.frames...)
	capture.mu.Unlock()
	defraggers := make(map[uint32]*frag.Defragger, numSessions)
	counts := make(map[uint32]int, numSessions)
	for _, raw := range frames {
		parsed, perr := protocol.ParseUDPMessage(raw)
		require.NoError(t, perr)
		d := defraggers[parsed.SessionID]
		if d == nil {
			d = &frag.Defragger{}
			defraggers[parsed.SessionID] = d
		}
		if full := d.Feed(parsed); full != nil {
			require.Equal(t, peerAddr, full.Addr)
			counts[full.SessionID]++
		}
	}
	require.Len(t, counts, numSessions)
	for s := uint32(1); s <= numSessions; s++ {
		require.Equal(t, 2, counts[s])
	}

	// 3. Closing all sockets while receiveLoop is parked in RawConn.Read must
	// wake and terminate every session worker immediately without deadlock.
	closeStart := time.Now()
	done := make(chan struct{})
	go func() {
		sm.cleanup(false)
		sm.workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Conn.Close() deadlocked while receiveLoop was parked in RawConn.Read")
	}
	require.Less(t, time.Since(closeStart), time.Second)
	require.Zero(t, sm.Count())
	require.Zero(t, inFlightBorrows.Load())
}

func TestUDPReceiveLoopFallbackForNonSyscallConn(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var inFlightBorrows atomic.Int64
	hook := func(delta int) { inFlightBorrows.Add(int64(delta)) }
	udpBufBorrowHook.Store(&hook)
	t.Cleanup(func() { udpBufBorrowHook.Store(nil) })

	conn := &scriptedDownstreamUDPConn{
		addr:    "198.51.100.77:5353",
		packets: make(chan []byte, 2),
		closed:  make(chan struct{}),
	}
	ob := &pooledUDPTestOutbound{conns: map[string]*scriptedDownstreamUDPConn{conn.addr: conn}}
	capture := &concurrentQUICDatagramCapture{maxDatagram: 1200}
	logger := &meterLogger{optOut: true}
	udpIO := &udpIOImpl{
		Conn:          capture,
		AuthID:        "u-fallback",
		TrafficLogger: logger,
		Outbound:      ob,
		RequestInfo:   &RequestInfo{AuthID: "u-fallback"},
	}
	sm := newUDPSessionManager(udpIO, &idleTestEvents{}, time.Minute, 4)
	defer sm.cleanup(false)

	sm.feed(&protocol.UDPMessage{SessionID: 1, FragCount: 1, Addr: conn.addr, Data: []byte("q")})
	conn.packets <- []byte("fallback-reply")
	waitFor(t, "fallback reply metered", 2*time.Second, func() bool {
		return logger.rx.Load() == uint64(len("fallback-reply"))
	})
	sm.cleanup(false)
	sm.workers.Wait()
	require.Zero(t, inFlightBorrows.Load(), "fallback receiveLoop leaked pooled buffer after Close")
}

// blocking32KServerStream feeds 4+8+16 KiB so copyBufferCheck grows to the
// 32 KiB pool (level 3), then blocks inside the 4th Read until SetReadDeadline
// interrupts it.
type blocking32KServerStream struct {
	prefix        bytes.Reader
	blockedOn32K  chan struct{}
	deadlineWoke  chan struct{}
	blockOnce     sync.Once
	wokeOnce      sync.Once
	upReadExited  atomic.Bool
	deadlineCalls atomic.Int32
}

func newBlocking32KServerStream() *blocking32KServerStream {
	// 4 KiB (level 0) + 8 KiB (level 1) + 16 KiB (level 2) = 28 KiB -> grows to 32 KiB (level 3).
	return &blocking32KServerStream{
		prefix:       *bytes.NewReader(bytes.Repeat([]byte("U"), (4+8+16)<<10)),
		blockedOn32K: make(chan struct{}),
		deadlineWoke: make(chan struct{}),
	}
}

func (s *blocking32KServerStream) Read(p []byte) (int, error) {
	if s.prefix.Len() > 0 {
		return s.prefix.Read(p)
	}
	if len(p) != 32<<10 {
		return 0, errors.New("expected 32 KiB copy buffer on 4th read")
	}
	s.blockOnce.Do(func() { close(s.blockedOn32K) })
	<-s.deadlineWoke
	// Pause briefly after deadline wake so an unjoined copyTwoWayEx return
	// would deterministically observe upReadExited == false and inFlight32K == 1.
	time.Sleep(15 * time.Millisecond)
	s.upReadExited.Store(true)
	return 0, os.ErrDeadlineExceeded
}

func (s *blocking32KServerStream) Write(p []byte) (int, error) {
	return len(p), nil
}

func (s *blocking32KServerStream) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		s.deadlineCalls.Add(1)
		s.wokeOnce.Do(func() { close(s.deadlineWoke) })
	}
	return nil
}

type gatedEOFRemote struct {
	allowEOF <-chan struct{}
	written  atomic.Uint64
	closes   atomic.Int32
}

func (r *gatedEOFRemote) Read([]byte) (int, error) {
	<-r.allowEOF
	return 0, io.EOF
}

func (r *gatedEOFRemote) Write(p []byte) (int, error) {
	r.written.Add(uint64(len(p)))
	return len(p), nil
}

func (r *gatedEOFRemote) Close() error {
	r.closes.Add(1)
	return nil
}

func TestCopyTwoWayDownstreamEOFUnblocksUpstreamAndReturns32KiBBuffer(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	t.Run("joins_upDone_and_returns_32kib_buffer_before_return", func(t *testing.T) {
		var inFlightAll atomic.Int64
		var inFlight32K atomic.Int64
		var saw32KBorrow atomic.Bool
		hook := func(level, delta int) {
			inFlightAll.Add(int64(delta))
			if level == 3 { // 32 KiB pool
				if delta > 0 {
					saw32KBorrow.Store(true)
				}
				inFlight32K.Add(int64(delta))
			}
		}
		copyBufBorrowHook.Store(&hook)
		t.Cleanup(func() { copyBufBorrowHook.Store(nil) })

		srv := newBlocking32KServerStream()
		allowEOF := make(chan struct{})
		rem := &gatedEOFRemote{allowEOF: allowEOF}
		var closeTargetCalls atomic.Int32
		closeRemote := sync.OnceFunc(func() {
			closeTargetCalls.Add(1)
			_ = rem.Close()
		})

		done := make(chan error, 1)
		go func() {
			done <- copyTwoWayEx(context.Background(), "u-32k", srv, rem, &meterLogger{optOut: true}, nil, closeRemote)
		}()

		select {
		case <-srv.blockedOn32K:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream never reached blocked 32 KiB Read")
		}
		require.True(t, saw32KBorrow.Load(), "upstream must hold a 32 KiB copyBufPools[3] buffer")
		require.Equal(t, int64(1), inFlight32K.Load(), "32 KiB buffer must be in flight while serverRw.Read is blocked")
		require.Equal(t, uint64((4+8+16)<<10), rem.written.Load())

		// Trigger downstream io.EOF while serverRw.Read is blocked with its 32 KiB buffer.
		close(allowEOF)

		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("downstream EOF did not unblock blocked upstream serverRw.Read")
		}

		// At the exact instant copyTwoWayEx returns, upDone MUST have exited
		// and returned every pooled buffer (including the 32 KiB buffer).
		require.True(t, srv.upReadExited.Load(), "copyTwoWayEx returned while upstream Read was still running")
		require.Positive(t, srv.deadlineCalls.Load(), "interruptUpstream did not set read deadline on serverRw")
		require.Equal(t, int32(1), closeTargetCalls.Load())
		require.Equal(t, int32(1), rem.closes.Load())
		require.Zero(t, inFlight32K.Load(), "32 KiB copyBufPools[3] buffer leaked past copyTwoWayEx return")
		require.Zero(t, inFlightAll.Load(), "pooled copy buffer leaked past copyTwoWayEx return")
	})

	t.Run("preserves_concurrent_upstream_disconnect_when_downstream_eof_wins_first_exit", func(t *testing.T) {
		upChecked := make(chan struct{})
		releaseUpReturn := make(chan struct{})
		logger := &concurrentDisconnectLogger{
			upChecked:       upChecked,
			releaseUpReturn: releaseUpReturn,
		}
		srv := copyEndpoint{Reader: bytes.NewReader([]byte("trigger-disconnect")), Writer: io.Discard}
		rem := &gatedEOFRemote{allowEOF: upChecked}

		done := make(chan error, 1)
		go func() {
			done <- copyTwoWayEx(context.Background(), "u-disc", srv, rem, logger, nil, func() {
				// Downstream EOF won firstExit and invoked closeRemote; now let
				// upstream finish returning errDisconnect from LogTraffic.
				close(releaseUpReturn)
			})
		}()

		select {
		case err := <-done:
			require.ErrorIs(t, err, errDisconnect, "concurrent upstream errDisconnect must not be dropped when downstream EOF exits first")
		case <-time.After(2 * time.Second):
			t.Fatal("copyTwoWayEx hung preserving concurrent errDisconnect")
		}
	})
}

type concurrentDisconnectLogger struct {
	upChecked       chan struct{}
	releaseUpReturn chan struct{}
	once            sync.Once
}

func (l *concurrentDisconnectLogger) LogTraffic(_ string, tx, _ uint64) bool {
	if tx > 0 {
		l.once.Do(func() { close(l.upChecked) })
		<-l.releaseUpReturn
		return false
	}
	return true
}

func (l *concurrentDisconnectLogger) LogOnlineState(string, bool)        {}
func (l *concurrentDisconnectLogger) TraceStream(HyStream, *StreamStats) {}
func (l *concurrentDisconnectLogger) UntraceStream(HyStream)             {}
func (l *concurrentDisconnectLogger) WantsStreamStats() bool             { return false }

type barrierRaceTrafficLogger struct {
	// Plain non-atomic field mutated immediately after Server.Close() returns.
	// Any escaped upstream goroutine or stream handler calling TrafficLogger
	// after Server.Close() triggers the Go race detector immediately.
	sealedAfterServerClose bool
	loggedTx               atomic.Uint64
	loggedRx               atomic.Uint64
}

func (l *barrierRaceTrafficLogger) LogTraffic(_ string, tx, rx uint64) bool {
	if l.sealedAfterServerClose {
		panic("LogTraffic called after Server.Close() returned")
	}
	l.loggedTx.Add(tx)
	l.loggedRx.Add(rx)
	return true
}

func (l *barrierRaceTrafficLogger) LogOnlineState(string, bool) {
	if l.sealedAfterServerClose {
		panic("LogOnlineState called after Server.Close() returned")
	}
}

func (l *barrierRaceTrafficLogger) TraceStream(HyStream, *StreamStats) {
	if l.sealedAfterServerClose {
		panic("TraceStream called after Server.Close() returned")
	}
}

func (l *barrierRaceTrafficLogger) UntraceStream(HyStream) {
	if l.sealedAfterServerClose {
		panic("UntraceStream called after Server.Close() returned")
	}
}

type immediateEOFAfterUploadOutbound struct {
	Outbound
	upload32KReady chan struct{}
	readyOnce      sync.Once
}

func (o *immediateEOFAfterUploadOutbound) TCP(*RequestInfo, string) (net.Conn, error) {
	c := &eofAfterUploadConn{
		allowEOF: make(chan struct{}),
		onTargetBytes: func(total uint64) {
			if total >= (4+8+16)<<10 {
				o.readyOnce.Do(func() { close(o.upload32KReady) })
			}
		},
	}
	return c, nil
}

type eofAfterUploadConn struct {
	allowEOF      chan struct{}
	eofOnce       sync.Once
	closed        atomic.Bool
	written       atomic.Uint64
	onTargetBytes func(uint64)
}

func (c *eofAfterUploadConn) Read([]byte) (int, error) {
	<-c.allowEOF
	// Pause briefly after upload reaches 28 KiB so serverRw.Read is parked
	// inside QUIC stream Read holding a 32 KiB buffer when downstream hits EOF.
	time.Sleep(10 * time.Millisecond)
	return 0, io.EOF
}

func (c *eofAfterUploadConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	total := c.written.Add(uint64(len(p)))
	if c.onTargetBytes != nil {
		c.onTargetBytes(total)
	}
	if total >= (4+8+16)<<10 {
		c.eofOnce.Do(func() { close(c.allowEOF) })
	}
	return len(p), nil
}

func (c *eofAfterUploadConn) Close() error {
	c.closed.Store(true)
	c.eofOnce.Do(func() { close(c.allowEOF) })
	return nil
}

func (c *eofAfterUploadConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *eofAfterUploadConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *eofAfterUploadConn) SetDeadline(time.Time) error      { return nil }
func (c *eofAfterUploadConn) SetReadDeadline(time.Time) error  { return nil }
func (c *eofAfterUploadConn) SetWriteDeadline(time.Time) error { return nil }

func TestServerCloseJoinsUpstreamCopyWithoutTrafficLoggerRace(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	require.NoError(t, err)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)

	logger := &barrierRaceTrafficLogger{}
	ob := &immediateEOFAfterUploadOutbound{upload32KReady: make(chan struct{})}
	srv, err := NewServer(&Config{
		Conn:          udp,
		TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator: sessionLimitAuth{},
		TrafficLogger: logger,
		Outbound:      ob,
		DisableUDP:    true,
	})
	require.NoError(t, err)

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qConn, err := quic.DialAddr(ctx, udp.LocalAddr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	defer func() { _ = qConn.CloseWithError(0, "") }()

	h3Tr := &http3.Transport{EnableDatagrams: true}
	h3Client := h3Tr.NewClientConn(qConn)
	authReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
	require.NoError(t, err)
	protocol.AuthRequestToHeader(authReq.Header, protocol.AuthRequest{Auth: "ok"})
	resp, err := h3Client.RoundTrip(authReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, protocol.StatusAuthOK, resp.StatusCode)

	// Open a proxied TCP stream, read the Connected reply, send 28 KiB so
	// server upDone grows to 32 KiB and blocks in stream.Read while remoteRw
	// hits io.EOF, and keep the client send side open across srv.Close().
	st, err := qConn.OpenStreamSync(ctx)
	require.NoError(t, err)
	var reqBuf bytes.Buffer
	reqBuf.Write(quicvarint.Append(nil, protocol.FrameTypeTCPRequest))
	reqBuf.Write(encodeTCPRequestBody("198.51.100.1:443"))
	_, err = st.Write(reqBuf.Bytes())
	require.NoError(t, err)

	okReply, _, err := protocol.ReadTCPResponse(st)
	require.NoError(t, err)
	require.True(t, okReply)

	_, err = st.Write(bytes.Repeat([]byte("A"), (4+8+16)<<10))
	require.NoError(t, err)
	select {
	case <-ob.upload32KReady:
	case <-ctx.Done():
		t.Fatal("outbound target did not receive 28 KiB upload")
	}

	require.NoError(t, srv.Close())
	// Mutate plain non-atomic field immediately after Server.Close() returns:
	// races under -race if any handler or upDone goroutine escaped s.handlerWG.
	logger.sealedAfterServerClose = true
	<-serveDone
	require.Equal(t, uint64((4+8+16)<<10), logger.loggedTx.Load())
}
