package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
	"go.uber.org/goleak"

	"github.com/apernet/hysteria/core/v2/internal/frag"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type memTCPStream struct {
	id     quic.StreamID
	ctx    context.Context
	r      bytes.Reader
	closed bool
}

func (s *memTCPStream) reset(reqWire []byte) {
	s.r.Reset(reqWire)
	s.closed = false
}

func (s *memTCPStream) StreamID() quic.StreamID          { return s.id }
func (s *memTCPStream) Context() context.Context         { return s.ctx }
func (s *memTCPStream) Read(p []byte) (int, error)       { return s.r.Read(p) }
func (s *memTCPStream) Write(p []byte) (int, error)      { return len(p), nil }
func (s *memTCPStream) Close() error                     { s.closed = true; return nil }
func (s *memTCPStream) SetReadDeadline(time.Time) error  { return nil }
func (s *memTCPStream) SetWriteDeadline(time.Time) error { return nil }
func (s *memTCPStream) SetDeadline(time.Time) error      { return nil }

type nopEOFConn struct {
	wantWritten uint64
	written     atomic.Uint64
	ready       chan struct{}
	once        sync.Once
}

func newNopEOFConn(wantWritten uint64) *nopEOFConn {
	c := &nopEOFConn{wantWritten: wantWritten, ready: make(chan struct{})}
	if wantWritten == 0 {
		close(c.ready)
	}
	return c
}

func (c *nopEOFConn) signalReady() {
	c.once.Do(func() { close(c.ready) })
}

func (c *nopEOFConn) Read([]byte) (int, error) {
	<-c.ready
	return 0, io.EOF
}

func (c *nopEOFConn) Write(b []byte) (int, error) {
	if c.written.Add(uint64(len(b))) >= c.wantWritten {
		c.signalReady()
	}
	return len(b), nil
}

func (c *nopEOFConn) Close() error                     { c.signalReady(); return nil }
func (c *nopEOFConn) LocalAddr() net.Addr              { return nil }
func (c *nopEOFConn) RemoteAddr() net.Addr             { return nil }
func (c *nopEOFConn) SetDeadline(time.Time) error      { return nil }
func (c *nopEOFConn) SetReadDeadline(time.Time) error  { return nil }
func (c *nopEOFConn) SetWriteDeadline(time.Time) error { return nil }

type staticTCPOutbound struct {
	conn net.Conn
	err  error
}

func (o *staticTCPOutbound) TCP(*RequestInfo, string) (net.Conn, error) {
	if o.err != nil {
		return nil, o.err
	}
	return o.conn, nil
}

func (o *staticTCPOutbound) UDP(*RequestInfo, string) (UDPConn, error) {
	return nil, errors.New("unused")
}

func (o *staticTCPOutbound) CheckUDP(*RequestInfo, string) error { return nil }

type traceAuditLogger struct {
	meterLogger
	traced         atomic.Int64
	untraced       atomic.Int64
	lastStats      *StreamStats
	stateAtUntrace StreamState
}

func (l *traceAuditLogger) TraceStream(_ HyStream, stats *StreamStats) {
	l.traced.Add(1)
	l.lastStats = stats
}

func (l *traceAuditLogger) UntraceStream(HyStream) {
	if l.lastStats != nil {
		l.stateAtUntrace = l.lastStats.State.Load()
	}
	l.untraced.Add(1)
}

type staticRequestHook struct {
	rewriteAddr string
	putback     []byte
}

func (h *staticRequestHook) Check(isUDP bool, _ string) bool { return !isUDP }

func (h *staticRequestHook) TCP(_ HyStream, reqAddr *string) ([]byte, error) {
	if h.rewriteAddr != "" {
		*reqAddr = h.rewriteAddr
	}
	return h.putback, nil
}

func (h *staticRequestHook) UDP([][]byte, *string) (bool, error) { return true, nil }

// encodeTCPRequestBody builds the post-FrameTypeTCPRequest payload expected by
// protocol.ReadTCPRequest: [addrLen varint][addr][paddingLen=0 varint].
func encodeTCPRequestBody(addr string) []byte {
	buf := make([]byte, 0, len(addr)+8)
	buf = quicvarint.Append(buf, uint64(len(addr)))
	buf = append(buf, addr...)
	buf = quicvarint.Append(buf, 0)
	return buf
}

func TestHandleTCPStreamSkipsStreamStatsWhenOptedOut(t *testing.T) {
	reqWire := encodeTCPRequestBody("example.com:443")
	dialErr := errors.New("dial refused")

	runAllocMeasure := func(optOut bool, ob Outbound) (float64, *traceAuditLogger) {
		logger := &traceAuditLogger{meterLogger: meterLogger{optOut: optOut}}
		h := &h3sHandler{
			config: &Config{
				TrafficLogger: logger,
				Outbound:      ob,
			},
			connID: 42,
		}
		stream := &memTCPStream{id: 1, ctx: context.Background()}
		allocs := testing.AllocsPerRun(200, func() {
			stream.reset(reqWire)
			h.handleTCPStream(context.Background(), stream, "user-1")
		})
		return allocs, logger
	}

	// On a dial failure, handleTCPStream only reads the request, dials, and
	// writes the error response (no copyTwoWayEx goroutines). With stats
	// enabled it heap-allocates &StreamStats{} plus boxed time.Time
	// (LastActiveTime) and string (ReqAddr) values for atomic.Value.Store
	// (small StreamState ints hit Go's staticuint64s table, still costing
	// atomic store barriers). With StreamStatsOptOut enabled all of those
	// allocations and atomic stores disappear.
	failOB := &staticTCPOutbound{err: dialErr}
	withStatsFailAllocs, withStatsFailLogger := runAllocMeasure(false, failOB)
	optOutFailAllocs, optOutFailLogger := runAllocMeasure(true, failOB)

	if optOutFailLogger.traced.Load() != 0 || optOutFailLogger.untraced.Load() != 0 || optOutFailLogger.lastStats != nil {
		t.Fatalf("opted-out logger received trace=%d untrace=%d stats=%v",
			optOutFailLogger.traced.Load(), optOutFailLogger.untraced.Load(), optOutFailLogger.lastStats)
	}
	if withStatsFailLogger.traced.Load() == 0 || withStatsFailLogger.untraced.Load() == 0 {
		t.Fatalf("default logger missed trace=%d untrace=%d",
			withStatsFailLogger.traced.Load(), withStatsFailLogger.untraced.Load())
	}
	if withStatsFailLogger.stateAtUntrace != StreamStateClosed {
		t.Fatalf("state at UntraceStream = %v, want %v (Closed must precede UntraceStream)",
			withStatsFailLogger.stateAtUntrace, StreamStateClosed)
	}
	t.Logf("handleTCPStream (dial-fail path) allocs/op: withStats=%.1f, optOut=%.1f",
		withStatsFailAllocs, optOutFailAllocs)
	if saved := withStatsFailAllocs - optOutFailAllocs; saved < 3 {
		t.Fatalf("expected opting out of StreamStats to save >= 3 heap allocs per stream (&StreamStats + boxed time.Time + boxed ReqAddr), saved %.1f (with=%.1f optOut=%.1f)",
			saved, withStatsFailAllocs, optOutFailAllocs)
	}

	// Verify full established lifecycle + RequestHook putback accounting stays
	// intact when WantsStreamStats() is true, and still works without stats
	// when WantsStreamStats() is false.
	for _, optOut := range []bool{false, true} {
		hook := &staticRequestHook{
			rewriteAddr: "93.184.216.34:443",
			putback:     []byte("GET / HTTP/1.1\r\n\r\n"),
		}
		tConn := newNopEOFConn(uint64(len(hook.putback)) + 16)
		logger := &traceAuditLogger{meterLogger: meterLogger{optOut: optOut}}
		h := &h3sHandler{
			config: &Config{
				TrafficLogger: logger,
				Outbound:      &staticTCPOutbound{conn: tConn},
				RequestHook:   hook,
			},
			connID: 99,
		}
		// Include 16 bytes of post-request upstream payload after the header.
		wire := append(append([]byte(nil), reqWire...), bytes.Repeat([]byte{'A'}, 16)...)
		stream := &memTCPStream{id: 7, ctx: context.Background()}
		stream.reset(wire)
		h.handleTCPStream(context.Background(), stream, "user-hook")

		wantPutback := uint64(len(hook.putback))
		if got := tConn.written.Load(); got != wantPutback+16 {
			t.Fatalf("optOut=%v: target received %d bytes, want %d", optOut, got, wantPutback+16)
		}
		if got := logger.tx.Load(); got != 16 {
			t.Fatalf("optOut=%v: metered stream tx=%d, want 16", optOut, got)
		}
		if optOut {
			if logger.lastStats != nil {
				t.Fatal("opted-out logger must never observe a StreamStats instance")
			}
		} else {
			if logger.lastStats == nil {
				t.Fatal("default logger must observe StreamStats")
			}
			if logger.stateAtUntrace != StreamStateClosed {
				t.Fatalf("state at UntraceStream = %v, want Closed", logger.stateAtUntrace)
			}
			if got := logger.lastStats.ReqAddr.Load(); got != "example.com:443" {
				t.Fatalf("ReqAddr = %q, want example.com:443", got)
			}
			if got := logger.lastStats.HookedReqAddr.Load(); got != "93.184.216.34:443" {
				t.Fatalf("HookedReqAddr = %q, want 93.184.216.34:443", got)
			}
			if got := logger.lastStats.Tx.Load(); got != wantPutback+16 {
				t.Fatalf("StreamStats.Tx = %d, want %d", got, wantPutback+16)
			}
		}
	}
}

type concurrentQUICDatagramCapture struct {
	maxDatagram int
	mu          sync.Mutex
	frames      [][]byte
}

func (c *concurrentQUICDatagramCapture) SendDatagram(b []byte) error {
	if c.maxDatagram > 0 && len(b) > c.maxDatagram {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(c.maxDatagram)}
	}
	// Mirrors quic.Conn.SendDatagram: synchronous copy before returning.
	cp := make([]byte, len(b))
	copy(cp, b)
	c.mu.Lock()
	c.frames = append(c.frames, cp)
	c.mu.Unlock()
	return nil
}

func (c *concurrentQUICDatagramCapture) ReceiveDatagram(context.Context) ([]byte, error) {
	return nil, errors.New("unused")
}

func (c *concurrentQUICDatagramCapture) CloseWithError(quic.ApplicationErrorCode, string) error {
	return nil
}

type scriptedDownstreamUDPConn struct {
	addr    string
	packets chan []byte
	closed  chan struct{}
	once    sync.Once
}

func (c *scriptedDownstreamUDPConn) ReadFrom(b []byte) (int, string, error) {
	select {
	case pkt, ok := <-c.packets:
		if !ok {
			return 0, "", net.ErrClosed
		}
		return copy(b, pkt), c.addr, nil
	case <-c.closed:
		return 0, "", net.ErrClosed
	}
}

func (c *scriptedDownstreamUDPConn) WriteTo(b []byte, _ string) (int, error) {
	return len(b), nil
}

func (c *scriptedDownstreamUDPConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

type pooledUDPTestOutbound struct {
	mu    sync.Mutex
	conns map[string]*scriptedDownstreamUDPConn
}

func (o *pooledUDPTestOutbound) TCP(*RequestInfo, string) (net.Conn, error) {
	return nil, errors.New("unused")
}

func (o *pooledUDPTestOutbound) UDP(_ *RequestInfo, reqAddr string) (UDPConn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.conns[reqAddr], nil
}

func (o *pooledUDPTestOutbound) CheckUDP(*RequestInfo, string) error { return nil }

func TestConcurrentUDPSessionsPooledMsgBufIntegrity(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	const (
		numSessions      = 32
		packetsPerSess   = 48
		smallPayloadSize = 512
		largePayloadSize = 2600 // forces 3-way fragmentation at maxDatagram=1200
	)

	capture := &concurrentQUICDatagramCapture{maxDatagram: 1200}
	logger := &meterLogger{optOut: true}
	ob := &pooledUDPTestOutbound{conns: make(map[string]*scriptedDownstreamUDPConn, numSessions)}

	connsBySession := make(map[uint32]*scriptedDownstreamUDPConn, numSessions)
	expectedPayloads := make(map[uint32][][]byte, numSessions)
	var expectedTotalBytes uint64

	for s := uint32(1); s <= numSessions; s++ {
		addr := fmt.Sprintf("198.51.100.%d:%d", (s%250)+1, 10000+s)
		conn := &scriptedDownstreamUDPConn{
			addr:    addr,
			packets: make(chan []byte, packetsPerSess),
			closed:  make(chan struct{}),
		}
		ob.conns[addr] = conn
		connsBySession[s] = conn

		list := make([][]byte, 0, packetsPerSess)
		for p := 0; p < packetsPerSess; p++ {
			sz := smallPayloadSize
			if p%2 == 1 {
				sz = largePayloadSize
			}
			payload := make([]byte, sz)
			binary.BigEndian.PutUint32(payload[0:4], s)
			binary.BigEndian.PutUint32(payload[4:8], uint32(p))
			for i := 8; i < sz; i++ {
				payload[i] = byte((int(s)*31 + p*17 + i) & 0xFF)
			}
			list = append(list, payload)
			expectedTotalBytes += uint64(sz)
		}
		expectedPayloads[s] = list
	}

	udpIO := &udpIOImpl{
		Conn:          capture,
		AuthID:        "u-concurrent",
		TrafficLogger: logger,
		Outbound:      ob,
		RequestInfo:   &RequestInfo{AuthID: "u-concurrent"},
	}
	sm := newUDPSessionManager(udpIO, &idleTestEvents{}, time.Minute, numSessions)
	defer sm.cleanup(false)

	// Open all 32 UDP sessions.
	for s := uint32(1); s <= numSessions; s++ {
		addr := connsBySession[s].addr
		sm.feed(&protocol.UDPMessage{
			SessionID: s,
			FragCount: 1,
			Addr:      addr,
			Data:      []byte("init"),
		})
	}

	// Blast downstream packets concurrently across all 32 receiveLoop goroutines
	// so they contend heavily on udpMsgBufPool with independent packet IDs.
	var feedWG sync.WaitGroup
	for s := uint32(1); s <= numSessions; s++ {
		feedWG.Add(1)
		go func(sessID uint32) {
			defer feedWG.Done()
			conn := connsBySession[sessID]
			for _, pkt := range expectedPayloads[sessID] {
				conn.packets <- pkt
			}
		}(s)
	}
	feedWG.Wait()

	waitFor(t, "all downstream UDP bytes metered", 5*time.Second, func() bool {
		return logger.rx.Load() == expectedTotalBytes
	})

	// Close sessions cleanly before inspecting captured frames.
	sm.cleanup(false)
	waitFor(t, "all UDP sessions closed", 2*time.Second, func() bool {
		return sm.Count() == 0
	})

	// Reassemble frames per SessionID in arrival order and verify every single
	// payload byte and address matches what that session sent.
	defraggers := make(map[uint32]*frag.Defragger, numSessions)
	receivedBySession := make(map[uint32][][]byte, numSessions)

	capture.mu.Lock()
	frames := capture.frames
	capture.mu.Unlock()

	for idx, raw := range frames {
		parsed, err := protocol.ParseUDPMessage(raw)
		if err != nil {
			t.Fatalf("frame %d failed to parse: %v", idx, err)
		}
		if parsed.FragCount > 1 && parsed.PacketID == 0 {
			t.Fatalf("frame %d (session %d) fragmented with PacketID=0", idx, parsed.SessionID)
		}
		d := defraggers[parsed.SessionID]
		if d == nil {
			d = &frag.Defragger{}
			defraggers[parsed.SessionID] = d
		}
		full := d.Feed(parsed)
		if full == nil {
			continue
		}
		wantAddr := connsBySession[parsed.SessionID].addr
		if full.Addr != wantAddr {
			t.Fatalf("session %d packet addr = %q, want %q", parsed.SessionID, full.Addr, wantAddr)
		}
		cp := append([]byte(nil), full.Data...)
		receivedBySession[parsed.SessionID] = append(receivedBySession[parsed.SessionID], cp)
	}

	for s := uint32(1); s <= numSessions; s++ {
		got := receivedBySession[s]
		want := expectedPayloads[s]
		if len(got) != len(want) {
			t.Fatalf("session %d delivered %d packets, want %d", s, len(got), len(want))
		}
		for p := range want {
			if !bytes.Equal(got[p], want[p]) {
				t.Fatalf("session %d packet %d payload corrupted under pooled msgBuf", s, p)
			}
		}
	}
}

type nopBenchQUICConn struct{}

func (nopBenchQUICConn) SendDatagram([]byte) error                              { return nil }
func (nopBenchQUICConn) ReceiveDatagram(context.Context) ([]byte, error)        { return nil, io.EOF }
func (nopBenchQUICConn) CloseWithError(quic.ApplicationErrorCode, string) error { return nil }

func BenchmarkHandleTCPStreamStats(b *testing.B) {
	reqWire := encodeTCPRequestBody("example.com:443")
	failOB := &staticTCPOutbound{err: errors.New("refused")}

	for _, tc := range []struct {
		name   string
		optOut bool
	}{
		{name: "WithStats", optOut: false},
		{name: "OptOut", optOut: true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			logger := &meterLogger{optOut: tc.optOut}
			h := &h3sHandler{
				config: &Config{
					TrafficLogger: logger,
					Outbound:      failOB,
				},
				connID: 1,
			}
			stream := &memTCPStream{id: 1, ctx: context.Background()}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				stream.reset(reqWire)
				h.handleTCPStream(context.Background(), stream, "bench-user")
			}
		})
	}
}

func BenchmarkUDPPooledMsgBufSend(b *testing.B) {
	udpIO := &udpIOImpl{
		Conn:          nopBenchQUICConn{},
		AuthID:        "bench-user",
		TrafficLogger: &meterLogger{optOut: true},
	}
	session := &udpSessionEntry{IO: udpIO}
	payload := make([]byte, 512)
	var msg protocol.UDPMessage

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msg = protocol.UDPMessage{
			SessionID: 1,
			FragCount: 1,
			Addr:      "198.51.100.1:443",
			Data:      payload,
		}
		bufPtr := udpMsgBufPool.Get().(*[protocol.MaxUDPSize]byte)
		if err := session.sendMessageAutoFrag(bufPtr[:], &msg); err != nil {
			b.Fatal(err)
		}
		udpMsgBufPool.Put(bufPtr)
	}
}
