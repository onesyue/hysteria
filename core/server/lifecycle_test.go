package server

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestLifecycleCloseReasons(t *testing.T) {
	var l Lifecycle
	for _, cause := range []error{
		&quic.ApplicationError{ErrorCode: closeErrCodeTrafficLimitReached},
		&quic.ApplicationError{Remote: true, ErrorCode: closeErrCodeTrafficLimitReached},
		&quic.ApplicationError{ErrorCode: closeErrCodeOK},
		context.DeadlineExceeded, io.ErrUnexpectedEOF,
	} {
		l.update(func(v *LifecycleSnapshot) { v.ActiveSessions++; v.AuthenticatedSessions++ })
		l.closeSession(true, cause)
	}
	want := LifecycleSnapshot{LocalCloses: 1, RemoteCloses: 1, TrafficLimitCloses: 1, TimeoutCloses: 1, TransportCloses: 1}
	if l.Snapshot() != want {
		t.Fatal("incorrect close classification")
	}
	h := &h3sHandler{config: &Config{Lifecycle: &l}}
	h.finish()
	if h.markAuthExpired(t.Context()) || l.Snapshot() != want {
		t.Fatal("late timer classified a finished session as expired")
	}
	pending := &h3sHandler{config: h.config}
	if !pending.markAuthExpired(t.Context()) || pending.markAuthExpired(t.Context()) || l.Snapshot().AuthTimeouts != 1 {
		t.Fatal("authentication deadline must fire once")
	}
}

type lifecycleEvents struct {
	idleTestEvents
	onClose func(uint32)
}

func (e *lifecycleEvents) Close(id uint32, _ error) { e.onClose(id) }

func TestUDPReleaseAndIdleRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := new(Lifecycle)
		io := new(sessionLimitIO)
		events := new(lifecycleEvents)
		m := newUDPSessionManager(io, events, time.Minute, 2)
		m.lifecycle = l
		for id := uint32(1); id <= 3; id++ {
			m.feed(&protocol.UDPMessage{SessionID: id, PacketID: 1, FragCount: 2, Data: []byte("x")})
		}
		before := l.Snapshot()
		if before.ActiveUDP != 2 {
			t.Fatal("incomplete fragments bypassed cap or were not counted")
		}
		for _, entry := range m.m {
			entry.Last.Set(time.Now().Add(-2 * time.Minute))
		}
		first := true
		events.onClose = func(id uint32) {
			if !first {
				return
			}
			first = false
			if !m.canAdmit(3) || l.Snapshot().ActiveUDP != 1 {
				t.Error("closed entry still charged during close callback")
			}
			// Refresh the other candidate after the scan, independent of map order.
			m.m[3-id].touch()
		}
		m.cleanup(true)
		if l.Snapshot() != (LifecycleSnapshot{ActiveUDP: 1, UDPIdleCloses: 1}) || m.Count() != 1 {
			t.Fatal("stale scan expired an active session")
		}
		io.failDial.Store(true)
		m.feed(&protocol.UDPMessage{SessionID: 3, FragCount: 1, Addr: "synthetic", Data: []byte("x")})
		m.cleanup(false)
		if l.Snapshot() != (LifecycleSnapshot{UDPIdleCloses: 1, UDPErrors: 1}) || before.ActiveUDP != 2 {
			t.Fatal("idle, dial failure and shutdown counts disagree")
		}
	})
}

type blockingDatagram struct {
	nopBenchQUICConn
	entered chan struct{}
}

func (d *blockingDatagram) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	close(d.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestReceiveMessageUsesSessionContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		d := &blockingDatagram{entered: make(chan struct{})}
		udp := &udpIOImpl{Conn: d, Context: ctx}
		done := make(chan error, 1)
		go func() { _, err := udp.ReceiveMessage(); done <- err }()
		<-d.entered
		cancel()
		if !errors.Is(<-done, context.Canceled) {
			t.Fatal("receive did not observe cancellation")
		}
		if _, err := udp.ReceiveMessage(); !errors.Is(err, context.Canceled) {
			t.Fatal("restarted receive after cancellation")
		}
	})
}

type failedResponseStream struct{ memTCPStream }

func (*failedResponseStream) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type shortPutbackConn struct{ *nopEOFConn }

func (*shortPutbackConn) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestTCPSetupFailureCleanup(t *testing.T) {
	for _, name := range []string{"invalid_request", "hook_response", "target_response", "short_putback"} {
		t.Run(name, func(t *testing.T) {
			l := new(Lifecycle)
			h := &h3sHandler{config: &Config{Lifecycle: l}}
			s := &memTCPStream{ctx: t.Context()}
			s.reset(encodeTCPRequestBody("synthetic"))
			var stream tcpRequestStream = s
			target := newNopEOFConn(1)
			switch name {
			case "invalid_request":
				s.reset(nil)
			case "hook_response", "target_response":
				failed := &failedResponseStream{*s}
				stream, s = failed, &failed.memTCPStream
				if name == "hook_response" {
					h.config.RequestHook = &staticRequestHook{}
				} else {
					h.config.Outbound = &staticTCPOutbound{conn: target}
				}
			case "short_putback":
				h.config.RequestHook = &staticRequestHook{putback: []byte("xx")}
				h.config.Outbound = &staticTCPOutbound{conn: &shortPutbackConn{target}}
			}
			h.handleTCPStream(stream, "synthetic")
			if !s.closed || l.Snapshot() != (LifecycleSnapshot{TCPErrors: 1}) {
				t.Fatal("failed stream not cleaned up")
			}
			if h.config.Outbound != nil {
				select {
				case <-target.ready:
				default:
					t.Fatal("outbound still open")
				}
			}
		})
	}
}

type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetDeadline(time.Time) error { return errors.ErrUnsupported }

func TestTCPShutdownInterruptsBlockedTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		a, b := net.Pipe()
		defer b.Close()
		l := new(Lifecycle)
		h := &h3sHandler{config: &Config{Lifecycle: l, Outbound: &staticTCPOutbound{conn: noDeadlineConn{a}}}}
		stream := &memTCPStream{ctx: ctx}
		stream.reset(append(encodeTCPRequestBody("synthetic"), 'x'))
		done := make(chan struct{})
		go func() { h.handleTCPStream(stream, "synthetic"); close(done) }()
		synctest.Wait()
		if l.Snapshot().ActiveTCP != 1 {
			t.Fatal("missing blocked stream")
		}
		cancel()
		<-done
		if !stream.closed || l.Snapshot() != (LifecycleSnapshot{TCPErrors: 1}) {
			t.Fatal("cancellation did not release stream")
		}
	})
}

func TestCopyJoinsSecondDisconnect(t *testing.T) {
	results := make(chan error, 2)
	results <- nil
	results <- errDisconnect
	if err := joinCopy(results, &memTCPStream{}, newNopEOFConn(1), nil); err != errDisconnect {
		t.Fatal("first EOF hid disconnect verdict")
	}
}

type delayedUDPConn struct {
	*idleTestConn
	release chan struct{}
}

func (c *delayedUDPConn) ReadFrom([]byte) (int, string, error) {
	<-c.closed
	<-c.release
	return 0, "", net.ErrClosed
}

type delayedUDPDispatch struct {
	*idleTestIO
	conn *delayedUDPConn
}

func (d *delayedUDPDispatch) UDP(string) (UDPConn, error) { return d.conn, nil }

func TestUDPShutdownJoinsReceiveLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &delayedUDPConn{newIdleTestConn(), make(chan struct{})}
		in := make(chan *protocol.UDPMessage, 1)
		in <- &protocol.UDPMessage{SessionID: 1, FragCount: 1, Addr: "synthetic", Data: []byte("x")}
		close(in)
		m := newUDPSessionManager(&delayedUDPDispatch{&idleTestIO{msgs: in}, c}, new(idleTestEvents), time.Minute, 1)
		done := make(chan struct{})
		go func() { _ = m.Run(); close(done) }()
		<-c.closed
		synctest.Wait()
		select {
		case <-done:
			t.Error("manager returned with live receive worker")
		default:
		}
		close(c.release)
		<-done
		if m.Count() != 0 || m.idleCleanupActive() {
			t.Fatal("UDP manager still running")
		}
	})
}
