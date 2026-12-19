package forwarding

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

type tunnelClient struct {
	client.Client
	tcp net.Conn
	udp client.HyUDPConn
	err error
}

func (c *tunnelClient) TCP(string) (net.Conn, error)   { return c.tcp, c.err }
func (c *tunnelClient) UDP() (client.HyUDPConn, error) { return c.udp, c.err }

type halfConn struct {
	net.Conn
	input    *bytes.Reader
	output   bytes.Buffer
	fin      chan struct{}
	closed   bool
	writeErr error
	finErr   error
}

func (c *halfConn) Read(p []byte) (int, error) {
	if c.fin != nil {
		<-c.fin
		if c.closed {
			return 0, net.ErrClosed
		}
	}
	return c.input.Read(p)
}

func (c *halfConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.output.Write(p)
}

func (c *halfConn) CloseWrite() error {
	if c.finErr != nil {
		return c.finErr
	}
	close(c.fin)
	return nil
}

func (c *halfConn) Close() error {
	c.closed = true
	if c.fin != nil {
		select {
		case <-c.fin:
		default:
			close(c.fin)
		}
	}
	return nil
}

func TestTCPHalfCloseAndStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := &halfConn{input: bytes.NewReader([]byte("request"))}
		remote := &halfConn{input: bytes.NewReader([]byte("response")), fin: make(chan struct{})}
		tunnel := &TCPTunnel{HyClient: &tunnelClient{tcp: remote}}
		tunnel.handle(local)
		if local.output.String() != "response" || remote.output.String() != "request" || !local.closed || !remote.closed {
			t.Fatal("response after FIN lost or connections left open")
		}
		if got := tunnel.Stats(); got != (Stats{BytesSent: 7, BytesReceived: 8}) {
			t.Fatalf("unexpected stats: %+v", got)
		}
	})
}

func TestTCPFailedHalfClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		remote := &halfConn{fin: make(chan struct{}), finErr: net.ErrClosed}
		tunnel := &TCPTunnel{HyClient: &tunnelClient{tcp: remote}}
		tunnel.handle(&halfConn{input: bytes.NewReader(nil)})
		if !remote.closed || tunnel.Stats() != (Stats{Failures: 1}) {
			t.Fatal("failed half-close did not terminate the relay")
		}
	})
}

func TestTCPFailureAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tunnelClient{err: net.ErrClosed}
		tunnel := &TCPTunnel{HyClient: c}
		local := &halfConn{}
		tunnel.handle(local)
		if !local.closed || tunnel.Stats() != (Stats{Failures: 1}) {
			t.Fatal("dial failure did not close and count")
		}
		c.err = nil
		c.tcp = &halfConn{fin: make(chan struct{}), writeErr: io.ErrClosedPipe}
		tunnel.handle(&halfConn{input: bytes.NewReader([]byte("x"))})
		if tunnel.Stats() != (Stats{Failures: 2}) {
			t.Fatal("copy failure not counted once")
		}

		in, localEnd := net.Pipe()
		out, remoteEnd := net.Pipe()
		c.tcp = remoteEnd
		go tunnel.handle(localEnd)
		synctest.Wait()
		if tunnel.Stats().ActiveSessions != 1 || new(TCPTunnel).Stats() != (Stats{}) {
			t.Fatal("active state should be local to one tunnel")
		}
		_ = in.Close()
		synctest.Wait()
		if _, err := out.Read(make([]byte, 1)); err != io.EOF || tunnel.Stats() != (Stats{Failures: 2}) {
			t.Fatal("plain connection did not close cleanly")
		}
		_ = out.Close()
	})
}

type packet struct {
	addr net.Addr
	data []byte
}

type packetPipe struct {
	net.PacketConn
	in, out  chan packet
	writeErr error
}

func (p *packetPipe) ReadFrom(buf []byte) (int, net.Addr, error) {
	msg, ok := <-p.in
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(buf, msg.data), msg.addr, nil
}

func (p *packetPipe) WriteTo(data []byte, addr net.Addr) (int, error) {
	if p.writeErr == io.ErrShortWrite {
		return len(data) - 1, nil
	}
	if p.writeErr != nil {
		return 0, p.writeErr
	}
	p.out <- packet{addr, bytes.Clone(data)}
	return len(data), nil
}

type udpPeer struct {
	in      chan []byte
	sendErr error
}

func (p *udpPeer) Send([]byte, string) error { return p.sendErr }

func (p *udpPeer) Receive() ([]byte, string, error) {
	b, ok := <-p.in
	if !ok || b == nil {
		return nil, "", io.EOF
	}
	return b, "remote.test:80", nil
}

func (p *udpPeer) Close() error {
	close(p.in) // A duplicate close fails the test.
	return nil
}

func TestUDPReplyRoutingExpiryAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &packetPipe{in: make(chan packet), out: make(chan packet)}
		c := &tunnelClient{}
		tunnel := &UDPTunnel{HyClient: c}
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(pc) }()
		a, b := &net.UDPAddr{Port: 1}, &net.UDPAddr{Port: 2}
		pc.in <- packet{a, make([]byte, udpBufferSize+1)}
		synctest.Wait()
		if tunnel.Stats() != (Stats{Failures: 1}) {
			t.Fatal("oversized datagram created a session")
		}
		first := &udpPeer{in: make(chan []byte)}
		c.udp = first
		pc.in <- packet{a, make([]byte, udpBufferSize)}
		synctest.Wait()
		second := &udpPeer{in: make(chan []byte)}
		c.udp = second
		pc.in <- packet{b, []byte("b")}
		for _, pair := range []struct {
			peer *udpPeer
			addr net.Addr
		}{{second, b}, {first, a}} {
			pair.peer.in <- []byte("ok")
			if got := <-pc.out; got.addr != pair.addr || string(got.data) != "ok" {
				t.Fatal("reply routed to the wrong peer")
			}
		}
		synctest.Wait()
		want := Stats{ActiveSessions: 2, BytesSent: udpBufferSize + 1, BytesReceived: 4, Failures: 1}
		tunnel.cleanup(time.Now())
		if got := tunnel.Stats(); got != want {
			t.Fatalf("unexpected stats at exact idle boundary: %+v", got)
		}
		tunnel.mutex.RLock()
		old := tunnel.m[newSessionKey(a)]
		tunnel.mutex.RUnlock()
		<-time.After(defaultTimeout + idleCleanupInterval)
		synctest.Wait()
		want.ActiveSessions = 0
		if got := tunnel.Stats(); got != want {
			t.Fatalf("idle cleanup stats: %+v", got)
		}
		c.udp = &udpPeer{in: make(chan []byte)}
		pc.in <- packet{a, []byte("a")}
		synctest.Wait()
		tunnel.fail(newSessionKey(a), old, io.EOF)
		if tunnel.Stats().ActiveSessions != 1 {
			t.Fatal("stale receiver removed replacement session")
		}
		close(pc.in)
		want.BytesSent++
		if <-done != net.ErrClosed || tunnel.Stats() != want {
			t.Fatal("shutdown did not retire all sessions cleanly")
		}
	})
}

func TestUDPFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &packetPipe{writeErr: net.ErrClosed}
		c := &tunnelClient{err: net.ErrClosed}
		tunnel := &UDPTunnel{HyClient: c, m: make(map[sessionKey]*sessionEntry)}
		feed := func() { tunnel.feed(pc, &net.UDPAddr{Port: 1}, []byte("x")) }
		feed()
		c.err = nil
		c.udp = &udpPeer{in: make(chan []byte), sendErr: net.ErrClosed}
		feed()
		tunnel.workers.Wait()
		for _, writeErr := range []error{nil, net.ErrClosed, io.ErrShortWrite} {
			pc.writeErr = writeErr
			var reply []byte
			if writeErr != nil {
				reply = []byte("reply")
			}
			p := &udpPeer{in: make(chan []byte, 1)}
			p.in <- reply
			c.udp = p
			feed()
			tunnel.workers.Wait()
		}
		if got := tunnel.Stats(); got != (Stats{BytesSent: 3, Failures: 5}) || len(tunnel.m) != 0 {
			t.Fatalf("failed sessions leaked or double counted: %+v", got)
		}
	})
}

func (p *packetPipe) SetWriteDeadline(time.Time) error { return nil }

type blockedWriter struct {
	*packetPipe
	started, cancel chan struct{}
	reset           bool
}

func (w *blockedWriter) WriteTo([]byte, net.Addr) (int, error) {
	close(w.started)
	<-w.cancel
	return 0, net.ErrClosed
}

func (w *blockedWriter) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		w.reset = true
	} else {
		close(w.cancel)
	}
	return nil
}

func TestUDPShutdownUnblocksWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &blockedWriter{packetPipe: &packetPipe{in: make(chan packet)}, started: make(chan struct{}), cancel: make(chan struct{})}
		peer := &udpPeer{in: make(chan []byte)}
		tunnel := &UDPTunnel{HyClient: &tunnelClient{udp: peer}}
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(pc) }()
		pc.in <- packet{&net.UDPAddr{Port: 1}, []byte("x")}
		peer.in <- []byte("y")
		<-pc.started
		close(pc.in)
		if <-done != net.ErrClosed || !pc.reset || tunnel.Stats() != (Stats{BytesSent: 1}) {
			t.Fatal("shutdown did not cancel the outstanding write cleanly")
		}
	})
}

func TestUDPDetachedReplyDropped(t *testing.T) {
	peer := &udpPeer{in: make(chan []byte, 1)}
	peer.in <- []byte("late")
	_ = peer.Close()
	pc := &packetPipe{out: make(chan packet, 1)}
	tunnel := &UDPTunnel{}
	err := tunnel.receiveLoop(pc, sessionKey{}, &sessionEntry{HyConn: peer})
	if err != net.ErrClosed || len(pc.out) != 0 {
		t.Fatal("forwarded a stale reply")
	}
}
