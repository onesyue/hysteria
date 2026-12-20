package forwarding

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/client"
)

type tunnelClient struct {
	client.Client
	tcp  net.Conn
	udp  client.HyUDPConn
	dial chan struct{}
}

func (c *tunnelClient) TCP(string) (net.Conn, error) {
	if c.dial != nil {
		<-c.dial
	}
	return c.tcp, nil
}

func (c *tunnelClient) UDP() (client.HyUDPConn, error) { return c.udp, nil }

type events chan error

func (e events) next(t *testing.T) error {
	t.Helper()
	synctest.Wait()
	require.Len(t, e, 1)
	return <-e
}

func (events) Connect(net.Addr)              {}
func (e events) Error(_ net.Addr, err error) { e <- err }

type pipeListener struct {
	net.Listener
	in chan net.Conn
}

func (l pipeListener) Accept() (net.Conn, error) {
	c, ok := <-l.in
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func TestTCPNilAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := pipeListener{in: make(chan net.Conn)}
		c := &tunnelClient{}
		log := make(events, 3)
		tunnel := &TCPTunnel{Remote: "echo.test:80", HyClient: c, EventLogger: log}
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(l) }()
		for _, remote := range []net.Conn{nil, (*net.TCPConn)(nil)} {
			c.tcp = remote
			local, peer := net.Pipe()
			l.in <- local
			require.ErrorIs(t, log.next(t), errNilConn)
			_, err := peer.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			_ = peer.Close()
		}

		local, downstream := net.Pipe()
		remote, upstream := net.Pipe()
		defer downstream.Close()
		defer upstream.Close()
		c.tcp = remote
		l.in <- local
		synctest.Wait()
		close(l.in)
		require.ErrorIs(t, <-done, net.ErrClosed)
		require.Len(t, log, 1)
		require.NoError(t, <-log)
		for _, peer := range []net.Conn{downstream, upstream} {
			_, err := peer.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		}

		l.in = make(chan net.Conn, 1)
		l.in <- (*net.TCPConn)(nil)
		require.ErrorIs(t, tunnel.Serve(l), errNilConn)
	})
}

func TestTCPShutdownDuringDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		remote, upstream := net.Pipe()
		local, downstream := net.Pipe()
		defer upstream.Close()
		defer downstream.Close()
		c := &tunnelClient{tcp: remote, dial: make(chan struct{})}
		l := pipeListener{in: make(chan net.Conn)}
		tunnel := &TCPTunnel{Remote: "echo.test:80", HyClient: c}
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(l) }()
		l.in <- local
		synctest.Wait()
		close(l.in)
		synctest.Wait()
		require.Len(t, done, 1)
		require.ErrorIs(t, <-done, net.ErrClosed)
		_, err := downstream.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
		close(c.dial)
		_, err = upstream.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	})
}

type packetPipe struct {
	net.PacketConn
	in chan net.Addr
}

func (p *packetPipe) ReadFrom(buf []byte) (int, net.Addr, error) {
	addr, ok := <-p.in
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(buf, "x"), addr, nil
}

type udpPeer struct {
	in      chan []byte
	sendErr error
	sends   int
}

func (p *udpPeer) Send([]byte, string) error {
	p.sends++
	return p.sendErr
}

func (p *udpPeer) Receive() ([]byte, string, error) {
	b := <-p.in
	if b == nil {
		return nil, "", io.EOF
	}
	return b, "echo.test:53", nil
}

func (p *udpPeer) Close() error {
	close(p.in) // A duplicate close fails the test.
	return nil
}

func TestUDPSessionLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &packetPipe{in: make(chan net.Addr)}
		c := &tunnelClient{}
		log := make(events, 10)
		tunnel := &UDPTunnel{Remote: "echo.test:53", HyClient: c, Timeout: time.Second, EventLogger: log}
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(pc) }()
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
		for _, remote := range []client.HyUDPConn{nil, (*udpPeer)(nil)} {
			c.udp = remote
			pc.in <- addr
			require.ErrorIs(t, log.next(t), errNilConn)
		}

		// An immediate receive error must not leave a dead session registered.
		first := &udpPeer{in: make(chan []byte, 1)}
		first.in <- nil
		c.udp = first
		pc.in <- addr
		require.ErrorIs(t, log.next(t), io.EOF)

		c.udp = &udpPeer{in: make(chan []byte), sendErr: net.ErrClosed}
		pc.in <- addr
		require.ErrorIs(t, log.next(t), net.ErrClosed)
		active := &udpPeer{in: make(chan []byte)}
		c.udp = active
		pc.in <- addr
		for _, invalid := range []net.Addr{
			nil, (*net.UDPAddr)(nil), &net.UDPAddr{Port: 1},
			&net.UDPAddr{IP: addr.IP, Port: -1}, &net.UDPAddr{IP: addr.IP, Port: 0},
			&net.UDPAddr{IP: addr.IP, Port: 65537},
		} {
			pc.in <- invalid
		}
		synctest.Wait()
		require.Equal(t, 1, active.sends)
		require.Empty(t, log)
		time.Sleep(tunnel.Timeout + idleCleanupInterval)
		synctest.Wait()
		require.Len(t, log, 1)
		require.NoError(t, <-log)

		c.udp = &udpPeer{in: make(chan []byte)}
		pc.in <- addr
		synctest.Wait()
		close(pc.in)
		require.ErrorIs(t, <-done, net.ErrClosed)
		require.Len(t, log, 1)
		require.NoError(t, <-log)
	})
}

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
		pc := &blockedWriter{packetPipe: &packetPipe{in: make(chan net.Addr)}, started: make(chan struct{}), cancel: make(chan struct{})}
		peer := &udpPeer{in: make(chan []byte)}
		tunnel := &UDPTunnel{Remote: "echo.test:53", HyClient: &tunnelClient{udp: peer}}
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(pc) }()
		pc.in <- &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
		peer.in <- []byte("y")
		<-pc.started
		close(pc.in)
		if <-done != net.ErrClosed || !pc.reset {
			t.Fatal("关闭时未取消阻塞的写入或重置截止时间")
		}
	})
}
