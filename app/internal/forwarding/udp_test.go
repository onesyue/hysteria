package forwarding

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/internal/utils_test"
	"github.com/apernet/hysteria/core/v2/client"
)

func TestUDPTunnel(t *testing.T) {
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	tunnel := &UDPTunnel{HyClient: &utils_test.MockEchoHyClient{}, Remote: "echo.test:53"}
	done := make(chan error, 1)
	go func() { done <- tunnel.Serve(l) }()
	t.Cleanup(func() { stopTunnel(t, l, done) })
	testEcho(t, l.LocalAddr())
}

func TestSessionKey(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
	b := &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 1234}
	assert.NotEqual(t, newSessionKey(a), newSessionKey(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1235}))
	assert.NotEqual(t, newSessionKey(a), newSessionKey(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 1234}))
	assert.NotEqual(t, newSessionKey(a), newSessionKey(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234}))
	assert.Equal(t, newSessionKey(a), newSessionKey(b))
	// Other kinds of addresses, and invalid ones, are keyed by their string
	assert.Equal(t, newSessionKey(&net.UnixAddr{Name: "a"}), newSessionKey(&net.UnixAddr{Name: "a"}))
	assert.NotEqual(t, newSessionKey(&net.UnixAddr{Name: "a"}), newSessionKey(&net.UnixAddr{Name: "b"}))
	assert.NotEqual(t, newSessionKey(&net.UDPAddr{Port: 1}), newSessionKey(&net.UDPAddr{Port: 2}))
}

func TestAtomicTime(t *testing.T) {
	now := time.Now()
	at := newAtomicTime(now)
	assert.True(t, at.Get().Equal(now))
	later := now.Add(42 * time.Second)
	at.Set(later)
	at.Set(now) // a delayed refresh from the opposite direction
	assert.True(t, at.Get().Equal(later))
	assert.Equal(t, 42*time.Second, at.Get().Sub(now))
}

func TestUDPIdleRefreshAndDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42}
		pc := &packetPipe{in: make(chan net.Addr)}
		c := &tunnelClient{}
		log := make(events, 4)
		const timeout = 100 * time.Millisecond
		tunnel := &UDPTunnel{Remote: "echo.test:53", HyClient: c, Timeout: timeout, EventLogger: log}
		tunnel.EnableDiagnostics()
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(pc) }()
		pc.in <- addr
		require.ErrorIs(t, log.next(t), errNilConn)
		c.udp = &udpPeer{in: make(chan []byte), sendErr: io.ErrShortWrite}
		pc.in <- addr
		require.ErrorIs(t, log.next(t), io.ErrShortWrite)

		active := &udpPeer{in: make(chan []byte)}
		c.udp = active
		pc.in <- addr
		synctest.Wait()
		time.Sleep(timeout / 2)
		pc.in <- addr
		synctest.Wait()
		time.Sleep(timeout / 2)
		synctest.Wait()
		require.Empty(t, log)
		require.Equal(t, 2, active.sends)
		tunnel.EnableDiagnostics()
		require.Equal(t, SessionSnapshot{Started: 3, DialErrors: 1, RelayErrors: 1, Active: 1}, tunnel.Snapshot())
		time.Sleep(timeout)
		require.NoError(t, log.next(t))

		c.udp = &udpPeer{in: make(chan []byte)}
		pc.in <- addr
		synctest.Wait()
		close(pc.in)
		require.ErrorIs(t, <-done, net.ErrClosed)
		require.NoError(t, log.next(t))
		require.Equal(t, SessionSnapshot{
			Started: 4, DialErrors: 1, RelayErrors: 1, IdleTimeouts: 1, Shutdowns: 1,
		}, tunnel.Snapshot())
	})
}

type delayedUDPClient struct{ *tunnelClient }

func (c delayedUDPClient) UDP() (client.HyUDPConn, error) {
	<-c.dial
	return c.udp, nil
}

func TestUDPShutdownDuringStalledDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &packetPipe{in: make(chan net.Addr)}
		remote := &udpPeer{in: make(chan []byte)}
		c := delayedUDPClient{&tunnelClient{udp: remote, dial: make(chan struct{})}}
		tunnel := &UDPTunnel{Remote: "echo.test:53", HyClient: c}
		tunnel.EnableDiagnostics()
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(pc) }()
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42}
		for range udpQueueSize + 2 {
			pc.in <- addr
		}
		synctest.Wait()
		require.Equal(t, SessionSnapshot{Started: 1, Active: 1}, tunnel.Snapshot())
		close(pc.in)
		require.ErrorIs(t, <-done, net.ErrClosed)
		require.Equal(t, SessionSnapshot{Started: 1, Shutdowns: 1, DroppedPackets: 1}, tunnel.Snapshot())
		close(c.dial)
		synctest.Wait()
		_, open := <-remote.in
		require.False(t, open)
		require.Zero(t, remote.sends)
	})
}

type numberedPackets struct {
	*packetPipe
	next byte
}

func (p *numberedPackets) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, addr, err := p.packetPipe.ReadFrom(buf)
	buf[0] = p.next
	p.next++
	return n, addr, err
}

type slowSender struct {
	*udpPeer
	ready chan struct{}
	sent  chan byte
}

func (p *slowSender) Send(data []byte, _ string) error {
	select {
	case <-p.ready:
		p.sent <- data[0]
		return nil
	case <-p.in:
		return net.ErrClosed
	}
}

func TestUDPBufferOwnershipAndShutdownDuringSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := &numberedPackets{packetPipe: &packetPipe{in: make(chan net.Addr)}}
		peer := &slowSender{
			udpPeer: &udpPeer{in: make(chan []byte)},
			ready:   make(chan struct{}), sent: make(chan byte),
		}
		tunnel := &UDPTunnel{Remote: "echo.test:53", HyClient: &tunnelClient{udp: peer}}
		tunnel.EnableDiagnostics()
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(pc) }()
		const count = 3 * (udpQueueSize + 2)
		go func() {
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42}
			for range count + 1 {
				pc.in <- addr
			}
		}()

		// Let the reader fill the queue before each Send reads its buffer.
		for i := range count {
			synctest.Wait()
			peer.ready <- struct{}{}
			require.Equal(t, byte(i), <-peer.sent)
		}
		synctest.Wait() // final Send is blocked until the session closes
		close(pc.in)
		require.ErrorIs(t, <-done, net.ErrClosed)
		require.Equal(t, SessionSnapshot{Started: 1, Shutdowns: 1}, tunnel.Snapshot())
	})
}
