package forwarding

import (
	"crypto/rand"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/internal/utils_test"
)

func TestTCPTunnel(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	tunnel := &TCPTunnel{HyClient: &utils_test.MockEchoHyClient{}, Remote: "echo.test:80"}
	done := make(chan error, 1)
	go func() { done <- tunnel.Serve(l) }()
	t.Cleanup(func() { stopTunnel(t, l, done) })
	testEcho(t, l.Addr())
}

func stopTunnel(t *testing.T, listener io.Closer, done <-chan error) {
	t.Helper()
	require.NoError(t, listener.Close())
	select {
	case err := <-done:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(5 * time.Second):
		t.Fatal("等待转发服务退出超时")
	}
}

func testEcho(t *testing.T, addr net.Addr) {
	t.Helper()
	for range 10 {
		conn, err := net.DialTimeout(addr.Network(), addr.String(), 5*time.Second)
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		data := make([]byte, 1024)
		_, _ = rand.Read(data)
		n, err := conn.Write(data)
		require.NoError(t, err)
		require.Equal(t, len(data), n)
		recv := make([]byte, len(data))
		if addr.Network() == "tcp" {
			n, err = io.ReadFull(conn, recv)
		} else {
			n, err = conn.Read(recv)
		}
		require.NoError(t, err)
		require.Equal(t, data, recv[:n])
		require.NoError(t, conn.Close())
	}
}

type partialTCPClient struct{ *tunnelClient }

func (c partialTCPClient) TCP(string) (net.Conn, error) { return c.tcp, io.ErrUnexpectedEOF }

func TestTCPFailedDialClosesPartialResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rc, upstream := net.Pipe()
		defer func() { _ = upstream.Close() }()
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		l := pipeListener{in: make(chan net.Conn)}
		log := make(events, 1)
		tunnel := &TCPTunnel{
			HyClient: partialTCPClient{&tunnelClient{tcp: rc}},
			Remote:   "echo.test:80", EventLogger: log,
		}
		tunnel.EnableDiagnostics()
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(l) }()
		l.in <- local
		require.ErrorIs(t, log.next(t), io.ErrUnexpectedEOF)
		for _, conn := range []net.Conn{upstream, peer} {
			_, err := conn.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		}
		close(l.in)
		require.ErrorIs(t, <-done, net.ErrClosed)
		require.Equal(t, SessionSnapshot{Started: 1, DialErrors: 1}, tunnel.Snapshot())
	})
}

func TestTCPConcurrentDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := pipeListener{in: make(chan net.Conn)}
		tunnel := &TCPTunnel{HyClient: &utils_test.MockEchoHyClient{}, Remote: "echo.test:80"}
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(l) }()
		connect := func() net.Conn {
			local, peer := net.Pipe()
			l.in <- local
			return peer
		}
		early := connect()
		synctest.Wait()
		require.Zero(t, tunnel.Snapshot())
		tunnel.EnableDiagnostics()
		require.NoError(t, early.Close())

		for range 8 {
			go func() {
				tunnel.EnableDiagnostics()
				_ = tunnel.Snapshot()
			}()
			peer := connect()
			defer func() { _ = peer.Close() }()
		}
		synctest.Wait()
		active := tunnel.Snapshot()
		require.Equal(t, SessionSnapshot{Started: 8, Active: 8}, active)
		require.NoError(t, connect().Close())
		synctest.Wait()
		close(l.in)
		require.ErrorIs(t, <-done, net.ErrClosed)
		require.Equal(t, SessionSnapshot{Started: 9, Completed: 1, Shutdowns: 8}, tunnel.Snapshot())
		require.Equal(t, uint64(8), active.Active)
	})
}
