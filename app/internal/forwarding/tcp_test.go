package forwarding

import (
	"crypto/rand"
	"io"
	"net"
	"testing"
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
