package client

import (
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/server"
)

type testAuthenticator struct{}

func (testAuthenticator) Authenticate(net.Addr, string, uint64) (bool, string) {
	return true, "test"
}

func TestClientStatsAndClose(t *testing.T) {
	const fixtures = "../internal/integration_tests/"
	cert, err := tls.LoadX509KeyPair(fixtures+"test.crt", fixtures+"test.key")
	require.NoError(t, err)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	s, err := server.NewServer(&server.Config{
		Conn:          socket,
		TLSConfig:     server.TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator: testAuthenticator{},
	})
	require.NoError(t, err)
	stopped := make(chan struct{})
	defer func() {
		_ = s.Close()
		<-stopped
	}()
	go func() {
		defer close(stopped)
		_ = s.Serve()
	}()

	config := func() (*Config, error) {
		return &Config{ServerAddr: socket.LocalAddr(), TLSConfig: TLSConfig{InsecureSkipVerify: true}}, nil
	}
	var callback ClientStats
	c, err := NewReconnectableClient(config, func(c Client, _ *HandshakeInfo, _ int) {
		callback = c.(StatsProvider).Stats()
	}, true)
	require.NoError(t, err)
	defer c.Close()
	stats := c.(StatsProvider)
	require.Zero(t, stats.Stats())
	u, err := c.UDP()
	require.NoError(t, err)
	require.Equal(t, ClientStats{Connected: true, Connections: 1, UDPEnabled: true}, callback)
	before := stats.Stats()
	require.Equal(t, 1, before.UDPSessions)
	other, err := c.UDP()
	require.NoError(t, err)
	require.Equal(t, 2, stats.Stats().UDPSessions)
	require.Equal(t, 1, before.UDPSessions)
	require.NoError(t, other.Close())
	require.Equal(t, before, stats.Stats())

	// A rejected stream must not take the UDP session down with it.
	_, err = c.TCP("")
	require.Error(t, err)
	require.Equal(t, before, stats.Stats())

	raw := c.(*reconnectableClientImpl).client
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _ = raw.Close() })
		wg.Go(func() { _ = c.Close() })
		wg.Go(func() { _ = stats.Stats() })
		wg.Go(func() { _, _ = raw.UDP() })
	}
	wg.Wait()
	require.Equal(t, ClientStats{Connections: 1, Closed: true}, stats.Stats())
	require.Equal(t, stats.Stats(), raw.(StatsProvider).Stats())
	_, err = raw.UDP()
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	_, _, err = u.Receive()
	require.ErrorIs(t, err, io.EOF)
}

func TestCloseCancelsHandshake(t *testing.T) {
	// A silent local endpoint holds the handshake open until Close cancels it.
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer peer.Close()
	c, err := NewReconnectableClient(func() (*Config, error) {
		return &Config{ServerAddr: peer.LocalAddr(), TLSConfig: TLSConfig{InsecureSkipVerify: true}}, nil
	}, nil, true)
	require.NoError(t, err)
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		_, err := c.UDP()
		done <- err
	}()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, _, err = peer.ReadFrom(make([]byte, 2048))
	require.NoError(t, err)
	require.True(t, c.(StatsProvider).Stats().Connecting)
	require.NoError(t, c.Close())
	select {
	case err := <-done:
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
	case <-time.After(2 * time.Second):
		t.Fatal("handshake did not exit after Close")
	}
}
