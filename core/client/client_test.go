package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/quic-go"
	"github.com/apernet/hysteria/core/v2/server"
)

type blockingFactory struct {
	entered, release chan struct{}
	packet           net.PacketConn
}

func (f *blockingFactory) New(net.Addr) (net.PacketConn, error) {
	close(f.entered)
	<-f.release
	return f.packet, nil
}

// Only Close is valid on a socket delivered after cancellation.
type latePacketConn struct {
	net.PacketConn
	closes int
}

func (p *latePacketConn) Close() error {
	p.closes++
	return nil
}

type failingFactory struct{ err error }

func (f failingFactory) New(net.Addr) (net.PacketConn, error) { return nil, f.err }

func TestPacketFactoryErrorClassification(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		kind coreErrs.Kind
	}{
		{"socket", net.ErrClosed, coreErrs.KindConnect},
		{"classified", fmt.Errorf("factory: %w", &coreErrs.ConfigError{Field: "socket"}), coreErrs.KindConfig},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, info, err := NewClient(&Config{ServerAddr: &net.UDPAddr{Port: 443}, ConnFactory: failingFactory{tt.err}})
			require.Nil(t, c)
			require.Nil(t, info)
			require.ErrorIs(t, err, tt.err)
			require.Equal(t, tt.kind, coreErrs.Classify(err).Kind)
		})
	}
}

func TestCanceledBeforePacketFactory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, info, err := newClient(ctx, &Config{ServerAddr: &net.UDPAddr{Port: 443}, ConnFactory: unusedFactory{}})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, c)
	require.Nil(t, info)
}

func TestCloseDuringPacketFactory(t *testing.T) {
	p := &latePacketConn{}
	f := &blockingFactory{entered: make(chan struct{}), release: make(chan struct{}), packet: p}
	c, err := NewReconnectableClient(func() (*Config, error) {
		return &Config{ServerAddr: &net.UDPAddr{Port: 443}, ConnFactory: f}, nil
	}, nil, true)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := c.UDP()
		done <- err
	}()
	<-f.entered
	require.NoError(t, c.Close())
	close(f.release)
	err = <-done
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, p.closes)
}

type testAuthenticator struct{ reject bool }

func (a testAuthenticator) Authenticate(net.Addr, string, uint64) (bool, string) {
	return !a.reject, "test"
}

func loopbackConfig(t *testing.T) func() (*Config, error) {
	t.Helper()
	return loopbackServer(t, &server.Config{Authenticator: testAuthenticator{}})
}

func loopbackServer(t *testing.T, cfg *server.Config) func() (*Config, error) {
	t.Helper()
	const fixtures = "../internal/integration_tests/"
	cert, err := tls.LoadX509KeyPair(fixtures+"test.crt", fixtures+"test.key")
	require.NoError(t, err)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = socket.Close() })
	cfg.Conn = socket
	cfg.TLSConfig.Certificates = []tls.Certificate{cert}
	s, err := server.NewServer(cfg)
	require.NoError(t, err)
	stopped := make(chan struct{})
	t.Cleanup(func() {
		_ = s.Close()
		<-stopped
	})
	go func() {
		defer close(stopped)
		_ = s.Serve()
	}()

	return func() (*Config, error) {
		return &Config{ServerAddr: socket.LocalAddr(), TLSConfig: TLSConfig{InsecureSkipVerify: true}}, nil
	}
}

func TestNilClientCertificate(t *testing.T) {
	cfg, err := loopbackServer(t, &server.Config{
		Authenticator: testAuthenticator{},
		TLSConfig:     server.TLSConfig{ClientCAs: x509.NewCertPool()},
	})()
	require.NoError(t, err)
	cfg.QUICConfig.DisableChromeParrot = true
	var called atomic.Bool
	cfg.TLSConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		called.Store(true)
		return nil, nil
	}
	c, info, err := NewClient(cfg)
	require.ErrorAs(t, err, &coreErrs.ConnectError{})
	require.Nil(t, c)
	require.Nil(t, info)
	require.True(t, called.Load(), "server did not request a client certificate")
}

func TestAuthRejectionReleasesRequest(t *testing.T) {
	before := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, before) })
	cfg, err := loopbackServer(t, &server.Config{Authenticator: testAuthenticator{reject: true}})()
	require.NoError(t, err)
	c, _, err := NewClient(cfg)
	require.ErrorAs(t, err, &coreErrs.AuthError{})
	require.Nil(t, c)
}

func TestClientStatsAndClose(t *testing.T) {
	var callback ClientStats
	c, err := NewReconnectableClient(loopbackConfig(t), func(c Client, _ *HandshakeInfo, _ int) {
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
	var opened int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _ = raw.Close() })
		wg.Go(func() { _ = c.Close() })
		wg.Go(func() {
			d, ok := Snapshot(c)
			if !ok || d.Closed && (d.Connected || d.UDPEnabled || d.UDPSessions != 0) {
				t.Errorf("inconsistent snapshot during reconnectable client close: %+v", d)
			}
		})
		wg.Go(func() {
			d, ok := Snapshot(raw)
			if !ok || d.LastCloseReason == CloseTransport || (d.UDPClosed.Client > 0 && !d.Closed) {
				t.Errorf("inconsistent snapshot during client close: %+v", d)
			}
		})
		wg.Go(func() {
			if _, err := raw.UDP(); err == nil {
				mu.Lock()
				opened++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	require.Equal(t, ClientStats{Connections: 1, Closed: true}, stats.Stats())
	require.Equal(t, stats.Stats(), raw.(StatsProvider).Stats())
	d := c.(DiagnosticsProvider).Diagnostics()
	require.Equal(t, CloseClient, d.LastCloseReason)
	require.Equal(t, UDPCloseCounts{Session: 1, Client: uint64(opened + 1)}, d.UDPClosed)
	require.Equal(t, d, raw.(DiagnosticsProvider).Diagnostics())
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

type blockingAuthenticator struct {
	entered, release chan struct{}
}

func (a blockingAuthenticator) Authenticate(net.Addr, string, uint64) (bool, string) {
	close(a.entered)
	<-a.release
	return true, "test"
}

func TestCloseDuringAuthentication(t *testing.T) {
	auth := blockingAuthenticator{make(chan struct{}), make(chan struct{})}
	cfg, err := loopbackServer(t, &server.Config{Authenticator: auth})()
	require.NoError(t, err)
	defer close(auth.release)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	p := &silentPacketConn{PacketConn: socket, closed: make(chan struct{})}
	cfg.ConnFactory = &nilPacketFactory{packet: p}
	c, err := NewReconnectableClient(func() (*Config, error) { return cfg, nil }, nil, true)
	require.NoError(t, err)
	defer c.Close()

	done := make(chan error, 3)
	dial := func() {
		_, err := c.TCP("test:80")
		done <- err
	}
	go dial()
	select {
	case <-auth.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("authentication did not start")
	}
	go dial()
	go func() {
		_, err := c.UDP()
		done <- err
	}()
	require.NoError(t, c.Close())
	// Keep the server blocked until all three calls and the socket have exited.
	timeout := time.After(2 * time.Second)
	for range 3 {
		select {
		case err := <-done:
			require.ErrorAs(t, err, &coreErrs.ClosedError{})
		case <-timeout:
			t.Fatal("Close did not cancel authentication")
		}
	}
	require.Equal(t, int32(1), p.closes.Load())
	d := c.(DiagnosticsProvider).Diagnostics()
	require.True(t, d.Closed)
	require.Zero(t, d.Connections)
	require.Equal(t, uint64(1), d.Attempts)
}

func TestWrapIfConnectionClosedStreamLimit(t *testing.T) {
	require.NoError(t, wrapIfConnectionClosed(nil))
	for _, err := range []error{
		&quic.StreamLimitReachedError{},
		quic.StreamLimitReachedError{},
		fmt.Errorf("open stream: %w", &quic.StreamLimitReachedError{}),
	} {
		require.Equal(t, err, wrapIfConnectionClosed(err))
	}

	err := errors.New("connection lost")
	require.Equal(t, coreErrs.ClosedError{Err: err}, wrapIfConnectionClosed(err))
}
