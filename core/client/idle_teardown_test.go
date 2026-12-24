package client

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"
)

// Lose outbound packets after authentication so keepalives cannot elicit a reply.
type silentPacketConn struct {
	net.PacketConn
	silent atomic.Bool
	closes atomic.Int32
	closed chan struct{}
}

func (p *silentPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p.silent.Load() {
		return len(b), nil
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *silentPacketConn) Close() error {
	err := p.PacketConn.Close()
	if p.closes.Add(1) == 1 {
		close(p.closed)
	}
	return err
}

func TestIdleTimeoutReleasesClientSocket(t *testing.T) {
	cfg, err := loopbackConfig(t)()
	require.NoError(t, err)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = socket.Close() }()
	p := &silentPacketConn{PacketConn: socket, closed: make(chan struct{})}
	cfg.ConnFactory = &nilPacketFactory{packet: p}
	cfg.QUICConfig.MaxIdleTimeout = 4 * time.Second
	cfg.QUICConfig.DisableChromeParrot = true
	cfg.QUICConfig.DisablePathMTUDiscovery = true
	c, _, err := NewClient(cfg)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	session, err := c.UDP()
	require.NoError(t, err)
	raw := c.(*clientImpl)
	require.Equal(t, 10*time.Second, raw.conn.Config().KeepAlivePeriod)
	p.silent.Store(true)
	select {
	case <-raw.conn.Context().Done():
		require.ErrorAs(t, context.Cause(raw.conn.Context()), new(*quic.IdleTimeoutError))
	case <-time.After(20 * time.Second):
		t.Fatal("silent connection did not time out")
	}
	// No explicit Close or new request should be needed to release the socket.
	select {
	case <-p.closed:
	case <-time.After(time.Second):
		t.Fatal("idle connection retained its packet socket")
	}
	_, _, err = session.Receive()
	require.ErrorIs(t, err, io.EOF)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _ = c.Close() })
	}
	wg.Wait()
	require.Equal(t, int32(1), p.closes.Load())
	require.Equal(t, CloseTransport, raw.Diagnostics().LastCloseReason)
	require.Equal(t, UDPCloseCounts{Transport: 1}, raw.Diagnostics().UDPClosed)
}

func TestIdleSnapshotMatchesTransport(t *testing.T) {
	newConfig := loopbackConfig(t)
	for _, disable := range []bool{false, true} {
		cfg, err := newConfig()
		require.NoError(t, err)
		cfg.QUICConfig = QUICConfig{MaxIdleTimeout: 4 * time.Second, KeepAlivePeriod: 60 * time.Second, DisableChromeParrot: disable}
		snapshot := cfg.Snapshot()
		c, _, err := NewClient(cfg)
		require.NoError(t, err)
		transport := c.(*clientImpl).conn.Config()
		require.NoError(t, c.Close())
		require.Equal(t, transport.MaxIdleTimeout, snapshot.MaxIdleTimeout)
		require.Equal(t, transport.KeepAlivePeriod, snapshot.KeepAlivePeriod)
		require.Equal(t, 4*time.Second, cfg.QUICConfig.MaxIdleTimeout)
	}
}
