package realm

import (
	"context"
	"io"
	"math"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRealmAddressBoundaries(t *testing.T) {
	for _, suffix := range []string{
		"host:/id", "host:0/id", "host:1:2/id", "host:abc/id", "host:1-3/id",
		"[host]/id", "[127.0.0.1]/id", "2001:db8::1/id", "[::1]:/id",
		"[fe80::1%25en0]]:443/id", ".host/id", "host..name/id",
		"host/id?", "host/id#", "host/id?lport=%zz", "host/id?lport=1;bad",
		"host/id?lport=%2B1", "host/id?lport=1-2", "host/id?lport=1&bad=%",
		"host/%2E%2E", "host/id%0A",
	} {
		t.Run(suffix, func(t *testing.T) {
			_, err := ParseAddr("realm://private-token@" + suffix)
			require.ErrorIs(t, err, ErrInvalidAddr)
			require.NotContains(t, err.Error(), "private-token")
		})
	}
	_, err := ParseAddr("realm://tok%0Den@host/id")
	require.ErrorIs(t, err, ErrInvalidAddr)
	a, err := ParseAddr("realm://t@[fe80::1%25en0]:1/id?lport=65535&stun=a&stun=b")
	require.NoError(t, err)
	require.Equal(t, "[fe80::1%en0]:1", a.HostPort)
	require.Equal(t, 65535, a.LocalPort)
	require.Equal(t, []string{"a", "b"}, a.Params["stun"])
	a, err = ParseAddr("realm://t@host:65535/id?lport=1")
	require.NoError(t, err)
	require.Equal(t, 1, a.LocalPort)
	require.Equal(t, "65535", a.Port)
}

type addressGateway struct {
	testGateway
	ip       net.IP
	onLookup func()
}

func (g *addressGateway) GetExternalAddress() (net.IP, error) {
	if g.onLookup != nil {
		g.onLookup()
	}
	return g.ip, nil
}

func TestPortMapperRejectsStaleAddress(t *testing.T) {
	for _, port := range []int{-1, 0, 65536} {
		_, err := NewPortMapper(t.Context(), port, PortMapConfig{})
		require.ErrorIs(t, err, ErrInvalidPortMapConfig)
	}
	g := &addressGateway{ip: net.IPv4(10, 0, 0, 1)}
	g.port = 1
	m := &PortMapper{gateway: g, config: PortMapConfig{Timeout: time.Second}}
	_, err := m.Renew(t.Context())
	require.NoError(t, err)
	old := m.ExternalAddr()
	for _, ip := range []string{"::1", "0.0.0.0", "::ffff:224.0.0.1", "ff02::1", "255.255.255.255", "fe80::1"} {
		g.ip = net.ParseIP(ip)
		changed, err := m.Renew(t.Context())
		require.Error(t, err, ip)
		require.False(t, changed)
		require.Equal(t, old, m.ExternalAddr())
	}
	g.ip = net.IPv4(10, 0, 0, 2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g.onLookup = cancel
	changed, err := m.Renew(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, changed)
	require.Equal(t, old, m.ExternalAddr())
	g.onLookup = func() { t.Fatal("已取消的续订不应查询网关") }
	_, err = m.Renew(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, g.deletes.Load())
}

func TestPortMapperLeaseAndRollback(t *testing.T) {
	for _, lifetime := range []time.Duration{time.Millisecond, (math.MaxUint32 + 1) * time.Second} {
		_, err := PortMapConfig{Lifetime: lifetime}.withDefaults()
		require.ErrorIs(t, err, ErrInvalidPortMapConfig)
	}
	for _, lifetime := range []time.Duration{0, time.Second, math.MaxUint32 * time.Second} {
		_, err := PortMapConfig{Lifetime: lifetime}.withDefaults()
		require.NoError(t, err)
	}
	synctest.Test(t, func(t *testing.T) {
		g := &addressGateway{ip: net.IPv4(10, 0, 0, 1)}
		g.port = 65535
		g.onLookup = func() { time.Sleep(2 * time.Second) }
		m := &PortMapper{gateway: g, config: PortMapConfig{Timeout: time.Second}}
		changed, err := m.renew(t.Context(), true)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.False(t, changed)
		require.False(t, m.ExternalAddr().IsValid())
		require.Equal(t, int32(1), g.deletes.Load())
	})
}

func TestPunchAttemptAfterClose(t *testing.T) {
	conn, err := NewPunchPacketConn(&packetScript{}, 1)
	require.NoError(t, err)
	require.NoError(t, conn.AddPunchAttempt("first", testPunchMetadata()))
	require.ErrorIs(t, conn.Close(), io.ErrClosedPipe)
	require.ErrorIs(t, conn.AddPunchAttempt("next", testPunchMetadata()), net.ErrClosed)
	require.Empty(t, conn.attempts)
}

func TestServerPunchCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &packetScript{writes: []error{nil, nil}}
		conn, err := NewPunchPacketConn(c, 1)
		require.NoError(t, err)
		defer conn.Close()
		parent, stop := context.WithCancel(t.Context())
		defer stop()
		p, err := NewServerPuncher(parent, conn)
		require.NoError(t, err)
		respond := func(ctx context.Context) error {
			_, err := p.Respond(ctx, "id", nil, []netip.AddrPort{fixturePeer}, testPunchMetadata(), PunchConfig{})
			return err
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, respond(ctx), context.Canceled)
		require.Len(t, c.writes, 2)
		done := make(chan error, 1)
		go func() { done <- respond(t.Context()) }()
		synctest.Wait()
		require.Len(t, c.writes, 1)
		stop()
		synctest.Wait()
		require.Len(t, done, 1)
		require.ErrorIs(t, <-done, context.Canceled)
		require.Empty(t, conn.attempts)
		require.Empty(t, p.attempts)
		require.ErrorIs(t, respond(t.Context()), context.Canceled)
		require.Len(t, c.writes, 1)
	})
}

type interruptiblePunchConn struct {
	packetScript
	wake     chan struct{}
	deadline time.Time
}

func (c *interruptiblePunchConn) SetReadDeadline(d time.Time) error {
	c.deadline = d
	if !d.IsZero() && !d.After(time.Now()) {
		close(c.wake)
	}
	return nil
}

func (c *interruptiblePunchConn) ReadFrom([]byte) (int, net.Addr, error) {
	select {
	case <-c.wake:
	case <-time.After(time.Minute):
	}
	return 0, nil, context.DeadlineExceeded
}

func TestPunchInterruptsReadOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &interruptiblePunchConn{wake: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := Punch(ctx, c, nil, []netip.AddrPort{fixturePeer}, testPunchMetadata(), PunchConfig{Interval: time.Minute, Timeout: time.Hour})
			done <- err
		}()
		synctest.Wait()
		require.False(t, c.deadline.IsZero())
		start := time.Now()
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.Zero(t, time.Since(start))
		require.True(t, c.deadline.IsZero())
	})
}
