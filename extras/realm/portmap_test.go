package realm

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-nat"
	"github.com/stretchr/testify/require"
)

type mappingGateway struct {
	nat.NAT
	add                    func(context.Context) (int, error)
	lookup                 func() (net.IP, error)
	adds, lookups, deletes int
	deleteErr              error
}

func (g *mappingGateway) discover(context.Context) (nat.NAT, error) { return g, nil }

func (g *mappingGateway) AddPortMapping(ctx context.Context, protocol string, port int, desc string, lifetime time.Duration) (int, error) {
	g.adds++
	if protocol != "udp" || port != 1234 || desc != portMapDescription || lifetime != defaultPortMapLifetime {
		return 0, errors.New("映射参数错误")
	}
	if g.add != nil {
		return g.add(ctx)
	}
	return 4321, nil
}

func (g *mappingGateway) GetExternalAddress() (net.IP, error) {
	g.lookups++
	if g.lookup != nil {
		return g.lookup()
	}
	return net.IPv4(192, 0, 2, 1), nil
}

func (g *mappingGateway) DeletePortMapping(ctx context.Context, protocol string, port int) error {
	g.deletes++
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil || protocol != "udp" || port != 1234 {
		return errors.New("清理参数错误")
	}
	return g.deleteErr
}

func TestPortMapperRejectsInvalidConfigBeforeDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		port   int
		config PortMapConfig
	}{
		{"zero", 0, PortMapConfig{}},
		{"overflow", 65536, PortMapConfig{}},
		{"timeout", 1234, PortMapConfig{Timeout: -1}},
		{"lifetime", 1234, PortMapConfig{Lifetime: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newPortMapper(t.Context(), tc.port, tc.config, nil)
			require.ErrorIs(t, err, ErrInvalidPortMapConfig)
		})
	}
}

func TestPortMapperRollsBackPartialMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		port int
		ip   net.IP
		err  error
	}{
		{"port zero", 0, nil, nil},
		{"port overflow", 65536, nil, nil},
		{"lookup failed", 4321, nil, nat.ErrNoExternalAddress},
		{"loopback", 4321, net.IPv6loopback, nil},
		{"unspecified", 4321, net.IPv4zero, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &mappingGateway{
				add:    func(context.Context) (int, error) { return tc.port, nil },
				lookup: func() (net.IP, error) { return tc.ip, tc.err },
			}
			m, err := newPortMapper(t.Context(), 1234, PortMapConfig{}, g.discover)
			require.Error(t, err)
			require.Nil(t, m)
			require.Equal(t, 1, g.deletes)
			require.Equal(t, 1, g.adds)
		})
	}
}

func TestPortMapperRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &mappingGateway{}
		m, err := newPortMapper(t.Context(), 1234, PortMapConfig{}, g.discover)
		require.NoError(t, err)
		defer m.Close()
		require.Equal(t, 10*time.Minute, m.Lifetime())
		require.Equal(t, uint16(4321), m.ExternalAddr().Port())
		changed, err := m.Renew(t.Context())
		require.NoError(t, err)
		require.False(t, changed)

		g.add = func(context.Context) (int, error) { return 4322, nil }
		g.lookup = func() (net.IP, error) {
			if g.lookups == 3 {
				return nil, context.DeadlineExceeded
			}
			return net.IPv4(192, 0, 2, 2), nil
		}
		changed, err = m.Renew(t.Context())
		require.NoError(t, err)
		require.True(t, changed)
		require.Equal(t, 3, g.adds)
		require.Equal(t, 4, g.lookups)
		require.Equal(t, uint16(4322), m.ExternalAddr().Port())

		g.add = func(context.Context) (int, error) { return 0, context.DeadlineExceeded }
		changed, err = m.Renew(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.False(t, changed)
		require.Equal(t, 5, g.adds)
		require.Equal(t, uint16(4322), m.ExternalAddr().Port())
		<-time.After(m.Lifetime())
		require.False(t, m.ExternalAddr().IsValid())
	})
}

func TestPortMapperRetryBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &mappingGateway{add: func(context.Context) (int, error) {
			return 0, context.DeadlineExceeded
		}}
		_, err := newPortMapper(t.Context(), 1234, PortMapConfig{Timeout: time.Millisecond}, g.discover)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 1, g.adds)
		require.Zero(t, g.deletes)
	})
}

func TestPortMapperCloseDuringRenew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &mappingGateway{deleteErr: errors.New("删除失败")}
		m, err := newPortMapper(t.Context(), 1234, PortMapConfig{}, g.discover)
		require.NoError(t, err)
		started := make(chan struct{})
		g.add = func(ctx context.Context) (int, error) {
			close(started)
			<-ctx.Done()
			return 0, ctx.Err()
		}
		renewed := make(chan error, 2)
		renew := func() {
			_, err := m.Renew(t.Context())
			renewed <- err
		}
		go renew()
		<-started
		require.True(t, m.ExternalAddr().IsValid())
		go renew()
		closed := make(chan error, 2)
		for range 2 {
			go func() { closed <- m.Close() }()
		}
		for range 2 {
			require.ErrorIs(t, <-closed, g.deleteErr)
		}
		for range 2 {
			err := <-renewed
			require.True(t, errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed))
		}
		require.Equal(t, 1, g.deletes)
		require.Equal(t, 2, g.adds)
		require.False(t, m.ExternalAddr().IsValid())
		_, err = m.Renew(t.Context())
		require.ErrorIs(t, err, net.ErrClosed)
	})
}

func TestPortMapperCanceledRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &mappingGateway{}
		m, err := newPortMapper(t.Context(), 1234, PortMapConfig{}, g.discover)
		require.NoError(t, err)
		defer m.Close()
		// Gateway address lookup has no context. A queued renewal must
		// still respect its own deadline, and late results must be dropped.
		release := make(chan struct{})
		g.lookup = func() (net.IP, error) {
			<-release
			return net.IPv4(192, 0, 2, 2), nil
		}
		before := m.ExternalAddr()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := m.Renew(ctx)
			result <- err
		}()
		synctest.Wait()
		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		_, err = m.Renew(short)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		cancel()
		close(release)
		require.ErrorIs(t, <-result, context.Canceled)
		require.True(t, m.ExternalAddr() == before)
		require.Equal(t, 2, g.adds)
	})
}
