package realm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/libp2p/go-nat"
)

const (
	defaultPortMapTimeout  = 10 * time.Second
	defaultPortMapLifetime = 10 * time.Minute

	portMapDescription = "hysteria-realm"
	portMapProtocol    = "udp"
)

var ErrInvalidPortMapConfig = errors.New("invalid port mapping config")

type PortMapConfig struct {
	Timeout  time.Duration
	Lifetime time.Duration
}

func (c PortMapConfig) withDefaults() (PortMapConfig, error) {
	if c.Timeout == 0 {
		c.Timeout = defaultPortMapTimeout
	}
	if c.Timeout < 0 {
		return c, fmt.Errorf("%w: timeout must not be negative", ErrInvalidPortMapConfig)
	}
	if c.Lifetime == 0 {
		c.Lifetime = defaultPortMapLifetime
	}
	if c.Lifetime < 0 {
		return c, fmt.Errorf("%w: lifetime must not be negative", ErrInvalidPortMapConfig)
	}
	return c, nil
}

// PortMapper maintains a UDP port mapping on the local gateway via UPnP or
// NAT-PMP. It does not renew the mapping by itself; the caller is expected
// to call Renew periodically (typically every Lifetime/2).
type PortMapper struct {
	gateway      nat.NAT
	internalPort int
	config       PortMapConfig

	// The gateway maintains an unprotected map of ports. Serialize its
	// operations, but keep ExternalAddr available during network I/O.
	op     chan struct{}
	mapped bool

	mu           sync.Mutex
	externalAddr netip.AddrPort
	expires      time.Time
	cancel       context.CancelFunc
	closed       bool
	closeOnce    sync.Once
	closeErr     error
}

// NewPortMapper discovers the local gateway and maps internalPort for UDP.
// Discovery and mapping each get a separate config.Timeout budget.
func NewPortMapper(ctx context.Context, internalPort int, config PortMapConfig) (*PortMapper, error) {
	return newPortMapper(ctx, internalPort, config, nat.DiscoverGateway)
}

func newPortMapper(ctx context.Context, internalPort int, config PortMapConfig, discover func(context.Context) (nat.NAT, error)) (*PortMapper, error) {
	if internalPort <= 0 || internalPort > 65535 {
		return nil, fmt.Errorf("%w: invalid internal port %d", ErrInvalidPortMapConfig, internalPort)
	}
	config, err := config.withDefaults()
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	discoverCtx, cancel := context.WithTimeout(ctx, config.Timeout)
	gateway, err := discover(discoverCtx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("gateway discovery failed: %w", err)
	}

	m := &PortMapper{
		gateway:      gateway,
		internalPort: internalPort,
		config:       config,
		op:           make(chan struct{}, 1),
	}
	if _, err := m.Renew(ctx); err != nil {
		// Add may have succeeded even if reading the address failed.
		return nil, errors.Join(err, m.Close())
	}
	return m, nil
}

// Renew (re-)requests the port mapping and refreshes the external address.
// It reports whether the external address changed since the last call.
func (m *PortMapper) Renew(ctx context.Context) (bool, error) {
	opCtx, cancel := context.WithTimeout(ctx, m.config.Timeout)
	defer cancel()
	select {
	case m.op <- struct{}{}:
		defer func() { <-m.op }()
	case <-opCtx.Done():
		return false, opCtx.Err()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false, net.ErrClosed
	}
	m.cancel = cancel
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.cancel = nil
		m.mu.Unlock()
	}()

	externalPort, err := retryTimeout(opCtx, func() (int, error) {
		return m.gateway.AddPortMapping(opCtx, portMapProtocol, m.internalPort, portMapDescription, m.config.Lifetime)
	})
	if err != nil {
		return false, fmt.Errorf("add port mapping failed: %w", err)
	}
	m.mapped = true
	expires := time.Now().Add(m.config.Lifetime)
	if externalPort <= 0 || externalPort > 65535 {
		return false, errors.New("网关返回的外部端口无效")
	}
	externalIP, err := retryTimeout(opCtx, m.gateway.GetExternalAddress)
	if err != nil {
		return false, fmt.Errorf("get external address failed: %w", err)
	}
	addr, ok := netip.AddrFromSlice(externalIP)
	addr = addr.Unmap()
	if !ok || addr.IsUnspecified() || addr.IsLoopback() {
		return false, errors.New("网关返回的外部地址不可用")
	}
	externalAddr := netip.AddrPortFrom(addr, uint16(externalPort))

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := opCtx.Err(); err != nil {
		return false, err
	}
	changed := externalAddr != m.externalAddr
	m.externalAddr = externalAddr
	m.expires = expires
	return changed, nil
}

// Retry a timeout once, sharing the caller's budget. Never retry a
// successful add when only the subsequent external address lookup failed.
func retryTimeout[T any](ctx context.Context, op func() (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	v, err := op()
	if err == nil || !isTimeout(err) || ctx.Err() != nil {
		return v, err
	}
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-time.After(100 * time.Millisecond):
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		return op()
	}
}

// ExternalAddr returns the gateway's external IP and the mapped external port.
func (m *PortMapper) ExternalAddr() netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !time.Now().Before(m.expires) {
		return netip.AddrPort{}
	}
	return m.externalAddr
}

// InternalPort returns the mapped local UDP port.
func (m *PortMapper) InternalPort() int {
	return m.internalPort
}

// Lifetime returns the effective mapping lease duration.
func (m *PortMapper) Lifetime() time.Duration {
	return m.config.Lifetime
}

// GatewayType returns the protocol used to talk to the gateway ("UPnP" or "NAT-PMP").
func (m *PortMapper) GatewayType() string {
	return m.gateway.Type()
}

// Close removes the port mapping from the gateway. Best-effort.
func (m *PortMapper) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		if m.cancel != nil {
			m.cancel()
		}
		m.mu.Unlock()

		m.op <- struct{}{}
		defer func() { <-m.op }()
		if m.mapped {
			ctx, cancel := context.WithTimeout(context.Background(), m.config.Timeout)
			defer cancel()
			m.closeErr = m.gateway.DeletePortMapping(ctx, portMapProtocol, m.internalPort)
		}
	})
	return m.closeErr
}
