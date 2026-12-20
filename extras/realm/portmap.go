package realm

import (
	"context"
	"errors"
	"fmt"
	"math"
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
	// Gateways encode the lease in whole uint32 seconds. A zero lease can
	// mean deletion or a permanent mapping, depending on the protocol.
	if c.Lifetime < time.Second || c.Lifetime/time.Second > math.MaxUint32 {
		return c, fmt.Errorf("%w: 映射租期超出有效范围", ErrInvalidPortMapConfig)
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

	// Serialize gateway operations separately so ExternalAddr stays nonblocking.
	opMu     sync.Mutex
	closed   bool
	closeErr error

	mu           sync.Mutex
	externalAddr netip.AddrPort
}

// NewPortMapper discovers the local gateway and maps internalPort for UDP.
// Discovery and mapping each get config.Timeout. Gateway calls without
// context support can finish later, but their stale results are discarded.
func NewPortMapper(ctx context.Context, internalPort int, config PortMapConfig) (*PortMapper, error) {
	if internalPort <= 0 || internalPort > 65535 {
		return nil, fmt.Errorf("%w: invalid internal port %d", ErrInvalidPortMapConfig, internalPort)
	}
	config, err := config.withDefaults()
	if err != nil {
		return nil, err
	}

	discoverCtx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()
	if err := discoverCtx.Err(); err != nil {
		return nil, err
	}
	gateway, err := nat.DiscoverGateway(discoverCtx)
	if err != nil {
		return nil, fmt.Errorf("gateway discovery failed: %w", err)
	}
	if err := discoverCtx.Err(); err != nil {
		return nil, err
	}

	m := &PortMapper{
		gateway:      gateway,
		internalPort: internalPort,
		config:       config,
	}
	if _, err := m.renew(ctx, true); err != nil {
		return nil, err
	}
	return m, nil
}

// Renew (re-)requests the port mapping and refreshes the external address.
// It reports whether the external address changed since the last call.
func (m *PortMapper) Renew(ctx context.Context) (bool, error) {
	return m.renew(ctx, false)
}

func (m *PortMapper) renew(ctx context.Context, initial bool) (changed bool, err error) {
	opCtx, cancel := context.WithTimeout(ctx, m.config.Timeout)
	defer cancel()
	if err := opCtx.Err(); err != nil {
		return false, err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed {
		return false, net.ErrClosed
	}
	if err := opCtx.Err(); err != nil {
		return false, err
	}
	externalPort, err := m.gateway.AddPortMapping(opCtx, portMapProtocol, m.internalPort, portMapDescription, m.config.Lifetime)
	if err != nil {
		return false, fmt.Errorf("add port mapping failed: %w", err)
	}
	// A failed constructor leaves no owner to call Close. Never delete an
	// existing lease when a subsequent refresh fails.
	if initial {
		defer func() {
			if err != nil {
				_ = m.deleteMapping()
			}
		}()
	}
	if err := opCtx.Err(); err != nil {
		return false, err
	}
	if externalPort <= 0 || externalPort > 65535 {
		return false, fmt.Errorf("%w: 网关返回的端口无效", ErrInvalidPortMapConfig)
	}
	externalIP, err := m.gateway.GetExternalAddress()
	if ctxErr := opCtx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if err != nil {
		return false, fmt.Errorf("get external address failed: %w", err)
	}
	addr, ok := netip.AddrFromSlice(externalIP)
	if !ok || !addr.Unmap().IsGlobalUnicast() {
		return false, fmt.Errorf("gateway returned unusable external address: %s", externalIP)
	}
	externalAddr := netip.AddrPortFrom(addr.Unmap(), uint16(externalPort))

	m.mu.Lock()
	changed = externalAddr != m.externalAddr
	m.externalAddr = externalAddr
	m.mu.Unlock()
	return changed, nil
}

// ExternalAddr returns the gateway's external IP and the mapped external port.
func (m *PortMapper) ExternalAddr() netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed {
		return m.closeErr
	}
	m.closed = true
	m.closeErr = m.deleteMapping()
	return m.closeErr
}

func (m *PortMapper) deleteMapping() error {
	ctx, cancel := context.WithTimeout(context.Background(), m.config.Timeout)
	defer cancel()
	return m.gateway.DeletePortMapping(ctx, portMapProtocol, m.internalPort)
}
