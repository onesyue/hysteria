package cmd

import (
	"context"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/extras/v2/realm"
)

var realmPortMapJSON bool

func init() {
	for _, cmd := range []*cobra.Command{rootCmd, clientCmd, serverCmd} {
		cmd.Flags().BoolVar(&realmPortMapJSON, "realm-portmap-json", false, "Print redacted realm port mapping summaries as JSON lines")
	}
}

type realmPortMapStats struct {
	Phase    string `json:"phase"`
	Renewals uint64 `json:"renewals"`
	Failures uint64 `json:"failures"`
	Changes  uint64 `json:"changes"`
}

func (stats realmPortMapStats) report(err error) {
	if realmPortMapJSON && writeDiagnosticJSON(os.Stdout, stats, err) != nil {
		logger.Warn("failed to write realm port mapping summary")
	}
}

type realmPortMappingConfig struct {
	Enabled  bool          `mapstructure:"enabled"`
	Timeout  time.Duration `mapstructure:"timeout"`
	Lifetime time.Duration `mapstructure:"lifetime"`
}

func (config realmPortMappingConfig) valid(port int) bool {
	// Zero selects the library defaults. Gateway leases use uint32 seconds,
	// where truncation to zero can mean deletion or a permanent mapping.
	return port > 0 && port <= math.MaxUint16 && config.Timeout >= 0 &&
		(config.Lifetime == 0 || (config.Lifetime >= time.Second && config.Lifetime/time.Second <= math.MaxUint32))
}

// newRealmPortMapper maps localPort on the gateway via UPnP/NAT-PMP.
// Failures are non-fatal by design: it logs a warning and returns nil,
// in which case the realm flow continues with STUN-discovered addresses only.
func newRealmPortMapper(ctx context.Context, _ string, localPort int, config realmPortMappingConfig) *realm.PortMapper {
	stats := realmPortMapStats{Phase: "setup"}
	if err := ctx.Err(); err != nil {
		stats.report(err)
		return nil
	}
	if !config.valid(localPort) {
		logger.Warn("invalid realm port mapping settings; continuing without it")
		stats.report(realm.ErrInvalidPortMapConfig)
		return nil
	}
	logger.Debug("realm port mapping started", zap.Int("port", localPort))
	start := time.Now()
	mapper, err := realm.NewPortMapper(ctx, localPort, realm.PortMapConfig{
		Timeout:  config.Timeout,
		Lifetime: config.Lifetime,
	})
	if ctx.Err() != nil {
		if mapper != nil {
			_ = mapper.Close()
		}
		stats.report(ctx.Err())
		return nil
	}
	if err != nil {
		// Gateway errors can include private addresses and device details.
		logger.Warn("realm port mapping failed; continuing without it")
		stats.report(err)
		return nil
	}
	logger.Debug("realm port mapping added",
		zap.String("gateway", mapper.GatewayType()),
		zap.Int("port", localPort),
		zap.String("duration", formatLogDuration(time.Since(start))))
	stats.report(nil)
	return mapper
}

type realmLease interface {
	Lifetime() time.Duration
	Renew(context.Context) (bool, error)
	Close() error
}

// realmPortMapLoop renews the mapping at half its lease lifetime until ctx is
// cancelled, then removes it from the gateway.
func realmPortMapLoop(ctx context.Context, _ string, mapper *realm.PortMapper) {
	if mapper == nil {
		return
	}
	stats, err := maintainRealmLease(ctx, mapper, logger)
	stats.report(err)
}

func maintainRealmLease(ctx context.Context, mapper realmLease, log *zap.Logger) (stats realmPortMapStats, err error) {
	stats.Phase = "cleanup"
	defer func() {
		if closeErr := mapper.Close(); closeErr != nil {
			log.Debug("realm port mapping removal failed")
			err = closeErr
		} else {
			log.Debug("realm port mapping removed")
		}
	}()
	if ctx.Err() != nil {
		return stats, ctx.Err()
	}
	interval := mapper.Lifetime() / 2
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return stats, ctx.Err()
		case <-t.C:
			// Cancellation and a tick can become ready together.
			if ctx.Err() != nil {
				return stats, ctx.Err()
			}
			changed, renewErr := mapper.Renew(ctx)
			if ctx.Err() != nil {
				return stats, ctx.Err()
			}
			if renewErr != nil {
				stats.Failures++
				if !failing {
					log.Warn("realm port mapping renewal failed")
					failing = true
				}
				continue
			}
			stats.Renewals++
			if changed {
				stats.Changes++
			}
			if failing {
				log.Info("realm port mapping recovered")
				failing = false
			}
			log.Debug("realm port mapping renewed", zap.Bool("changed", changed))
		}
	}
}

type cleanupPacketConn struct {
	net.PacketConn
	cleanup  func()
	once     sync.Once
	closeErr error
}

func (c *cleanupPacketConn) Close() error {
	c.once.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.closeErr = c.PacketConn.Close()
	})
	return c.closeErr
}

func mergeMappedAddr(addrs []netip.AddrPort, addr netip.AddrPort) []netip.AddrPort {
	if !addr.IsValid() || addr.Port() == 0 || !addr.Addr().IsGlobalUnicast() {
		return addrs
	}
	out := append([]netip.AddrPort(nil), addrs...)
	i, found := slices.BinarySearchFunc(out, addr, func(a, b netip.AddrPort) int {
		return strings.Compare(a.String(), b.String())
	})
	if found {
		return out
	}
	return slices.Insert(out, i, addr)
}
