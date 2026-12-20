package client

import (
	"math"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type nilPacketFactory struct{ packet net.PacketConn }

func (f *nilPacketFactory) New(net.Addr) (net.PacketConn, error) { return f.packet, nil }

func TestNewClientInvalidConfig(t *testing.T) {
	addr := &net.UDPAddr{}
	for _, tt := range []struct {
		name   string
		config *Config
		field  string
	}{
		{"nil", nil, "Config"},
		{"no address", &Config{}, "ServerAddr"},
		{"typed nil address", &Config{ServerAddr: (*net.UDPAddr)(nil)}, "ServerAddr"},
		{"typed nil factory", &Config{ServerAddr: addr, ConnFactory: (*nilPacketFactory)(nil)}, "ConnFactory"},
		{"nil socket", &Config{ServerAddr: addr, ConnFactory: &nilPacketFactory{}}, "ConnFactory"},
		{"typed nil socket", &Config{ServerAddr: addr, ConnFactory: &nilPacketFactory{(*net.UDPConn)(nil)}}, "ConnFactory"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, info, err := NewClient(tt.config)
			require.Nil(t, c)
			require.Nil(t, info)
			var invalid coreErrs.ConfigError
			require.ErrorAs(t, err, &invalid)
			require.Equal(t, tt.field, invalid.Field)
		})
	}
}

func TestConfigBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name       string
		idle, keep time.Duration
		tx, rx     uint64
		field      string
	}{
		{"defaults", 0, 0, 0, 0, ""},
		{"minimum durations", 4 * time.Second, 2 * time.Second, 64000, 0, ""},
		{"maximum durations", 120 * time.Second, 60 * time.Second, 0, 64000, ""},
		{"negative idle", -1, 0, 0, 0, "QUICConfig.MaxIdleTimeout"},
		{"short keepalive", 0, 2*time.Second - 1, 0, 0, "QUICConfig.KeepAlivePeriod"},
		{"oversized tx", 0, 0, math.MaxInt64 + 1, 0, "BandwidthConfig.MaxTx"},
		{"oversized rx", 0, 0, 0, math.MaxUint64, "BandwidthConfig.MaxRx"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{ServerAddr: &net.UDPAddr{}}
			require.NoError(t, cfg.verifyAndFill())
			// Reuse a previously validated config after editing its limits.
			cfg.QUICConfig.MaxIdleTimeout = tt.idle
			cfg.QUICConfig.KeepAlivePeriod = tt.keep
			cfg.BandwidthConfig = BandwidthConfig{MaxTx: tt.tx, MaxRx: tt.rx}
			err := cfg.verifyAndFill()
			if tt.field != "" {
				var invalid coreErrs.ConfigError
				require.ErrorAs(t, err, &invalid)
				require.Equal(t, tt.field, invalid.Field)
				return
			}
			require.NoError(t, err)
			if tt.idle == 0 {
				require.Equal(t, 30*time.Second, cfg.QUICConfig.MaxIdleTimeout)
				require.Equal(t, 10*time.Second, cfg.QUICConfig.KeepAlivePeriod)
			} else {
				require.Equal(t, tt.idle, cfg.QUICConfig.MaxIdleTimeout)
				require.Equal(t, tt.keep, cfg.QUICConfig.KeepAlivePeriod)
			}
		})
	}
}
