package client

import (
	"math"
	"net"
	"testing"
	"time"

	"github.com/apernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type nilPacketFactory struct{ packet net.PacketConn }

func (f *nilPacketFactory) New(net.Addr) (net.PacketConn, error) { return f.packet, nil }

type unusedFactory struct{}

func (unusedFactory) New(net.Addr) (net.PacketConn, error) {
	panic("unexpected connection factory call")
}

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
		{"malformed UDP IP", &Config{ServerAddr: &net.UDPAddr{IP: net.IP{1, 2, 3}, Port: 443}, ConnFactory: &nilPacketFactory{}}, "ServerAddr"},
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

func TestClientAuthHeaderValidation(t *testing.T) {
	for _, tt := range []struct {
		name, auth string
		valid      bool
	}{
		{"empty", "", true},
		{"tab and unicode", "user\t密码", true},
		{"newline", "secret\r\nother", false},
		{"nul", "secret\x00", false},
		{"control", "secret\x1f", false},
		{"delete", "secret\x7f", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{ServerAddr: &net.UDPAddr{Port: 443}, ConnFactory: unusedFactory{}, Auth: tt.auth}
			_, err := cfg.validated()
			require.Equal(t, tt.valid, err == nil)
			if !tt.valid {
				_, _, err := NewClient(cfg)
				var invalid coreErrs.ConfigError
				require.ErrorAs(t, err, &invalid)
				require.Equal(t, "Auth", invalid.Field)
				require.NotContains(t, err.Error(), "secret")
			}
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
		{"minimum nonzero bandwidth", 0, 0, 1, 1, ""},
		{"maximum signed bandwidth", 0, 0, math.MaxInt64, math.MaxInt64, ""},
		{"negative idle", -1, 0, 0, 0, "QUICConfig.MaxIdleTimeout"},
		{"long idle", 120*time.Second + 1, 0, 0, 0, "QUICConfig.MaxIdleTimeout"},
		{"short keepalive", 0, 2*time.Second - 1, 0, 0, "QUICConfig.KeepAlivePeriod"},
		{"long keepalive", 0, 60*time.Second + 1, 0, 0, "QUICConfig.KeepAlivePeriod"},
		{"oversized tx", 0, 0, math.MaxInt64 + 1, 0, "BandwidthConfig.MaxTx"},
		{"rx just over maximum", 0, 0, 0, math.MaxInt64 + 1, "BandwidthConfig.MaxRx"},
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
			require.Equal(t, tt.tx, cfg.BandwidthConfig.MaxTx)
			require.Equal(t, tt.rx, cfg.BandwidthConfig.MaxRx)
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

func TestClientConfigWindowBounds(t *testing.T) {
	const minWindow = 16384
	for _, tt := range []struct {
		name  string
		q     QUICConfig
		field string
	}{
		{"minimum", QUICConfig{InitialStreamReceiveWindow: minWindow, MaxStreamReceiveWindow: minWindow}, ""},
		{"maximum", QUICConfig{InitialConnectionReceiveWindow: quicvarint.Max, MaxConnectionReceiveWindow: quicvarint.Max}, ""},
		{"short stream", QUICConfig{InitialStreamReceiveWindow: minWindow - 1}, "InitialStreamReceiveWindow"},
		{"short connection", QUICConfig{MaxConnectionReceiveWindow: minWindow - 1}, "MaxConnectionReceiveWindow"},
		{"initial stream overflow", QUICConfig{InitialStreamReceiveWindow: quicvarint.Max + 1}, "InitialStreamReceiveWindow"},
		{"max stream overflow", QUICConfig{MaxStreamReceiveWindow: math.MaxUint64}, "MaxStreamReceiveWindow"},
		{"initial connection overflow", QUICConfig{InitialConnectionReceiveWindow: math.MaxUint64}, "InitialConnectionReceiveWindow"},
		{"max connection overflow", QUICConfig{MaxConnectionReceiveWindow: quicvarint.Max + 1}, "MaxConnectionReceiveWindow"},
		{"inverted stream", QUICConfig{InitialStreamReceiveWindow: minWindow + 1, MaxStreamReceiveWindow: minWindow}, "MaxStreamReceiveWindow"},
		{"inverted connection", QUICConfig{InitialConnectionReceiveWindow: minWindow + 1, MaxConnectionReceiveWindow: minWindow}, "MaxConnectionReceiveWindow"},
		{"only stream maximum", QUICConfig{MaxStreamReceiveWindow: minWindow}, ""},
		{"only connection initial", QUICConfig{InitialConnectionReceiveWindow: defaultConnReceiveWindow + 1}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{ServerAddr: &net.UDPAddr{Port: 443}, ConnFactory: unusedFactory{}, QUICConfig: tt.q}
			if tt.field != "" {
				_, _, err := NewClient(cfg)
				var invalid coreErrs.ConfigError
				require.ErrorAs(t, err, &invalid)
				require.Equal(t, "QUICConfig."+tt.field, invalid.Field)
			} else {
				got, err := cfg.validated()
				require.NoError(t, err)
				require.LessOrEqual(t, got.QUICConfig.InitialStreamReceiveWindow, got.QUICConfig.MaxStreamReceiveWindow)
				require.LessOrEqual(t, got.QUICConfig.InitialConnectionReceiveWindow, got.QUICConfig.MaxConnectionReceiveWindow)
			}
			require.Equal(t, tt.q, cfg.QUICConfig)
		})
	}
}

func TestClientConfigUDPPort(t *testing.T) {
	for _, port := range []int{-1, 0, 1, 65535, 65536} {
		cfg := &Config{ServerAddr: &net.UDPAddr{Port: port}}
		_, err := cfg.validated()
		if port < 0 || port > 65535 {
			var invalid coreErrs.ConfigError
			require.ErrorAs(t, err, &invalid, "port %d", port)
			require.Equal(t, "ServerAddr", invalid.Field)
		} else {
			require.NoError(t, err, "port %d", port)
		}
	}
}
