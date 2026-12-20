package server

import (
	"crypto/tls"
	"math"
	"net"
	"net/http"
	"testing"

	"github.com/apernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"

	coreErrors "github.com/apernet/hysteria/core/v2/errors"
)

func TestNewServerInvalidConfig(t *testing.T) {
	type eventLogger struct{ EventLogger }
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	base := Config{
		Conn:          conn,
		TLSConfig:     TLSConfig{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }},
		Authenticator: noopAuthenticator{},
	}
	for _, tc := range []struct {
		field string
		set   func(*Config)
	}{
		{"Config", nil},
		{"Conn", func(c *Config) { c.Conn = (*net.UDPConn)(nil) }},
		{"Authenticator", func(c *Config) { c.Authenticator = (*noopAuthenticator)(nil) }},
		{"Cleanup", func(c *Config) { c.Cleanup = (*net.UDPConn)(nil) }},
		{"RequestHook", func(c *Config) { c.RequestHook = (*staticRequestHook)(nil) }},
		{"Outbound", func(c *Config) { c.Outbound = (*staticTCPOutbound)(nil) }},
		{"EventLogger", func(c *Config) { c.EventLogger = (*eventLogger)(nil) }},
		{"TrafficLogger", func(c *Config) { c.TrafficLogger = (*meterLogger)(nil) }},
		{"MasqHandler", func(c *Config) { c.MasqHandler = http.HandlerFunc(nil) }},
		{"BandwidthConfig.MaxTx", func(c *Config) { c.BandwidthConfig.MaxTx = math.MaxInt64 + 1 }},
		{"BandwidthConfig.MaxRx", func(c *Config) { c.BandwidthConfig.MaxRx = math.MaxUint64 }},
		{"QUICConfig.InitialStreamReceiveWindow", func(c *Config) { c.QUICConfig.InitialStreamReceiveWindow = quicvarint.Max + 1 }},
		{"QUICConfig.MaxStreamReceiveWindow", func(c *Config) {
			c.QUICConfig.InitialStreamReceiveWindow, c.QUICConfig.MaxStreamReceiveWindow = 32768, 16384
		}},
		{"QUICConfig.InitialConnectionReceiveWindow", func(c *Config) { c.QUICConfig.InitialConnectionReceiveWindow = math.MaxUint64 }},
		{"QUICConfig.MaxConnectionReceiveWindow", func(c *Config) { c.QUICConfig.MaxConnectionReceiveWindow = quicvarint.Max + 1 }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			var config *Config
			if tc.set != nil {
				cfg := base
				tc.set(&cfg)
				config = &cfg
			}
			srv, err := NewServer(config)
			require.Nil(t, srv)
			var invalid coreErrors.ConfigError
			require.ErrorAs(t, err, &invalid)
			require.Equal(t, tc.field, invalid.Field)
		})
	}

	base.QUICConfig.InitialStreamReceiveWindow = quicvarint.Max
	base.QUICConfig.MaxConnectionReceiveWindow = 16384
	base.BandwidthConfig.MaxTx = math.MaxInt64
	require.NoError(t, base.fill())
	require.Equal(t, base.QUICConfig.InitialStreamReceiveWindow, base.QUICConfig.MaxStreamReceiveWindow)
	require.Equal(t, base.QUICConfig.MaxConnectionReceiveWindow, base.QUICConfig.InitialConnectionReceiveWindow)
	require.Nil(t, base.Diagnostics)
}
