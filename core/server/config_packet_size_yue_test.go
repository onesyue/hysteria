package server

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/errors"
)

type noopAuthenticator struct{}

func (noopAuthenticator) Authenticate(_ net.Addr, _ string, _ uint64) (bool, string) {
	return false, ""
}

func validationConfig() Config {
	return Config{
		TLSConfig:     TLSConfig{Certificates: []tls.Certificate{{}}},
		Conn:          new(net.UDPConn),
		Authenticator: noopAuthenticator{},
	}
}

func TestConfigInitialPacketSizeBounds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		size  uint16
		valid bool
	}{
		{"default", 0, true},
		{"one", 1, false},
		{"below", 1199, false},
		{"minimum", 1200, true},
		{"typical", 1350, true},
		{"maximum", 1452, true},
		{"above", 1453, false},
		{"uint16_max", 65535, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validationConfig()
			cfg.QUICConfig.InitialPacketSize = tc.size
			err := cfg.fill()
			if tc.valid {
				require.NoError(t, err)
			} else {
				var invalid errors.ConfigError
				require.ErrorAs(t, err, &invalid)
				require.Equal(t, "QUICConfig.InitialPacketSize", invalid.Field)
			}
			require.Equal(t, tc.size, cfg.QUICConfig.InitialPacketSize)
		})
	}
}

func TestConfigNilDependencies(t *testing.T) {
	for _, tc := range []struct {
		field string
		set   func(*Config)
	}{
		{"Conn", func(c *Config) { c.Conn = (*net.UDPConn)(nil) }},
		{"Authenticator", func(c *Config) { c.Authenticator = (*noopAuthenticator)(nil) }},
		{"Outbound", func(c *Config) { c.Outbound = (*staticTCPOutbound)(nil) }},
		{"Cleanup", func(c *Config) { c.Cleanup = (*net.UDPConn)(nil) }},
		{"RequestHook", func(c *Config) { c.RequestHook = (*staticRequestHook)(nil) }},
		{"TrafficLogger", func(c *Config) { c.TrafficLogger = (*meterLogger)(nil) }},
		{"MasqHandler", func(c *Config) { c.MasqHandler = http.HandlerFunc(nil) }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			cfg := validationConfig()
			tc.set(&cfg)
			var invalid errors.ConfigError
			require.ErrorAs(t, cfg.fill(), &invalid)
			require.Equal(t, tc.field, invalid.Field)
		})
	}
}

func TestConfigInvalidCongestionIsStable(t *testing.T) {
	const secret = "private-token"
	for _, tc := range []struct {
		field string
		value CongestionConfig
	}{
		{"CongestionConfig.Type", CongestionConfig{Type: secret}},
		{"CongestionConfig.BBRProfile", CongestionConfig{Type: "bbr", BBRProfile: secret}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			cfg := validationConfig()
			cfg.CongestionConfig = tc.value
			first := cfg.fill()
			var invalid errors.ConfigError
			require.ErrorAs(t, first, &invalid)
			require.Equal(t, tc.field, invalid.Field)
			require.NotContains(t, first.Error(), secret)
			require.Equal(t, tc.value, cfg.CongestionConfig)
			require.Equal(t, first, cfg.fill())
		})
	}
}

func TestNewServerNilConfig(t *testing.T) {
	srv, err := NewServer(nil)
	require.Nil(t, srv)
	var invalid errors.ConfigError
	require.ErrorAs(t, err, &invalid)
	require.Equal(t, "Config", invalid.Field)
}

func TestNewServerConcurrentValidation(t *testing.T) {
	cfg := validationConfig()
	cfg.QUICConfig.InitialPacketSize = 1453
	before := cfg
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if srv, err := NewServer(&cfg); srv != nil || err == nil {
				t.Errorf("invalid packet size accepted: %v", err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, before, cfg)
}

func TestMasqHandlerRejectsConnect(t *testing.T) {
	called := false
	h := &h3sHandler{
		config: &Config{
			MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}),
		},
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "https://example.com", nil)
	h.masqHandler(rec, req)
	require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	require.False(t, called)

	recGet := httptest.NewRecorder()
	reqGet := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	h.masqHandler(recGet, reqGet)
	require.Equal(t, http.StatusOK, recGet.Code)
	require.True(t, called)
}
