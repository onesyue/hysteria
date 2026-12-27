package server

import (
	"crypto/tls"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCongestionConfigRetry(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  CongestionConfig
	}{
		{"invalid type", CongestionConfig{Type: "unknown"}},
		{"invalid profile", CongestionConfig{Type: "BBR", BBRProfile: "unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer udp.Close()
			cfg := Config{
				TLSConfig:        TLSConfig{Certificates: []tls.Certificate{{}}},
				Authenticator:    noopAuthenticator{},
				Conn:             udp,
				CongestionConfig: tc.cfg,
			}
			for range 2 {
				require.Error(t, cfg.fill())
			}
			require.Equal(t, tc.cfg, cfg.CongestionConfig)

			cfg.CongestionConfig = CongestionConfig{Type: "BBR", BBRProfile: "Conservative"}
			require.NoError(t, cfg.fill())
			require.Equal(t, CongestionConfig{Type: "bbr", BBRProfile: "conservative"}, cfg.CongestionConfig)
		})
	}
}
