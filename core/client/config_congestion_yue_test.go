package client

import (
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
			cfg := Config{
				ServerAddr:       &net.UDPAddr{},
				CongestionConfig: tc.cfg,
			}
			for range 2 {
				require.Error(t, cfg.verifyAndFill())
			}
			require.Equal(t, tc.cfg, cfg.CongestionConfig)

			cfg.CongestionConfig = CongestionConfig{Type: "BBR", BBRProfile: "Conservative"}
			require.NoError(t, cfg.verifyAndFill())
			require.Equal(t, CongestionConfig{Type: "bbr", BBRProfile: "conservative"}, cfg.CongestionConfig)
		})
	}
}
