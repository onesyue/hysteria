package cmd

import (
	"strings"
	"testing"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/stretchr/testify/require"
)

func TestCongestionNameBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, value string
	}{
		{"whitespace", " "},
		{"embedded control", "reno\x00secret"},
		{"trailing newline", "BBR\n"},
		{"non-ASCII", "ＢＢＲ"},
		{"oversized", strings.Repeat("x", 4096)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, normalize := range []func(string) (string, error){normalizeCongestionType, normalizeBBRProfile} {
				got, err := normalize(tc.value)
				require.Error(t, err)
				require.Empty(t, got)
				require.NotContains(t, err.Error(), "secret")
				require.Less(t, len(err.Error()), 64)
			}
		})
	}
}

func TestCongestionConfigReinitialization(t *testing.T) {
	cc := clientConfig{Congestion: clientConfigCongestion{Type: "BBR", BBRProfile: "Aggressive"}}
	var cfg client.Config
	require.NoError(t, cc.fillCongestionConfig(&cfg))
	before := cfg.CongestionConfig
	cc.Congestion = clientConfigCongestion{Type: "ReNo", BBRProfile: "ignored"}
	require.NoError(t, cc.fillCongestionConfig(&cfg))
	require.Equal(t, client.CongestionConfig{Type: "reno"}, cfg.CongestionConfig)
	cc.Congestion = clientConfigCongestion{Type: "bbr", BBRProfile: "bad"}
	require.Error(t, cc.fillCongestionConfig(&cfg))
	require.Equal(t, client.CongestionConfig{Type: "reno"}, cfg.CongestionConfig)
	require.Equal(t, client.CongestionConfig{Type: "bbr", BBRProfile: "aggressive"}, before)
}
