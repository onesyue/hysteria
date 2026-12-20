package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	coreErrors "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/server"
)

func TestQUICIdleSettingsBeforeNetworkSetup(t *testing.T) {
	for _, tc := range []struct {
		name, idle, keep, invalid string
	}{
		{"zero", "0s", "0s", ""},
		{"minimum", "4s", "2s", ""},
		{"maximum", "120s", "60s", ""},
		{"longer than idle", "4s", "60s", ""},
		{"short idle", "3999999999ns", "0s", "QUICConfig.MaxIdleTimeout"},
		{"long idle", "120s1ns", "0s", "QUICConfig.MaxIdleTimeout"},
		{"negative keepalive", "0s", "-1ns", "QUICConfig.KeepAlivePeriod"},
		{"short keepalive", "0s", "1999999999ns", "QUICConfig.KeepAlivePeriod"},
		{"long keepalive", "0s", "60s1ns", "QUICConfig.KeepAlivePeriod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("quic:\n  maxIdleTimeout: "+tc.idle+"\n  keepAlivePeriod: "+tc.keep+"\n")))
			var cc clientConfig
			var sc serverConfig
			require.NoError(t, v.Unmarshal(&cc))
			require.NoError(t, v.Unmarshal(&sc))
			if tc.invalid != "" {
				// Timing errors must surface even before resolution or bind.
				sc.Listen = "invalid:listen:address"
				_, serverErr := sc.Config()
				_, clientErr := cc.Config()
				for _, err := range []error{serverErr, clientErr} {
					var invalid coreErrors.ConfigError
					require.ErrorAs(t, err, &invalid)
					require.Equal(t, tc.invalid, invalid.Field)
				}
				return
			}
			cc.Server = "127.0.0.1:443"
			clientCfg, err := cc.Config()
			require.NoError(t, err)
			var serverCfg server.Config
			require.NoError(t, sc.fillQUICConfig(&serverCfg))
			idle, err := time.ParseDuration(tc.idle)
			require.NoError(t, err)
			period, err := time.ParseDuration(tc.keep)
			require.NoError(t, err)
			require.Equal(t, idle, clientCfg.QUICConfig.MaxIdleTimeout)
			require.Equal(t, idle, serverCfg.QUICConfig.MaxIdleTimeout)
			require.Equal(t, period, clientCfg.QUICConfig.KeepAlivePeriod)
			require.Equal(t, period, serverCfg.QUICConfig.KeepAlivePeriod)
		})
	}
}
