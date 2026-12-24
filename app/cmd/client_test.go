package cmd

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/hysteria/app/v2/internal/utils"
	"github.com/apernet/hysteria/core/v2/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/spf13/viper"
)

// TestClientConfig tests the parsing of the client config
func TestClientConfig(t *testing.T) {
	viper.SetConfigFile("client_test.yaml")
	err := viper.ReadInConfig()
	assert.NoError(t, err)
	var config clientConfig
	err = viper.Unmarshal(&config)
	assert.NoError(t, err)
	assertAllFieldsSet(t, config, "client")
	assert.Equal(t, config, clientConfig{
		Server: "example.com",
		Auth:   "weak_ahh_password",
		Realm: clientConfigRealm{
			STUNServers:  []string{"stun1.example.com:3478", "stun2.example.com:3478"},
			STUNTimeout:  6 * time.Second,
			PunchTimeout: 12 * time.Second,
			Insecure:     true,
			IPMode:       "v4",
			PortMapping: realmPortMappingConfig{
				Enabled:  true,
				Timeout:  3 * time.Second,
				Lifetime: 2 * time.Hour,
			},
		},
		Transport: clientConfigTransport{
			Type: "udp",
			UDP: clientConfigTransportUDP{
				HopInterval:    30 * time.Second,
				MinHopInterval: 10 * time.Second,
				MaxHopInterval: 50 * time.Second,
			},
		},
		Obfs: clientConfigObfs{
			Type: "salamander",
			Salamander: clientConfigObfsSalamander{
				Password: "cry_me_a_r1ver",
			},
			Gecko: clientConfigObfsGecko{
				Password:      "g3ck0_in_the_wall",
				MinPacketSize: 100,
				MaxPacketSize: 1200,
			},
		},
		TLS: clientConfigTLS{
			SNI:               "another.example.com",
			Insecure:          true,
			PinSHA256:         "114515DEADBEEF",
			CA:                "custom_ca.crt",
			ClientCertificate: "client.crt",
			ClientKey:         "client.key",
			ECH:               "AEv+DQBHAAAgACB3rc0Q",
		},
		QUIC: clientConfigQUIC{
			InitStreamReceiveWindow:     1145141,
			MaxStreamReceiveWindow:      1145142,
			InitConnectionReceiveWindow: 1145143,
			MaxConnectionReceiveWindow:  1145144,
			MaxIdleTimeout:              10 * time.Second,
			KeepAlivePeriod:             4 * time.Second,
			DisablePathMTUDiscovery:     true,
			DisableChromeParrot:         true,
			Sockopts: clientConfigQUICSockopts{
				BindInterface:       stringRef("eth0"),
				FirewallMark:        uint32Ref(1234),
				FdControlUnixSocket: stringRef("test.sock"),
			},
		},
		Mimic: mimicConfig{
			Enabled:   true,
			Interface: "eth0",
			XDPMode:   "skb",
			Path:      "/usr/bin/mimic",
			ExtraArgs: []string{"--padding", "random"},
		},
		Congestion: clientConfigCongestion{
			Type:       "bbr",
			BBRProfile: "aggressive",
		},
		Bandwidth: clientConfigBandwidth{
			Up:                      "200 mbps",
			Down:                    "1 gbps",
			DisableLossCompensation: true,
		},
		FastOpen: true,
		Lazy:     true,
		SOCKS5: &socks5Config{
			Listen:     "127.0.0.1:1080",
			Username:   "anon",
			Password:   "bro",
			DisableUDP: true,
		},
		HTTP: &httpConfig{
			Listen:   "127.0.0.1:8080",
			Username: "qqq",
			Password: "bruh",
			Realm:    "martian",
		},
		TCPForwarding: []tcpForwardingEntry{
			{
				Listen: "127.0.0.1:8088",
				Remote: "internal.example.com:80",
			},
		},
		UDPForwarding: []udpForwardingEntry{
			{
				Listen:  "127.0.0.1:5353",
				Remote:  "internal.example.com:53",
				Timeout: 50 * time.Second,
			},
		},
		TCPTProxy: &tcpTProxyConfig{
			Listen: "127.0.0.1:2500",
		},
		UDPTProxy: &udpTProxyConfig{
			Listen:  "127.0.0.1:2501",
			Timeout: 20 * time.Second,
		},
		TCPRedirect: &tcpRedirectConfig{
			Listen: "127.0.0.1:3500",
		},
		TUN: &tunConfig{
			Name:    "hytun",
			MTU:     1500,
			Timeout: 60 * time.Second,
			Address: struct {
				IPv4 string `mapstructure:"ipv4"`
				IPv6 string `mapstructure:"ipv6"`
			}{IPv4: "100.100.100.101/30", IPv6: "2001::ffff:ffff:ffff:fff1/126"},
			Route: &struct {
				IPv4        []string `mapstructure:"ipv4"`
				IPv6        []string `mapstructure:"ipv6"`
				IPv4Exclude []string `mapstructure:"ipv4Exclude"`
				IPv6Exclude []string `mapstructure:"ipv6Exclude"`
			}{
				IPv4:        []string{"0.0.0.0/0"},
				IPv6:        []string{"2000::/3"},
				IPv4Exclude: []string{"192.0.2.1/32"},
				IPv6Exclude: []string{"2001:db8::1/128"},
			},
		},
	})
}

// TestClientConfigURI tests URI-related functions of clientConfig
func TestClientConfigURI(t *testing.T) {
	tests := []struct {
		uri    string
		uriOK  bool
		config *clientConfig
	}{
		{
			uri:   "hysteria2://god@zilla.jp/",
			uriOK: true,
			config: &clientConfig{
				Server: "zilla.jp",
				Auth:   "god",
			},
		},
		{
			uri:   "hysteria2://john:wick@continental.org:4443/",
			uriOK: true,
			config: &clientConfig{
				Server: "continental.org:4443",
				Auth:   "john:wick",
			},
		},
		{
			uri:   "hysteria2://saul@better.call:7000-10000,20000/",
			uriOK: true,
			config: &clientConfig{
				Server: "better.call:7000-10000,20000",
				Auth:   "saul",
			},
		},
		{
			uri:   "hysteria2://noauth.com/?ech=AAj%2BDQAEAAAAAA%3D%3D&insecure=1&obfs=salamander&obfs-password=66ccff&pinSHA256=deadbeef&sni=crap.cc",
			uriOK: true,
			config: &clientConfig{
				Server: "noauth.com",
				Auth:   "",
				Obfs: clientConfigObfs{
					Type: "salamander",
					Salamander: clientConfigObfsSalamander{
						Password: "66ccff",
					},
				},
				TLS: clientConfigTLS{
					SNI:       "crap.cc",
					Insecure:  true,
					PinSHA256: "deadbeef",
					ECH:       "AAj+DQAEAAAAAA==",
				},
			},
		},
		{
			uri:   "hysteria2://pw@geckotown.com:8443/?obfs=gecko&obfs-password=hidden",
			uriOK: true,
			config: &clientConfig{
				Server: "geckotown.com:8443",
				Auth:   "pw",
				Obfs: clientConfigObfs{
					Type: "gecko",
					Gecko: clientConfigObfsGecko{
						Password: "hidden",
					},
				},
			},
		},
		{
			uri:    "invalid.bs",
			uriOK:  false,
			config: nil,
		},
		{
			uri:    "https://www.google.com/search?q=test",
			uriOK:  false,
			config: nil,
		},
	}
	for _, test := range tests {
		t.Run(test.uri, func(t *testing.T) {
			// Test parseURI
			nc := &clientConfig{Server: test.uri}
			assert.Equal(t, nc.parseURI(), test.uriOK)
			if test.uriOK {
				assert.Equal(t, nc, test.config)
			}
			// Test URI generation
			if test.config != nil {
				assert.Equal(t, test.config.URI(), test.uri)
			}
		})
	}
}

func TestClientConfigParseRealmAddr(t *testing.T) {
	c := &clientConfig{Server: "realm+http://token@example.com/realm?stun=stun1.example.com:3478&stun=stun2.example.com:3478"}
	addr, ok, err := c.parseRealmAddr()
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "http", addr.RendezvousScheme)
	assert.Equal(t, "token", addr.Token)
	assert.Equal(t, "realm", addr.RealmID)
	assert.Equal(t, []string{"stun1.example.com:3478", "stun2.example.com:3478"}, c.realmSTUNServers(addr))
}

func TestClientConfigRealmSTUNServers(t *testing.T) {
	addr, ok, err := (&clientConfig{Server: "realm://token@example.com/realm"}).parseRealmAddr()
	assert.NoError(t, err)
	assert.True(t, ok)

	c := &clientConfig{}
	assert.Equal(t, defaultRealmSTUNServers, c.realmSTUNServers(addr))

	c.Realm.STUNServers = []string{"custom.example.com:3478"}
	assert.Equal(t, []string{"custom.example.com:3478"}, c.realmSTUNServers(addr))
}

func TestClientConfigParseInvalidRealmAddr(t *testing.T) {
	_, ok, err := (&clientConfig{Server: "realm://example.com/realm"}).parseRealmAddr()
	assert.True(t, ok)
	assert.Error(t, err)
}

func TestSingleUseConnFactory(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	assert.NoError(t, err)
	defer conn.Close()

	f := &singleUseConnFactory{Open: func() (net.PacketConn, error) { return conn, nil }}
	got, err := f.New(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	assert.NoError(t, err)
	assert.Equal(t, conn, got)

	_, err = f.New(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	assert.Error(t, err)
}

func TestParseServerAddrString(t *testing.T) {
	tests := []struct {
		addr, host, port, hostPort string
	}{
		{"example.com", "example.com", "443", "example.com:443"},
		{"example.com:8443", "example.com", "8443", "example.com:8443"},
		{"192.0.2.1", "192.0.2.1", "443", "192.0.2.1:443"},
		{"2001:db8::1", "2001:db8::1", "443", "[2001:db8::1]:443"},
		{"[2001:db8::1]", "2001:db8::1", "443", "[2001:db8::1]:443"},
		{"[2001:db8::1]:8443", "2001:db8::1", "8443", "[2001:db8::1]:8443"},
		{"[2001:db8::1]:1000-2000", "2001:db8::1", "1000-2000", "[2001:db8::1]:1000-2000"},
	}
	for _, test := range tests {
		t.Run(test.addr, func(t *testing.T) {
			host, port, hostPort := parseServerAddrString(test.addr)
			assert.Equal(t, test.host, host)
			assert.Equal(t, test.port, port)
			assert.Equal(t, test.hostPort, hostPort)
		})
	}
}

// TestClientConfigIPv6URIDefaultPort checks that an IPv6 server in a URI
// (which must be in brackets) gets the default port 443.
func TestClientConfigIPv6URIDefaultPort(t *testing.T) {
	c := &clientConfig{Server: "hysteria2://pw@[2001:db8::1]/"}
	hyConfig, err := c.Config()
	assert.NoError(t, err)
	if err != nil {
		return
	}
	assert.Equal(t, &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}, hyConfig.ServerAddr)
	assert.Equal(t, "2001:db8::1", hyConfig.TLSConfig.ServerName)
}

func TestParseAddrPorts(t *testing.T) {
	addrs, err := parseAddrPorts([]string{"198.51.100.20:4433", "[2001:db8::1]:4433"})
	assert.NoError(t, err)
	assert.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("198.51.100.20:4433"),
		netip.MustParseAddrPort("[2001:db8::1]:4433"),
	}, addrs)

	_, err = parseAddrPorts([]string{"not-an-address"})
	assert.Error(t, err)
}

func TestClientBrutalBandwidth(t *testing.T) {
	cfg := clientConfig{Bandwidth: clientConfigBandwidth{Up: "8 bps", Down: "1 gbps", DisableLossCompensation: true}}
	var out client.Config
	assert.NoError(t, cfg.fillBandwidthConfig(&out))
	assert.Equal(t, uint64(1), out.BandwidthConfig.MaxTx)
	assert.Equal(t, uint64(125_000_000), out.BandwidthConfig.MaxRx)
	assert.True(t, out.BandwidthConfig.DisableLossCompensation)

	cfg.Bandwidth.Up = "18446744073709551615k"
	assert.ErrorIs(t, cfg.fillBandwidthConfig(&out), strconv.ErrRange)
}

func TestClientFillCongestionConfig(t *testing.T) {
	t.Run("defaults to bbr standard", func(t *testing.T) {
		hyConfig := &client.Config{}
		err := (&clientConfig{}).fillCongestionConfig(hyConfig)
		assert.NoError(t, err)
		assert.Equal(t, "bbr", hyConfig.CongestionConfig.Type)
		assert.Equal(t, "standard", hyConfig.CongestionConfig.BBRProfile)
	})

	t.Run("reno ignores bbr profile", func(t *testing.T) {
		hyConfig := &client.Config{}
		err := (&clientConfig{
			Congestion: clientConfigCongestion{
				Type:       "reno",
				BBRProfile: "definitely-invalid",
			},
		}).fillCongestionConfig(hyConfig)
		assert.NoError(t, err)
		assert.Equal(t, "reno", hyConfig.CongestionConfig.Type)
		assert.Empty(t, hyConfig.CongestionConfig.BBRProfile)
	})

	t.Run("rejects invalid type", func(t *testing.T) {
		err := (&clientConfig{
			Congestion: clientConfigCongestion{Type: "cubic"},
		}).fillCongestionConfig(&client.Config{})
		assert.EqualError(t, err, `invalid config: congestion.type: unsupported congestion type "cubic"`)
	})

	t.Run("rejects invalid bbr profile", func(t *testing.T) {
		err := (&clientConfig{
			Congestion: clientConfigCongestion{
				Type:       "bbr",
				BBRProfile: "turbo",
			},
		}).fillCongestionConfig(&client.Config{})
		assert.EqualError(t, err, `invalid config: congestion.bbrProfile: unsupported BBR profile "turbo"`)
	})
}

func TestClientTransportUDPHopIntervalConfig(t *testing.T) {
	t.Run("fixed interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{HopInterval: 30 * time.Second}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Equal(t, 30*time.Second, cfg.Min)
		assert.Equal(t, 30*time.Second, cfg.Max)
	})

	t.Run("range interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{
			MinHopInterval: 10 * time.Second,
			MaxHopInterval: 30 * time.Second,
		}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Equal(t, 10*time.Second, cfg.Min)
		assert.Equal(t, 30*time.Second, cfg.Max)
	})

	t.Run("default interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Zero(t, cfg.Min)
		assert.Zero(t, cfg.Max)
	})

	t.Run("rejects mixed fields", func(t *testing.T) {
		_, err := (clientConfigTransportUDP{
			HopInterval:    30 * time.Second,
			MinHopInterval: 10 * time.Second,
			MaxHopInterval: 30 * time.Second,
		}).hopIntervalConfig()
		assert.EqualError(t, err, "hopInterval cannot be used together with minHopInterval or maxHopInterval")
	})

	t.Run("rejects partial range", func(t *testing.T) {
		_, err := (clientConfigTransportUDP{
			MinHopInterval: 10 * time.Second,
		}).hopIntervalConfig()
		assert.EqualError(t, err, "minHopInterval and maxHopInterval must both be set")
	})
}

func stringRef(s string) *string {
	return &s
}

func uint32Ref(i uint32) *uint32 {
	return &i
}

func TestClientBandwidthBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, up, down, badField string
		tx, rx                   uint64
	}{
		{"defaults", "", "", "", 0, 0},
		{"zero and low rate", "0 bps", "512 kbps", "", 0, 64000},
		{"largest signed kbps", "73786976294838206 kbps", "1 Mbps", "", 9223372036854775750, 125000},
		{"up exceeds signed rate", "73786976294838207 kbps", "", "bandwidth.up", 0, 0},
		{"down exceeds signed rate", "1 Mbps", "73786976294838207 kbps", "bandwidth.down", 0, 0},
		{"negative", "-1 Mbps", "", "bandwidth.up", 0, 0},
		{"malformed down", "8 Mbps", "12.5 Mbps", "bandwidth.down", 0, 0},
		{"unit missing", "123", "", "bandwidth.up", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := clientConfig{Bandwidth: clientConfigBandwidth{Up: tc.up, Down: tc.down, DisableLossCompensation: true}}
			before := client.BandwidthConfig{MaxTx: 123, MaxRx: 456}
			cfg := client.Config{BandwidthConfig: before}
			err := c.fillBandwidthConfig(&cfg)
			if tc.badField != "" {
				var ce configError
				require.ErrorAs(t, err, &ce)
				require.Equal(t, tc.badField, ce.Field)
				require.Equal(t, before, cfg.BandwidthConfig)
				return
			}
			require.NoError(t, err)
			require.Equal(t, client.BandwidthConfig{MaxTx: tc.tx, MaxRx: tc.rx, DisableLossCompensation: true}, cfg.BandwidthConfig)
		})
	}
}

func TestClientDiagnostics(t *testing.T) {
	require.Nil(t, clientDiagnostics.Load())
	var cfg client.Config
	var c clientConfig
	require.Zero(t, testing.AllocsPerRun(100, func() {
		_ = c.fillCongestionConfig(&cfg)
		_ = c.fillBandwidthConfig(&cfg)
		_ = ClientDiagnostics()
	}))
	require.Zero(t, ClientDiagnostics())

	SetClientDiagnosticsEnabled(true)
	t.Cleanup(func() { SetClientDiagnosticsEnabled(false) })
	c.Server = "realm://example.com/realm"
	_, err := c.Config()
	require.Error(t, err)
	c.Server = "127.0.0.1:443"
	c.Congestion.Type = "invalid"
	_, err = c.Config()
	require.Error(t, err)
	c.Congestion.Type = "BBR"
	c.Bandwidth.Up = "-1 Mbps"
	_, err = c.Config()
	require.Error(t, err)
	c.Bandwidth.Up = "1 Mbps"
	_, err = c.Config()
	require.NoError(t, err)
	SetClientDiagnosticsEnabled(true)
	require.Equal(t, ClientDiagnosticSnapshot{
		Config:     utils.OutcomeCounts{Success: 1, Failure: 3},
		Congestion: utils.OutcomeCounts{Success: 2, Failure: 1},
		Bandwidth:  utils.OutcomeCounts{Success: 1, Failure: 1},
	}, ClientDiagnostics())

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			cc := clientConfig{Server: "127.0.0.1:443"}
			SetClientDiagnosticsEnabled(i%2 == 0)
			_, _ = cc.Config()
			_ = ClientDiagnostics()
		})
	}
	wg.Wait()
	SetClientDiagnosticsEnabled(false)
	require.Zero(t, ClientDiagnostics())
	SetClientDiagnosticsEnabled(true)
	require.Zero(t, ClientDiagnostics())
}

func TestClientStartupErrorRedaction(t *testing.T) {
	raw := errors.New("hy2://private-value@example.invalid")
	for _, err := range []error{raw, configError{Field: "server", Err: raw}} {
		enc := zapcore.NewMapObjectEncoder()
		clientErrorField(err).AddTo(enc)
		require.NotEmpty(t, enc.Fields)
		require.NotContains(t, enc.Fields["error"], "private-value")
	}
}

func TestClientStartupFailures(t *testing.T) {
	tunField := "tun"
	switch runtime.GOOS {
	case "linux", "darwin", "windows", "android":
		tunField = "tun.name"
	}
	for _, tc := range []struct {
		name   string
		config clientConfig
		field  string
	}{
		{"missing server", clientConfig{}, "server"},
		{"invalid TUN", clientConfig{Lazy: true, TUN: &tunConfig{}}, tunField},
		{"mode startup", clientConfig{Lazy: true, SOCKS5: &socks5Config{}}, "listen"},
		{"missing mode", clientConfig{Lazy: true}, ""},
		{"mimic zero port", clientConfig{Server: "127.0.0.1:0", Mimic: mimicConfig{Enabled: true}}, "server"},
		{"mimic port overflow", clientConfig{Server: "127.0.0.1:65536", Mimic: mimicConfig{Enabled: true}}, "server"},
		{"mimic hopping", clientConfig{Server: "127.0.0.1:1-2", Mimic: mimicConfig{Enabled: true}}, "mimic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := runClientSession(&tc.config)
			require.False(t, result.OK)
			if tc.field == "" {
				require.Equal(t, "no mode specified", result.Msg)
				require.NoError(t, result.Err)
				return
			}
			var ce configError
			require.ErrorAs(t, result.Err, &ce)
			require.Equal(t, tc.field, ce.Field)
		})
	}
}

type countedClientCloser struct {
	calls atomic.Int32
	err   error
}

func (c *countedClientCloser) Close() error {
	c.calls.Add(1)
	return c.err
}

func TestClientShutdownDuringBind(t *testing.T) {
	var runner clientModeRunner
	var wg sync.WaitGroup
	var listeners [32]countedClientCloser
	for i := range listeners {
		wg.Go(func() {
			err := runner.track(&listeners[i])
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		})
	}
	require.NoError(t, runner.Close())
	wg.Wait()
	late := new(countedClientCloser)
	require.ErrorIs(t, runner.track(late), net.ErrClosed)
	require.NoError(t, runner.Close())
	require.Equal(t, int32(1), late.calls.Load())
	for i := range listeners {
		require.Equal(t, int32(1), listeners[i].calls.Load())
	}
}

func TestClientMimicExitBeforeModes(t *testing.T) {
	exit := make(chan error, 1)
	cause := errors.New("mimic exited during startup")
	exit <- cause
	runner := clientModeRunner{mimicExit: exit}
	runner.Add("unexpected", func() error {
		t.Error("started a mode after Mimic exited")
		return nil
	})
	result := runner.Run()
	require.False(t, result.OK)
	require.ErrorIs(t, result.Err, cause)
}

func TestClientModeShutdown(t *testing.T) {
	for _, stop := range []string{"signal", "mimic", "mode failure"} {
		t.Run(stop, func(t *testing.T) {
			signals := make(chan os.Signal, 1)
			exit := make(chan error, 1)
			runner := clientModeRunner{signals: signals, mimicExit: exit}
			cause := errors.New("startup failed")
			closeErr := errors.New("cleanup failed")
			resource := &countedClientCloser{err: closeErr}
			require.NoError(t, runner.track(resource))
			release, stopped := make(chan struct{}), make(chan struct{})
			runner.Add("blocking", func() error {
				defer close(stopped)
				switch stop {
				case "signal":
					signals <- os.Interrupt
				case "mimic":
					exit <- cause
				}
				<-release
				return nil
			})
			if stop == "mode failure" {
				runner.Add("bad", func() error { return cause })
			}
			result := runner.Run()
			close(release)
			<-stopped
			require.Equal(t, stop == "signal", result.OK)
			msg := result.Msg
			result.close(&runner)
			require.False(t, result.OK)
			require.ErrorIs(t, result.Err, closeErr)
			require.Equal(t, int32(1), resource.calls.Load())
			if stop != "signal" {
				require.Equal(t, msg, result.Msg)
				require.ErrorIs(t, result.Err, cause)
			}
		})
	}
}
