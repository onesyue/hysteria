package client

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type unusedFactory struct{}

func (unusedFactory) New(net.Addr) (net.PacketConn, error) {
	panic("snapshot attempted to connect")
}

func TestConfigSnapshot(t *testing.T) {
	require.Zero(t, (*Config)(nil).Snapshot())
	const marker = "private-test-value"
	cfg := &Config{
		ConnFactory: unusedFactory{},
		ServerAddr:  &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443},
		Auth:        marker,
		TLSConfig: TLSConfig{
			ServerName:         marker,
			InsecureSkipVerify: true,
			ECHConfigList:      []byte(marker),
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				panic("snapshot called TLS callback")
			},
		},
		FastOpen:        true,
		BandwidthConfig: BandwidthConfig{MaxRx: 64000},
	}
	got := cfg.Snapshot()
	require.Equal(t, ConfigSnapshot{
		Valid: true, HasServerAddr: true, HasAuth: true,
		HasServerName: true, InsecureSkipVerify: true, HasClientCertificateCallback: true,
		FastOpen: true, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second,
		MaxRx: 64000, CongestionType: "bbr", BBRProfile: "standard",
	}, got)
	require.Zero(t, cfg.QUICConfig)
	require.Zero(t, cfg.CongestionConfig)
	cfg.CongestionConfig = CongestionConfig{Type: "RENO", BBRProfile: marker}
	reno := cfg.Snapshot()
	require.True(t, reno.Valid)
	require.Equal(t, "reno", reno.CongestionType)
	require.Empty(t, reno.BBRProfile)
	cfg.CongestionConfig.Type = marker
	invalid := cfg.Snapshot()
	require.False(t, invalid.Valid)
	require.Empty(t, invalid.CongestionType)
	data, err := json.Marshal([]ConfigSnapshot{got, reno, invalid})
	require.NoError(t, err)
	require.NotContains(t, string(data), marker)
	require.NotContains(t, string(data), cfg.ServerAddr.String())
}

func TestSnapshotDuringSharedConfigUse(t *testing.T) {
	cfg := &Config{ServerAddr: &net.UDPAddr{}, ConnFactory: &nilPacketFactory{}}
	before := *cfg
	want := cfg.Snapshot()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, _, err := NewClient(cfg); err == nil {
				t.Error("expected nil socket error")
			}
		})
		wg.Go(func() {
			if cfg.Snapshot() != want {
				t.Error("inconsistent snapshot")
			}
		})
	}
	wg.Wait()
	require.Equal(t, before, *cfg)
}
