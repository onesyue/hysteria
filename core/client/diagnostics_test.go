package client

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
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

func TestClientSnapshot(t *testing.T) {
	for _, c := range []Client{nil, (*clientImpl)(nil), (*reconnectableClientImpl)(nil), &countedClient{}} {
		s, ok := Snapshot(c)
		require.False(t, ok)
		require.Zero(t, s)
	}

	c, err := NewReconnectableClient(unusedConfig, nil, true)
	require.NoError(t, err)
	before, ok := Snapshot(c)
	require.True(t, ok)
	require.Zero(t, before)
	require.NoError(t, c.Close())
	after, ok := Snapshot(c)
	require.True(t, ok)
	require.True(t, after.Closed)
	require.Equal(t, CloseClient, after.LastCloseReason)
	require.Zero(t, after.Attempts)
	require.Zero(t, before)
}

func TestDiagnosticsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("private-error-text")
		c, err := NewReconnectableClientWithBackoff(func() (*Config, error) {
			return nil, failure
		}, nil, true, ReconnectBackoff{Initial: time.Second, Max: 2 * time.Second})
		require.NoError(t, err)
		d := c.(DiagnosticsProvider)
		require.Zero(t, d.Diagnostics())
		_, err = c.UDP()
		require.ErrorIs(t, err, failure)
		before := d.Diagnostics()
		require.Equal(t, ClientDiagnostics{
			Attempts: 1, ConsecutiveFailures: 1, Backoff: time.Second, RetryAfter: time.Second,
		}, before)
		time.Sleep(time.Millisecond)
		_, err = c.TCP("private-host:80")
		require.ErrorIs(t, err, failure)
		s := d.Diagnostics()
		require.Equal(t, uint64(1), s.Attempts)
		require.Equal(t, uint64(1), s.BackoffSkips)
		require.Equal(t, 999*time.Millisecond, s.RetryAfter)
		data, err := json.Marshal(s)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private-")
		time.Sleep(s.RetryAfter)
		require.Zero(t, d.Diagnostics().RetryAfter)
		_, err = c.UDP()
		require.ErrorIs(t, err, failure)
		require.Equal(t, 2*time.Second, d.Diagnostics().Backoff)
		require.NoError(t, c.Close())
		require.Equal(t, ClientDiagnostics{
			ClientStats: ClientStats{Closed: true}, Attempts: 2, ConsecutiveFailures: 2,
			BackoffSkips: 1, LastCloseReason: CloseClient,
		}, d.Diagnostics())
		require.Equal(t, time.Second, before.RetryAfter)
	})
}

func TestDiagnosticsAcrossReconnect(t *testing.T) {
	c, err := NewReconnectableClient(loopbackConfig(t), nil, true)
	require.NoError(t, err)
	defer c.Close()
	d := c.(DiagnosticsProvider)
	first, err := c.UDP()
	require.NoError(t, err)

	raw := c.(*reconnectableClientImpl).client.(*clientImpl)
	require.NoError(t, raw.conn.CloseWithError(closeErrCodeOK, ""))
	_, err = c.UDP()
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	_, _, err = first.Receive()
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, first.Close())
	second, err := c.UDP()
	require.NoError(t, err)
	require.NoError(t, second.Close())
	_, err = c.UDP()
	require.NoError(t, err)
	s := d.Diagnostics()
	require.Equal(t, ClientDiagnostics{
		ClientStats: ClientStats{Connected: true, Connections: 2, UDPEnabled: true, UDPSessions: 1},
		Attempts:    2, LastCloseReason: CloseTransport, UDPClosed: UDPCloseCounts{Transport: 1, Session: 1},
	}, s)
	require.NoError(t, c.Close())
	require.Equal(t, UDPCloseCounts{Transport: 1, Session: 1, Client: 1}, d.Diagnostics().UDPClosed)
}
