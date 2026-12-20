package forwarding

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRuleSummary(t *testing.T) {
	require.Equal(t, RuleSummary{Protocol: "tcp"}, (*TCPTunnel)(nil).Summary())
	require.Equal(t, RuleSummary{Protocol: "udp"}, (*UDPTunnel)(nil).Summary())
	for _, tc := range []struct {
		name, remote, kind string
		port               uint16
	}{
		{"domain", "private-token.example.:00443", "域名", 443},
		{"local", "localhost:1", "域名", 1},
		{"unicode", "示例.测试:443", "域名", 443},
		{"ipv4", "192.0.2.1:65535", "IPv4", 65535},
		{"ipv6", "[2001:db8::1]:80", "IPv6", 80},
		{"zone", "[fe80::1%private-token]:53", "IPv6", 53},
		{"empty", "", "", 0},
		{"userinfo", "user:private-token@host:123", "", 0},
		{"token", "private-token@host:123", "", 0},
		{"url", "https://host:123?token=private-token", "", 0},
		{"missing host", ":80", "", 0},
		{"whitespace", "local host:80", "", 0},
		{"control", "localhost\x00:80", "", 0},
		{"invalid IPv4", "127.0.0.256:80", "", 0},
		{"invalid IPv4 with root dot", "999.0.0.1.:80", "", 0},
		{"invalid label", "bad!host:80", "", 0},
		{"initial hyphen", "-bad.example:80", "", 0},
		{"empty label", "one..two:80", "", 0},
		{"invalid IPv6", "[:::]:80", "", 0},
		{"unbracketed", "::1:80", "", 0},
		{"missing port", "host", "", 0},
		{"negative", "host:-1", "", 0},
		{"zero", "host:0", "", 0},
		{"overflow", "host:65536", "", 0},
		{"named port", "host:http", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcp := &TCPTunnel{Remote: tc.remote}
			udp := &UDPTunnel{Remote: tc.remote}
			want := RuleSummary{Protocol: "tcp", RemoteConfigured: tc.remote != "", RemoteKind: tc.kind, RemotePort: tc.port}
			require.Equal(t, want, tcp.Summary())
			want.Protocol, want.IdleTimeout = "udp", defaultTimeout
			snapshot := udp.Summary()
			require.Equal(t, want, snapshot)
			require.Equal(t, tc.remote, udp.Remote)
			require.Zero(t, udp.Timeout)
			udp.Timeout = 3 * time.Second
			require.Equal(t, 3*time.Second, udp.Summary().IdleTimeout)
			require.Equal(t, defaultTimeout, snapshot.IdleTimeout)
			data, err := json.Marshal(snapshot)
			require.NoError(t, err)
			require.NotContains(t, string(data), "private-token")
		})
	}
}
