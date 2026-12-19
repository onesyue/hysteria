package firewall

import (
	"encoding/json"
	"net"
	"sync"
	"testing"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
	"github.com/stretchr/testify/require"
)

func TestDiagnoseUDPPortRedirect(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1, Zone: "private-zone"}
	ports := eUtils.PortUnion{{Start: 1, End: 2}, {Start: 10, End: 65535}}
	const cidr = "192.0.2.0/24"
	s := DiagnoseUDPPortRedirect(addr, ports, cidr)
	require.NoError(t, s.Err())
	require.Equal(t, "firewall", s.Mode)
	require.Equal(t, "udp", s.Network)
	require.Equal(t, "ipv4", s.Family)
	require.Equal(t, 2, s.RedirectRanges)
	require.Equal(t, 65527, s.RedirectPorts)
	if !s.Supported {
		require.Empty(t, s.Backend)
		require.False(t, s.ToolsAvailable)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if got := DiagnoseUDPPortRedirect(addr, ports, cidr); got != s {
				t.Error("并发诊断结果不一致")
			}
		})
	}
	wg.Wait()
	require.Equal(t, "1-2,10-65535", formatPortUnion(ports))
	for _, prefix := range []string{cidr, "private-prefix", "192.0.2.2/32"} {
		got := DiagnoseUDPPortRedirect(addr, ports, prefix)
		if prefix != cidr {
			require.Error(t, got.Err())
			require.Empty(t, got.Backend)
			require.Zero(t, got.RedirectPorts)
		}
		data, err := json.Marshal(got)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private")
		require.NotContains(t, string(data), "192.0.2")
	}
}

func TestUDPRedirectPortValidation(t *testing.T) {
	addr := &net.UDPAddr{Port: 1}
	valid := eUtils.PortUnion{{Start: 1, End: 65535}}
	for _, tc := range []struct {
		name  string
		addr  *net.UDPAddr
		ports eUtils.PortUnion
	}{
		{"missing address", nil, valid},
		{"malformed IP", &net.UDPAddr{IP: net.IP{1, 2}, Port: 1}, valid},
		{"zero port", &net.UDPAddr{}, valid},
		{"negative port", &net.UDPAddr{Port: -1}, valid},
		{"large port", &net.UDPAddr{Port: 65536}, valid},
		{"zero start", addr, eUtils.PortUnion{{Start: 0, End: 1}}},
		{"reversed", addr, eUtils.PortUnion{{Start: 1, End: 2}, {Start: 65535, End: 3}}},
		{"overlap", addr, eUtils.PortUnion{{Start: 1, End: 2}, {Start: 2, End: 3}}},
		{"unordered", addr, eUtils.PortUnion{{Start: 1, End: 1}, {Start: 6, End: 7}, {Start: 2, End: 3}}},
		{"target mismatch", addr, eUtils.PortUnion{{Start: 2, End: 2}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := DiagnoseUDPPortRedirect(tc.addr, tc.ports, "")
			require.Error(t, s.Err())
			require.Zero(t, s.RedirectRanges)
			require.Empty(t, s.Backend)
		})
	}
}
