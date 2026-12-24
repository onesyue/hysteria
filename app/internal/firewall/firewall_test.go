package firewall

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
	"github.com/stretchr/testify/require"
)

type redirectSummary struct {
	Family         string
	RedirectRanges int
	RedirectPorts  int
	Issue          string
}

// expectedCIDR optionally checks that an explicit bind stays within a test
// network. It is never used to broaden the destination match of a rule.
func summarizeRedirect(addr *net.UDPAddr, ports eUtils.PortUnion, expectedCIDR string) redirectSummary {
	if addr == nil {
		return redirectSummary{Issue: "missing_listener"}
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok && addr.IP != nil {
		return redirectSummary{Issue: "invalid_ip"}
	}
	ip = ip.Unmap()
	wildcard := addr.IP == nil || ip.IsUnspecified()
	if expectedCIDR != "" {
		prefix, err := netip.ParsePrefix(expectedCIDR)
		if err != nil {
			return redirectSummary{Issue: "invalid_cidr"}
		}
		if wildcard || !prefix.Contains(ip) {
			return redirectSummary{Issue: "outside_cidr"}
		}
	}
	if addr.Port < 1 || addr.Port > 65535 {
		return redirectSummary{Issue: "invalid_port"}
	}
	for i, r := range ports {
		if r.Start == 0 || r.Start > r.End {
			return redirectSummary{Issue: "invalid_range"}
		}
		if i > 0 && r.Start <= ports[i-1].End {
			return redirectSummary{Issue: "unordered_or_overlapping"}
		}
	}
	if len(ports) > 0 && int(ports[0].Start) != addr.Port {
		return redirectSummary{Issue: "target_mismatch"}
	}

	s := redirectSummary{Family: "ipv6"}
	if wildcard {
		s.Family = "dual"
	} else if ip.Is4() {
		s.Family = "ipv4"
	}
	redirects := redirectPortUnion(ports)
	s.RedirectRanges = len(redirects)
	for _, r := range redirects {
		s.RedirectPorts += int(r.End) - int(r.Start) + 1
	}
	return s
}

func TestSummarizeRedirect(t *testing.T) {
	ports := eUtils.PortUnion{{Start: 443, End: 445}, {Start: 65535, End: 65535}}
	for _, tc := range []struct {
		name string
		ip   net.IP
		cidr string
		want string
	}{
		{"implicit", nil, "", "dual"},
		{"wildcard IPv4", net.IPv4zero, "", "dual"},
		{"wildcard IPv6", net.IPv6unspecified, "", "dual"},
		{"mapped IPv4", net.ParseIP("::ffff:192.0.2.1"), "192.0.2.0/24", "ipv4"},
		{"explicit IPv6", net.ParseIP("2001:db8::1"), "2001:db8::1/128", "ipv6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr := &net.UDPAddr{IP: tc.ip, Port: 443}
			require.Equal(t, redirectSummary{Family: tc.want, RedirectRanges: 2, RedirectPorts: 3},
				summarizeRedirect(addr, ports, tc.cidr))
			require.Equal(t, "444-445,65535", formatPortUnion(redirectPortUnion(ports)))
			require.Equal(t, "443-445,65535", formatPortUnion(ports))
		})
	}
}

func TestSummarizeRedirectBoundaries(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	addr := &net.UDPAddr{IP: ip, Port: 1}
	full := eUtils.PortUnion{{Start: 1, End: 65535}}
	require.Equal(t, redirectSummary{Family: "ipv4", RedirectRanges: 1, RedirectPorts: 65534},
		summarizeRedirect(addr, full, "0.0.0.0/0"))
	require.Equal(t, redirectSummary{Family: "ipv4"}, summarizeRedirect(addr, nil, ""))
	require.Equal(t, redirectSummary{Family: "dual"},
		summarizeRedirect(&net.UDPAddr{Port: 65535}, eUtils.PortUnion{{Start: 65535, End: 65535}}, ""))

	for _, tc := range []struct {
		name  string
		addr  *net.UDPAddr
		ports eUtils.PortUnion
		cidr  string
		issue string
	}{
		{"missing listener", nil, full, "", "missing_listener"},
		{"bad IP length", &net.UDPAddr{IP: net.IP{1, 2}, Port: 1}, full, "", "invalid_ip"},
		{"missing mask", addr, full, "192.0.2.1", "invalid_cidr"},
		{"IPv4 mask overflow", addr, full, "192.0.2.0/33", "invalid_cidr"},
		{"IPv6 mask overflow", addr, full, "2001:db8::/129", "invalid_cidr"},
		{"wrong network", addr, full, "192.0.2.128/25", "outside_cidr"},
		{"wrong family", addr, full, "::/0", "outside_cidr"},
		{"wildcard bind", &net.UDPAddr{Port: 1}, full, "192.0.2.0/24", "outside_cidr"},
		{"negative port", &net.UDPAddr{Port: -1}, full, "", "invalid_port"},
		{"zero port", &net.UDPAddr{}, full, "", "invalid_port"},
		{"port overflow", &net.UDPAddr{Port: 65537}, full, "", "invalid_port"},
		{"wrong target", &net.UDPAddr{Port: 2}, full, "", "target_mismatch"},
		{"zero start", addr, eUtils.PortUnion{{Start: 0, End: 1}}, "", "invalid_range"},
		{"reversed", addr, eUtils.PortUnion{{Start: 1, End: 0}}, "", "invalid_range"},
		{"overlap", addr, eUtils.PortUnion{{Start: 1, End: 2}, {Start: 2, End: 3}}, "", "unordered_or_overlapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, redirectSummary{Issue: tc.issue}, summarizeRedirect(tc.addr, tc.ports, tc.cidr))
		})
	}
}

func TestRedirectPortUnionDoesNotAliasInput(t *testing.T) {
	ports := eUtils.PortUnion{{Start: 443, End: 443}, {Start: 65534, End: 65535}}
	redirects := redirectPortUnion(ports)
	require.Equal(t, eUtils.PortUnion{{Start: 65534, End: 65535}}, redirects)
	redirects[0].Start++
	require.Equal(t, "443,65534-65535", formatPortUnion(ports))
}

func TestRedirectRuleBoundaries(t *testing.T) {
	addr := &net.UDPAddr{Port: 1}
	for _, tc := range []struct {
		name  string
		ports eUtils.PortUnion
		noOp  bool
	}{
		{"nil", nil, true},
		{"empty", eUtils.PortUnion{}, true},
		{"target only", eUtils.PortUnion{{Start: 1, End: 1}}, true},
		{"duplicate target", eUtils.PortUnion{{Start: 1, End: 1}, {Start: 1, End: 1}}, false},
		{"duplicate range", eUtils.PortUnion{{Start: 1, End: 4}, {Start: 1, End: 4}}, false},
		{"overlap", eUtils.PortUnion{{Start: 1, End: 4}, {Start: 4, End: 5}}, false},
		{"reversed", eUtils.PortUnion{{Start: 1, End: 0}}, false},
		{"zero start", eUtils.PortUnion{{End: 1}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.ports)
			var d RedirectDiagnostics
			// No invalid or empty input may reach the backend.
			cleanup, err := setupWithDiagnostics(&d, addr, tc.ports,
				func(*net.UDPAddr, eUtils.PortUnion) (*net.UDPConn, error) {
					t.Fatal("unexpected backend call")
					return nil, nil
				})
			require.Nil(t, cleanup)
			if tc.noOp {
				require.NoError(t, err)
				require.Equal(t, RedirectSnapshot{NoOp: 1}, d.Snapshot())
			} else {
				require.ErrorIs(t, err, errInvalidRedirect)
				require.Equal(t, RedirectSnapshot{Rejected: 1}, d.Snapshot())
			}
			require.Empty(t, redirectPortUnion(tc.ports))
			require.Equal(t, before, tc.ports)
		})
	}
}

func TestRedirectDiagnostics(t *testing.T) {
	addr := &net.UDPAddr{Port: 65534}
	ports := eUtils.PortUnion{{Start: 65534, End: 65535}}
	cleanup := new(net.UDPConn)
	backendErr := errors.New("apply failed")
	success := func(*net.UDPAddr, eUtils.PortUnion) (*net.UDPConn, error) { return cleanup, nil }
	fail := func(*net.UDPAddr, eUtils.PortUnion) (*net.UDPConn, error) { return nil, backendErr }
	var disabled *RedirectDiagnostics
	require.Zero(t, testing.AllocsPerRun(100, func() {
		_, _ = setupWithDiagnostics(disabled, addr, ports, success)
		_, _ = disabled.SetupUDPPortRedirect(addr, nil)
		_ = disabled.Snapshot()
	}))
	require.Zero(t, disabled.Snapshot())

	var d RedirectDiagnostics
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			got, err := setupWithDiagnostics(&d, addr, ports, success)
			if err != nil || got != cleanup {
				t.Error("setup lost its cleanup handle")
			}
			got, err = setupWithDiagnostics(&d, addr, ports, fail)
			if got != nil || !errors.Is(err, backendErr) {
				t.Error("setup lost its error or returned a typed nil")
			}
			_ = d.Snapshot()
		})
	}
	wg.Wait()
	require.Equal(t, RedirectSnapshot{Validated: 64, Applied: 32, Failed: 32}, d.Snapshot())
}
