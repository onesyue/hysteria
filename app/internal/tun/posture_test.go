package tun

import (
	"net/netip"
	"testing"
	"time"
)

func TestCheckConfig(t *testing.T) {
	a := netip.AddrFrom4([4]byte{192, 0, 2, 2})
	b := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8})
	v4 := netip.PrefixFrom(a, 31)
	v6 := netip.PrefixFrom(b, 127)
	host := netip.PrefixFrom(a, 32)
	mapped := netip.PrefixFrom(netip.AddrFrom16(a.As16()), 127)
	for _, tc := range []struct {
		name   string
		config *Server
		want   Posture
	}{
		{"nil", nil, Empty},
		{"empty", &Server{}, Empty},
		{"zero timeout", &Server{Inet4Address: []netip.Prefix{v4}}, InvalidTimeout},
		{"negative timeout", &Server{Timeout: -1, Inet6Address: []netip.Prefix{v6}}, InvalidTimeout},
		{"invalid second", &Server{Timeout: 1, Inet4Address: []netip.Prefix{v4, {}}}, InvalidAddress},
		{"wrong family", &Server{Timeout: 1, Inet4Address: []netip.Prefix{v6}}, InvalidAddress},
		{"mapped", &Server{Timeout: 1, Inet6Address: []netip.Prefix{mapped}}, InvalidAddress},
		{"single address", &Server{Timeout: 1, Inet4Address: []netip.Prefix{host}}, NoPeer},
		{"last address", &Server{Timeout: 1, Inet4Address: []netip.Prefix{netip.PrefixFrom(a.Next(), 31)}}, NoPeer},
		{"no v6 peer", &Server{Timeout: 1, Inet6Address: []netip.Prefix{netip.PrefixFrom(b, 128)}}, NoPeer},
		{"bad route", &Server{Timeout: 1, Inet4Address: []netip.Prefix{v4}, AutoRoute: true, Inet4RouteAddress: []netip.Prefix{v6}}, InvalidRoute},
		{"bad exclusion", &Server{Timeout: 1, Inet6Address: []netip.Prefix{v6}, AutoRoute: true, Inet6RouteExcludeAddress: []netip.Prefix{{}}}, InvalidRoute},
		{"inactive routes", &Server{Timeout: 1, Inet4Address: []netip.Prefix{v4}, Inet4RouteAddress: []netip.Prefix{{}}}, OK},
		{"dual stack", &Server{
			Timeout: time.Second, Inet4Address: []netip.Prefix{v4}, Inet6Address: []netip.Prefix{v6},
			AutoRoute: true, Inet4RouteAddress: []netip.Prefix{v4}, Inet4RouteExcludeAddress: []netip.Prefix{host},
		}, OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckConfig(tc.config); got != tc.want {
				t.Errorf("class = %s, want %s", got, tc.want)
			}
		})
	}
}
