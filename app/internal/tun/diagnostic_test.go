package tun

import (
	"net/netip"
	"testing"
	"time"
)

func TestServerDiagnose(t *testing.T) {
	s := &Server{
		IfName: "private-interface", MTU: 1500, Timeout: 5 * time.Minute, AutoRoute: true,
		Inet4Address:             []netip.Prefix{netip.MustParsePrefix("192.0.2.1/30")},
		Inet6Address:             []netip.Prefix{netip.MustParsePrefix("2001:db8::/127")},
		Inet4RouteAddress:        []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Inet6RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("2001:db8::1/128")},
	}
	want := Diagnostic{
		Valid: true, HasName: true, MTU: 1500, Timeout: 5 * time.Minute, AutoRoute: true,
		IPv4: FamilyDiagnostic{Addresses: 1, Routes: 1, HasNextAddress: true},
		IPv6: FamilyDiagnostic{Addresses: 1, Exclusions: 1, HasNextAddress: true},
	}
	// Read the same configuration concurrently, without opening a device.
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := s.Diagnose(); got != want {
				t.Fatalf("诊断结果不符，得到 %+v", got)
			}
			if s.IfName != "private-interface" || s.Inet4Address[0].String() != "192.0.2.1/30" {
				t.Fatal("诊断修改了接口配置")
			}
		})
	}
}

func TestServerDiagnoseConstraints(t *testing.T) {
	if (*Server)(nil).Diagnose() != (Diagnostic{}) {
		t.Fatal("空服务不应有有效配置")
	}
	v4 := netip.MustParsePrefix("192.0.2.0/31")
	v6 := netip.MustParsePrefix("2001:db8::/127")
	for _, tt := range []struct {
		name      string
		configure func(*Server)
		valid     bool
	}{
		{"IPv4 only", func(s *Server) { s.Inet4Address = []netip.Prefix{v4} }, true},
		{"IPv6 only", func(s *Server) {
			s.Inet4Address = nil
			s.Inet6Address = []netip.Prefix{v6}
		}, true},
		{"no address", func(s *Server) { s.Inet4Address = nil }, false},
		{"no name", func(s *Server) { s.IfName = "" }, false},
		{"no MTU", func(s *Server) { s.MTU = 0 }, false},
		{"negative timeout", func(s *Server) { s.Timeout = -1 }, false},
		{"last address", func(s *Server) { s.Inet4Address[0] = netip.MustParsePrefix("192.0.2.3/30") }, false},
		{"single IPv6", func(s *Server) { s.Inet6Address = []netip.Prefix{netip.MustParsePrefix("2001:db8::1/128")} }, false},
		{"wrong family", func(s *Server) { s.Inet4Address[0] = v6 }, false},
		{"invalid route", func(s *Server) { s.Inet6RouteAddress = []netip.Prefix{v6, {}} }, false},
		{"wrong exclusion", func(s *Server) { s.Inet4RouteExcludeAddress = []netip.Prefix{v6} }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{IfName: "tun0", MTU: 1500, Timeout: time.Minute, Inet4Address: []netip.Prefix{v4}}
			tt.configure(s)
			if got := s.Diagnose(); got.Valid != tt.valid {
				t.Fatalf("配置有效性判断有误，得到 %+v", got)
			}
		})
	}
}
