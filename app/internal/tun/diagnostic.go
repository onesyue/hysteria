package tun

import (
	"net/netip"
	"time"
)

// Diagnostic describes the configured interface, without probing the OS or
// retaining names, addresses, client state or loggers.
type Diagnostic struct {
	Valid      bool
	HasName    bool
	MTU        uint32
	Timeout    time.Duration
	AutoRoute  bool
	IPv4, IPv6 FamilyDiagnostic
}

// FamilyDiagnostic counts configured prefixes, including inactive routes.
// HasNextAddress checks the first interface prefix used by the system stack.
type FamilyDiagnostic struct {
	Addresses, Routes, Exclusions int
	InvalidPrefixes               int
	HasNextAddress                bool
}

// Diagnose checks a server after configuration defaults have been applied.
// Valid only covers the static interface settings, not platform support.
func (s *Server) Diagnose() Diagnostic {
	if s == nil {
		return Diagnostic{}
	}
	d := Diagnostic{
		HasName:   s.IfName != "",
		MTU:       s.MTU,
		Timeout:   s.Timeout,
		AutoRoute: s.AutoRoute,
		IPv4:      diagnoseFamily(true, s.Inet4Address, s.Inet4RouteAddress, s.Inet4RouteExcludeAddress),
		IPv6:      diagnoseFamily(false, s.Inet6Address, s.Inet6RouteAddress, s.Inet6RouteExcludeAddress),
	}
	d.Valid = d.HasName && d.MTU > 0 && d.Timeout > 0 &&
		d.IPv4.Addresses+d.IPv6.Addresses > 0 && d.IPv4.valid() && d.IPv6.valid()
	return d
}

func (d FamilyDiagnostic) valid() bool {
	return d.InvalidPrefixes == 0 && (d.Addresses == 0 || d.HasNextAddress)
}

func diagnoseFamily(ipv4 bool, addresses, routes, exclusions []netip.Prefix) FamilyDiagnostic {
	d := FamilyDiagnostic{Addresses: len(addresses), Routes: len(routes), Exclusions: len(exclusions)}
	for _, prefixes := range [][]netip.Prefix{addresses, routes, exclusions} {
		for _, p := range prefixes {
			if !p.IsValid() || p.Addr().Is4() != ipv4 {
				d.InvalidPrefixes++
			}
		}
	}
	if len(addresses) != 0 {
		p := addresses[0]
		d.HasNextAddress = p.Addr().Is4() == ipv4 && p.Contains(p.Addr().Next())
	}
	return d
}
