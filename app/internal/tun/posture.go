package tun

import "net/netip"

type Posture string

const (
	OK             Posture = "ok"
	Empty          Posture = "empty"
	InvalidTimeout Posture = "invalid_timeout"
	InvalidAddress Posture = "invalid_address"
	NoPeer         Posture = "no_peer"
	InvalidRoute   Posture = "invalid_route"
)

// CheckConfig inspects only configured addresses, active routes and timeout.
// It needs no client, system interface or IPv6 capability probe.
func CheckConfig(s *Server) Posture {
	if s == nil || len(s.Inet4Address)+len(s.Inet6Address) == 0 {
		return Empty
	}
	if s.Timeout <= 0 {
		return InvalidTimeout
	}
	for _, family := range []struct {
		v4                            bool
		addresses, routes, exclusions []netip.Prefix
	}{
		{true, s.Inet4Address, s.Inet4RouteAddress, s.Inet4RouteExcludeAddress},
		{false, s.Inet6Address, s.Inet6RouteAddress, s.Inet6RouteExcludeAddress},
	} {
		if !validPrefixes(family.addresses, family.v4) {
			return InvalidAddress
		}
		if len(family.addresses) > 0 {
			first := family.addresses[0]
			if !first.Contains(first.Addr().Next()) {
				return NoPeer
			}
		}
		if s.AutoRoute && (!validPrefixes(family.routes, family.v4) || !validPrefixes(family.exclusions, family.v4)) {
			return InvalidRoute
		}
	}
	return OK
}

func validPrefixes(prefixes []netip.Prefix, v4 bool) bool {
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Is4() != v4 || p.Addr().Is4In6() {
			return false
		}
	}
	return true
}
