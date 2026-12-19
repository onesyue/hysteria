package outbounds

import "net"

// NewSystemResolver resolves hostnames with the system resolver before
// forwarding them, e.g. so ACL IP rules can also match domain requests.
func NewSystemResolver(next PluggableOutbound) PluggableOutbound {
	return newDNSResolver(next, func(host string) *ResolveInfo {
		ips, err := net.LookupIP(host)
		if err != nil {
			return &ResolveInfo{Err: err}
		}
		ipv4, ipv6 := splitIPv4IPv6(ips)
		return &ResolveInfo{IPv4: ipv4, IPv6: ipv6}
	})
}
