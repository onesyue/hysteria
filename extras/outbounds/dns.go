package outbounds

import (
	"errors"
	"net"
	"sync"
)

var errInvalidResolverRequest = errors.New("missing DNS host or outbound")

type dnsResolver struct {
	next        PluggableOutbound
	lookup      func(string) *ResolveInfo
	diagnostics *Diagnostics
}

func newDNSResolver(next PluggableOutbound, lookup func(string) *ResolveInfo) *dnsResolver {
	if missingOutbound(next) {
		next = nil
	}
	return &dnsResolver{next: next, lookup: lookup}
}

// Keep the A and AAAA results independent, including their retry budgets.
// A partial failure still forwards the other family. Prefer the A error if both fail.
func lookupBoth(host string, lookup4, lookup6 func(string) (net.IP, error), attempts int) *ResolveInfo {
	try := func(lookup func(string) (net.IP, error)) (ip net.IP, err error) {
		for range attempts {
			ip, err = lookup(host)
			if err == nil {
				break
			}
		}
		return ip, err
	}
	var wg sync.WaitGroup
	var ip4 net.IP
	var err4 error
	wg.Go(func() { ip4, err4 = try(lookup4) })
	ip6, err6 := try(lookup6)
	wg.Wait()
	if err4 == nil {
		err4 = err6
	}
	return &ResolveInfo{IPv4: ip4, IPv6: ip6, Err: err4}
}

// Each dispatch owns its resolution, even when the caller reuses an address.
// DNS errors travel with the request so the next stage can still use the host.
func (r *dnsResolver) resolve(addr *AddrEx) (*AddrEx, error) {
	if addr == nil || addr.Host == "" || r.next == nil {
		if d := r.diagnostics; d != nil {
			d.mu.Lock()
			d.totals.DNSInvalid++
			d.mu.Unlock()
		}
		return nil, errInvalidResolverRequest
	}
	req := *addr
	literal := tryParseIP(&req)
	if !literal {
		req.ResolveInfo = r.lookup(req.Host)
	}
	if d := r.diagnostics; d != nil {
		d.recordDNS(literal, req.ResolveInfo)
	}
	return &req, nil
}

func (r *dnsResolver) TCP(addr *AddrEx) (net.Conn, error) {
	req, err := r.resolve(addr)
	if err != nil {
		return nil, err
	}
	return r.next.TCP(req)
}

func (r *dnsResolver) UDP(addr *AddrEx) (UDPConn, error) {
	req, err := r.resolve(addr)
	if err != nil {
		return nil, err
	}
	return r.next.UDP(req)
}

func (r *dnsResolver) CheckUDP(addr *AddrEx) error {
	req, err := r.resolve(addr)
	if err != nil {
		return err
	}
	return r.next.CheckUDP(req)
}
