package outbounds

import "sync"

// Diagnostics aggregates routing decisions across the chains passed to Wrap.
// The zero value is ready for use. No request, outbound or error is retained.
type Diagnostics struct {
	mu     sync.Mutex
	totals Snapshot
}

// Snapshot reports selections, not dial outcomes. Each valid ACL dispatch
// matches or defaults. Rejected counts selections of the built-in reject
// outbound and Hijacked counts address rewrites, so these can overlap.
//
// Each valid DNS dispatch is a literal or one of the four lookup results.
// DNSErrors also counts partial failures where one family is still usable.
type Snapshot struct {
	ACLMatched  uint64
	ACLDefault  uint64
	ACLRejected uint64
	ACLHijacked uint64
	ACLInvalid  uint64

	DNSLiteral   uint64
	DNSIPv4Only  uint64
	DNSIPv6Only  uint64
	DNSDualStack uint64
	DNSEmpty     uint64
	DNSErrors    uint64
	DNSInvalid   uint64
}

// Snapshot returns a consistent copy without resetting the counters.
func (d *Diagnostics) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.totals
}

// Wrap instruments the leading DNS resolvers and ACL engine in a chain,
// e.g. d.Wrap(NewSystemResolver(engine)). Other outbounds are passed through.
// The original pipeline remains unchanged. Wrap individual branches separately
// if their own selections should also be counted.
func (d *Diagnostics) Wrap(ob PluggableOutbound) PluggableOutbound {
	if d == nil || missingOutbound(ob) {
		return ob
	}
	switch stage := ob.(type) {
	case *dnsResolver:
		r := *stage
		r.diagnostics = d
		r.next = d.Wrap(r.next)
		return &r
	case *aclEngine:
		a := *stage
		a.diagnostics = d
		return &a
	default:
		return ob
	}
}

func (d *Diagnostics) recordACL(matched, rejected, hijacked bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if matched {
		d.totals.ACLMatched++
	} else {
		d.totals.ACLDefault++
	}
	if rejected {
		d.totals.ACLRejected++
	}
	if hijacked {
		d.totals.ACLHijacked++
	}
}

func (d *Diagnostics) recordDNS(literal bool, info *ResolveInfo) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case literal:
		d.totals.DNSLiteral++
	case info.IPv4 != nil && info.IPv6 != nil:
		d.totals.DNSDualStack++
	case info.IPv4 != nil:
		d.totals.DNSIPv4Only++
	case info.IPv6 != nil:
		d.totals.DNSIPv6Only++
	default:
		d.totals.DNSEmpty++
	}
	if info.Err != nil {
		d.totals.DNSErrors++
	}
}
