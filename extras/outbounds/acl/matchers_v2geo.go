package acl

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl/v2geo"
)

var _ hostMatcher = (*geoipMatcher)(nil)

type geoipMatcher struct {
	Prefixes []netip.Prefix // sorted, disjoint
	Inverse  bool
}

// matchIP checks the last network starting at or before the address.
// Note that this function does NOT handle the Inverse flag.
func (m *geoipMatcher) matchIP(ip net.IP) bool {
	addr := ipToAddr(ip)
	i := sort.Search(len(m.Prefixes), func(i int) bool {
		return addr.Less(m.Prefixes[i].Addr())
	})
	return i > 0 && m.Prefixes[i-1].Contains(addr)
}

func (m *geoipMatcher) Match(host HostInfo) bool {
	if host.IPv4 != nil {
		if m.matchIP(host.IPv4) {
			return !m.Inverse
		}
	}
	if host.IPv6 != nil {
		if m.matchIP(host.IPv6) {
			return !m.Inverse
		}
	}
	return m.Inverse
}

func newGeoIPMatcher(list *v2geo.GeoIP) (*geoipMatcher, error) {
	// Store address values, not slices owned by a reloadable GeoLoader.
	prefixes := make([]netip.Prefix, 0, len(list.Cidr))
	for i, cidr := range list.Cidr {
		addr, ok := netip.AddrFromSlice(cidr.GetIp())
		if !ok {
			return nil, fmt.Errorf("GeoIP CIDR[%d]: invalid IP length", i)
		}
		bits := cidr.Prefix
		if bits > uint32(addr.BitLen()) {
			return nil, fmt.Errorf("GeoIP CIDR[%d]: invalid prefix length %d for %d-bit address", i, bits, addr.BitLen())
		}
		if addr.Is4In6() && bits >= 96 {
			addr, bits = addr.Unmap(), bits-96
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, int(bits)).Masked())
	}
	// A narrower network can hide its parent during binary search. With
	// equal starts sorted broadest first, only the last kept prefix can
	// contain the next one.
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	kept := prefixes[:0]
	for _, p := range prefixes {
		if len(kept) == 0 || !kept[len(kept)-1].Contains(p.Addr()) {
			kept = append(kept, p)
		}
	}
	return &geoipMatcher{Prefixes: kept, Inverse: list.InverseMatch}, nil
}

var _ hostMatcher = (*geositeMatcher)(nil)

type geositeDomainType int

const (
	geositeDomainPlain geositeDomainType = iota
	geositeDomainRegex
	geositeDomainRoot
	geositeDomainFull
)

type geositeDomain struct {
	Type  geositeDomainType
	Value string
	Regex *regexp.Regexp
	Attrs map[string]bool
}

type geositeMatcher struct {
	Domains []geositeDomain
	// Attributes are matched using "and" logic - if you have multiple attributes here,
	// a domain must have all of those attributes to be considered a match.
	// Fixed by newGeositeMatcher; the first Match folds it into the index, so
	// it must not change afterwards.
	Attrs []string

	// Yue fork patch (2026-09-08): upstream Match is a linear scan over every entry of the
	// category, for every connection. The fleet ACL references exactly one
	// geosite category, category-ads-all, which carries 189,166 entries and is
	// 100% Domain_RootDomain — so a connection to a non-ad host paid ~189k
	// suffix comparisons before the rule could be declined. It was the largest
	// single application-level function in the 2026-09-08 fleet CPU profile
	// (2.27% cum / 1.37% flat merged over 16 live node profiles).
	//
	// full/root turn the exact and label-suffix classes into map lookups; only
	// Plain (substring) and Regex entries, which no fleet category currently
	// uses, keep the linear path. The attribute gate does not depend on the
	// host, so it is applied once at build time — which is what makes the
	// indexed result provably identical to the scan (see
	// TestGeositeIndexMatchesLinearScan).
	indexOnce sync.Once
	full      map[string]struct{}
	root      map[string]struct{}
	residual  []geositeDomain
}

// attrsAllow is the host-independent half of matchDomain.
func (m *geositeMatcher) attrsAllow(domain geositeDomain) bool {
	if len(m.Attrs) == 0 {
		return true
	}
	if len(domain.Attrs) == 0 {
		return false
	}
	for _, attr := range m.Attrs {
		if !domain.Attrs[attr] {
			return false
		}
	}
	return true
}

func (m *geositeMatcher) buildIndex() {
	var full, root map[string]struct{}
	var residual []geositeDomain
	for _, domain := range m.Domains {
		if !m.attrsAllow(domain) {
			continue
		}
		switch domain.Type {
		case geositeDomainFull:
			if full == nil {
				full = make(map[string]struct{})
			}
			full[domain.Value] = struct{}{}
		case geositeDomainRoot:
			if root == nil {
				root = make(map[string]struct{})
			}
			root[domain.Value] = struct{}{}
		case geositeDomainPlain, geositeDomainRegex:
			residual = append(residual, domain)
		default:
			// Unknown types match nothing (upstream matchDomain returns false),
			// so dropping them here is what keeps the two paths equivalent.
		}
	}
	m.full, m.root, m.residual = full, root, residual
	// The index owns every entry it can answer for, and the map keys share the
	// original strings. Releasing the slice keeps the patch close to memory
	// neutral instead of holding both representations for the life of the
	// process — this runs on 2 GiB nodes with a hard per-container mem_limit.
	m.Domains = nil
}

func (m *geositeMatcher) matchDomain(domain geositeDomain, host HostInfo) bool {
	// Match attributes first
	if len(m.Attrs) > 0 {
		if len(domain.Attrs) == 0 {
			return false
		}
		for _, attr := range m.Attrs {
			if !domain.Attrs[attr] {
				return false
			}
		}
	}

	switch domain.Type {
	case geositeDomainPlain:
		return strings.Contains(host.Name, domain.Value)
	case geositeDomainRegex:
		if domain.Regex != nil {
			return domain.Regex.MatchString(host.Name)
		}
	case geositeDomainFull:
		return host.Name == domain.Value
	case geositeDomainRoot:
		if host.Name == domain.Value {
			return true
		}
		// Avoid allocating "."+domain.Value for every rule comparison while
		// preserving the DNS label boundary.
		n, v := len(host.Name), len(domain.Value)
		return n > v && host.Name[n-v-1] == '.' && host.Name[n-v:] == domain.Value
	default:
		return false
	}
	return false
}

func (m *geositeMatcher) Match(host HostInfo) bool {
	m.indexOnce.Do(m.buildIndex)
	if len(m.full) > 0 {
		if _, ok := m.full[host.Name]; ok {
			return true
		}
	}
	if len(m.root) > 0 {
		// Upstream root semantics: equal to the value, or the value preceded by
		// a label boundary. Every such boundary is a '.' in host.Name, so
		// probing each one covers exactly the same set of entries.
		if _, ok := m.root[host.Name]; ok {
			return true
		}
		for i := 0; i < len(host.Name); i++ {
			if host.Name[i] != '.' {
				continue
			}
			if _, ok := m.root[host.Name[i+1:]]; ok {
				return true
			}
		}
	}
	for _, domain := range m.residual {
		if m.matchDomain(domain, host) {
			return true
		}
	}
	return false
}

func newGeositeMatcher(list *v2geo.GeoSite, attrs []string) (*geositeMatcher, error) {
	domains := make([]geositeDomain, len(list.Domain))
	for i, domain := range list.Domain {
		switch domain.Type {
		case v2geo.Domain_Plain:
			domains[i] = geositeDomain{
				Type:  geositeDomainPlain,
				Value: domain.Value,
				Attrs: domainAttributeToMap(domain.Attribute),
			}
		case v2geo.Domain_Regex:
			regex, err := regexp.Compile(domain.Value)
			if err != nil {
				return nil, err
			}
			domains[i] = geositeDomain{
				Type:  geositeDomainRegex,
				Regex: regex,
				Attrs: domainAttributeToMap(domain.Attribute),
			}
		case v2geo.Domain_Full:
			domains[i] = geositeDomain{
				Type:  geositeDomainFull,
				Value: domain.Value,
				Attrs: domainAttributeToMap(domain.Attribute),
			}
		case v2geo.Domain_RootDomain:
			domains[i] = geositeDomain{
				Type:  geositeDomainRoot,
				Value: domain.Value,
				Attrs: domainAttributeToMap(domain.Attribute),
			}
		default:
			return nil, errors.New("unsupported domain type")
		}
	}
	return &geositeMatcher{
		Domains: domains,
		Attrs:   attrs,
	}, nil
}

func domainAttributeToMap(attrs []*v2geo.Domain_Attribute) map[string]bool {
	m := make(map[string]bool)
	for _, attr := range attrs {
		// Supposedly there are also int attributes,
		// but nobody seems to use them, so we treat everything as boolean for now.
		m[attr.Key] = true
	}
	return m
}
