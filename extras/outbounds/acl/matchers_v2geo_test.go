package acl

import (
	"net"
	"testing"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl/v2geo"
	"github.com/stretchr/testify/assert"
)

func Test_geoipMatcher_Match(t *testing.T) {
	geoipMap, err := v2geo.LoadGeoIP("v2geo/geoip.dat")
	assert.NoError(t, err)
	m, err := newGeoIPMatcher(geoipMap["us"])
	assert.NoError(t, err)

	tests := []struct {
		name string
		host HostInfo
		want bool
	}{
		{
			name: "IPv4 match",
			host: HostInfo{
				IPv4: net.ParseIP("73.222.1.100"),
			},
			want: true,
		},
		{
			name: "IPv4 no match",
			host: HostInfo{
				IPv4: net.ParseIP("123.123.123.123"),
			},
			want: false,
		},
		{
			name: "IPv6 match",
			host: HostInfo{
				IPv6: net.ParseIP("2607:f8b0:4005:80c::2004"),
			},
			want: true,
		},
		{
			name: "IPv6 no match",
			host: HostInfo{
				IPv6: net.ParseIP("240e:947:6001::1f8"),
			},
			want: false,
		},
		{
			name: "both nil",
			host: HostInfo{
				IPv4: nil,
				IPv6: nil,
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equalf(t, tt.want, m.Match(tt.host), "Match(%v)", tt.host)
		})
	}
}

func Test_geositeMatcher_Match(t *testing.T) {
	geositeMap, err := v2geo.LoadGeoSite("v2geo/geosite.dat")
	assert.NoError(t, err)

	tests := []struct {
		name  string
		attrs []string
		host  HostInfo
		want  bool
	}{
		{
			name:  "subdomain",
			attrs: nil,
			host: HostInfo{
				Name: "poop.i-book.com",
			},
			want: true,
		},
		{
			name:  "subdomain root",
			attrs: nil,
			host: HostInfo{
				Name: "applepaycash.net",
			},
			want: true,
		},
		{
			name:  "full",
			attrs: nil,
			host: HostInfo{
				Name: "courier-push-apple.com.akadns.net",
			},
			want: true,
		},
		{
			name:  "regexp",
			attrs: nil,
			host: HostInfo{
				Name: "cdn4.apple-mapkit.com",
			},
			want: true,
		},
		{
			name:  "attr match",
			attrs: []string{"cn"},
			host: HostInfo{
				Name: "bag.itunes.apple.com",
			},
			want: true,
		},
		{
			name:  "attr multi no match",
			attrs: []string{"cn", "haha"},
			host: HostInfo{
				Name: "bag.itunes.apple.com",
			},
			want: false,
		},
		{
			name:  "attr no match",
			attrs: []string{"cn"},
			host: HostInfo{
				Name: "mr-apple.com.tw",
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Yue fork: the attribute gate is folded into the index that the
			// first Match builds (see buildIndex), exactly as production fixes
			// Attrs once in newGeositeMatcher. Build one matcher per case
			// instead of mutating Attrs on a shared, already-indexed one.
			m, err := newGeositeMatcher(geositeMap["apple"], tt.attrs)
			assert.NoError(t, err)
			assert.Equalf(t, tt.want, m.Match(tt.host), "Match(%v)", tt.host)
		})
	}
}

func TestGeositeRootSuffixMatchIsAllocationFree(t *testing.T) {
	m := &geositeMatcher{Domains: []geositeDomain{{
		Type:  geositeDomainRoot,
		Value: "example.com",
	}}}
	for _, test := range []struct {
		name string
		want bool
	}{
		{name: "example.com", want: true},
		{name: "www.example.com", want: true},
		{name: "notexample.com", want: false},
		{name: "example.com.invalid", want: false},
		{name: "", want: false},
	} {
		if got := m.Match(HostInfo{Name: test.name}); got != test.want {
			t.Errorf("Match(%q) = %v, want %v", test.name, got, test.want)
		}
	}
	if allocs := testing.AllocsPerRun(1000, func() {
		_ = m.Match(HostInfo{Name: "www.example.com"})
	}); allocs != 0 {
		t.Fatalf("root suffix match allocations = %v, want 0", allocs)
	}
}

func TestGeoMatchersOwnLoaderInputs(t *testing.T) {
	for _, ip := range []net.IP{net.IPv4(1, 2, 3, 4).To4(), net.IPv6loopback} {
		raw := append([]byte(nil), ip...)
		m, err := newGeoIPMatcher(&v2geo.GeoIP{Cidr: []*v2geo.CIDR{{Ip: raw, Prefix: uint32(len(raw) * 8)}}})
		if err != nil {
			t.Fatal("cannot compile synthetic address")
		}
		raw[0]++
		if !m.matchIP(ip) {
			t.Fatal("source mutation changed address matcher")
		}
	}
	attrs := []string{"allowed"}
	m, err := newGeositeMatcher(&v2geo.GeoSite{Domain: []*v2geo.Domain{{
		Type: v2geo.Domain_Full, Value: "a.test", Attribute: []*v2geo.Domain_Attribute{{Key: "allowed"}},
	}}}, attrs)
	if err != nil {
		t.Fatal("cannot compile synthetic domain")
	}
	attrs[0] = "other"
	assert.True(t, m.Match(HostInfo{Name: "a.test"}))
}

func TestGeoMatchersRejectMalformedRecords(t *testing.T) {
	for _, cidr := range []*v2geo.CIDR{nil, {Ip: make([]byte, 4), Prefix: 33}, {Ip: make([]byte, 16), Prefix: 129}} {
		_, err := newGeoIPMatcher(&v2geo.GeoIP{Cidr: []*v2geo.CIDR{cidr}})
		assert.Error(t, err)
	}
	for _, domain := range []*v2geo.Domain{nil, {Attribute: []*v2geo.Domain_Attribute{nil}}} {
		_, err := newGeositeMatcher(&v2geo.GeoSite{Domain: []*v2geo.Domain{domain}}, nil)
		assert.Error(t, err)
	}
}
