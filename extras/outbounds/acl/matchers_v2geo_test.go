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

type testGeoIPList struct {
	stubGeoSite
	entries []*v2geo.CIDR
}

func (l testGeoIPList) LoadGeoIP() (map[string]*v2geo.GeoIP, error) {
	return map[string]*v2geo.GeoIP{"test": {Cidr: l.entries}}, nil
}

func TestGeoIPOverlappingPrefixes(t *testing.T) {
	entries := []*v2geo.CIDR{
		{Ip: net.ParseIP("192.0.2.0").To4(), Prefix: 28},
		{Ip: net.ParseIP("192.0.2.1").To4(), Prefix: 24},
		{Ip: net.ParseIP("192.0.2.16").To4(), Prefix: 28},
		{Ip: net.ParseIP("192.0.2.32").To4(), Prefix: 28},
		{Ip: net.ParseIP("198.51.100.0").To4(), Prefix: 24},
		{Ip: net.ParseIP("2001:db8::1"), Prefix: 128},
		{Ip: net.ParseIP("::ffff:203.0.113.128"), Prefix: 121},
	}
	m, err := newGeoIPMatcher(&v2geo.GeoIP{Cidr: entries})
	if err != nil {
		t.Fatal(err)
	}
	// The loader may reuse the bytes after compilation.
	entries[5].Ip[15] = 2
	for _, tt := range []struct {
		name string
		want bool
	}{
		{"192.0.2.0", true},
		{"::ffff:192.0.2.255", true},
		{"192.0.3.0", false},
		{"198.51.100.0", true},
		{"2001:db8::1", true},
		{"2001:db8::2", false},
		{"203.0.113.255", true},
		{"203.0.113.127", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, m.Match(hostInfoFromString(tt.name)))
		})
	}
}

func TestGeoIPInvalidPrefix(t *testing.T) {
	for _, tt := range []struct {
		name  string
		entry *v2geo.CIDR
	}{
		{"IPv4", &v2geo.CIDR{Ip: make([]byte, 4), Prefix: 33}},
		{"IPv6", &v2geo.CIDR{Ip: make([]byte, 16), Prefix: 129}},
		{"missing", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			loader := testGeoIPList{entries: []*v2geo.CIDR{tt.entry}}
			rules := []Rule{{Outbound: "ob", Match: `geoip("test")`, Source: "line 3"}}
			rs, trace, err := CompileWithTrace(rules, map[string]int{"ob": 1}, 1, loader)
			assert.Nil(t, rs)
			assert.ErrorContains(t, err, "error at line 3: GeoIP")
			assert.Equal(t, Trace{{0, TraceInvalidMatcher}}, trace)
		})
	}
}
