package acl

import (
	"fmt"
	"net"
	"testing"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl/v2geo"

	"github.com/stretchr/testify/assert"
)

var _ GeoLoader = (*testGeoLoader)(nil)

type testGeoLoader struct{}

func (l *testGeoLoader) LoadGeoIP() (map[string]*v2geo.GeoIP, error) {
	return v2geo.LoadGeoIP("v2geo/geoip.dat")
}

func (l *testGeoLoader) LoadGeoSite() (map[string]*v2geo.GeoSite, error) {
	return v2geo.LoadGeoSite("v2geo/geosite.dat")
}

func TestProtoPortBounds(t *testing.T) {
	for _, port := range []string{
		"tcp/", "udp/-1", "*/1-", "udp/1--2", "tcp/1-2-3", "tcp/2-1", "*/1/2",
		"tcp/65536", "udp/0-65536", "tcp/ 1-2", "tcp/1- 2", "tcp/+1", "*/1-*",
	} {
		t.Run(port, func(t *testing.T) {
			rules, err := TranslateText("\nob(all, "+port+")", "acl")
			if rules != nil || err == nil || err.Error() != "error at acl line 2: invalid protocol/port: "+port {
				t.Fatalf("unexpected rules %v, error %v", rules, err)
			}
		})
	}
	for _, tt := range []struct {
		name string
		want protoPort
	}{
		{"UDP/0-65535", protoPort{ProtocolUDP, true, 0, 65535}},
		{"*/65535-65535", protoPort{ProtocolBoth, true, 65535, 65535}},
		{"tcp/0", protoPort{ProtocolTCP, true, 0, 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseProtoPort(tt.name)
			if !ok || got != tt.want {
				t.Fatalf("got %v, %t, want %v", got, ok, tt.want)
			}
		})
	}
}

func TestCompile(t *testing.T) {
	ob1, ob2, ob3, ob4, ob5, ob6 := 1, 2, 3, 4, 5, 6
	rules := []TextRule{
		{
			Outbound:      "ob1",
			Address:       "1.2.3.4",
			ProtoPort:     "",
			HijackAddress: "",
		},
		{
			Outbound:      "ob2",
			Address:       "8.8.8.0/24",
			ProtoPort:     "*",
			HijackAddress: "1.1.1.1",
		},
		{
			Outbound:      "ob3",
			Address:       "all",
			ProtoPort:     "udp/443",
			HijackAddress: "",
		},
		{
			Outbound:      "ob1",
			Address:       "2606:4700::6810:85e5",
			ProtoPort:     "tcp",
			HijackAddress: "2606:4700::6810:85e6",
		},
		{
			Outbound:      "ob2",
			Address:       "2606:4700::/44",
			ProtoPort:     "*/8888",
			HijackAddress: "",
		},
		{
			Outbound:      "ob3",
			Address:       "*.v2ex.com",
			ProtoPort:     "udp",
			HijackAddress: "",
		},
		{
			Outbound:      "ob1",
			Address:       "crap.v2ex.com",
			ProtoPort:     "tcp/80",
			HijackAddress: "2.2.2.2",
		},
		{
			Outbound:      "ob2",
			Address:       "geoip:JP",
			ProtoPort:     "*/*",
			HijackAddress: "",
		},
		{
			Outbound:      "ob4",
			Address:       "geosite:4chan",
			ProtoPort:     "*/*",
			HijackAddress: "",
		},
		{
			Outbound:      "ob4",
			Address:       "geosite:google @cn",
			ProtoPort:     "*/*",
			HijackAddress: "",
		},
		{
			Outbound:      "ob5",
			Address:       "suffix:microsoft.com",
			ProtoPort:     "*/*",
			HijackAddress: "",
		},
		{
			Outbound:      "ob6",
			Address:       "all",
			ProtoPort:     "tcp/6881-6889",
			HijackAddress: "",
		},
		{
			Outbound:      "ob1",
			Address:       "dotpattern.test.", // trailing dot in pattern should be normalized away
			ProtoPort:     "tcp/443",
			HijackAddress: "",
		},
	}
	engines := compileBoth(t, rules, map[string]int{
		"ob1": ob1,
		"ob2": ob2,
		"ob3": ob3,
		"ob4": ob4,
		"ob5": ob5,
		"ob6": ob6,
	})

	tests := []struct {
		host         HostInfo
		proto        Protocol
		port         uint16
		wantOutbound int
		wantIP       net.IP
	}{
		{
			host: HostInfo{
				IPv4: net.ParseIP("1.2.3.4"),
			},
			proto:        ProtocolTCP,
			port:         1234,
			wantOutbound: ob1,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				IPv4: net.ParseIP("8.8.8.4"),
			},
			proto:        ProtocolUDP,
			port:         5353,
			wantOutbound: ob2,
			wantIP:       net.ParseIP("1.1.1.1"),
		},
		{
			host: HostInfo{
				Name: "lean.delicious.com",
			},
			proto:        ProtocolUDP,
			port:         443,
			wantOutbound: ob3,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				IPv6: net.ParseIP("2606:4700::6810:85e5"),
			},
			proto:        ProtocolTCP,
			port:         80,
			wantOutbound: ob1,
			wantIP:       net.ParseIP("2606:4700::6810:85e6"),
		},
		{
			host: HostInfo{
				IPv6: net.ParseIP("2606:4700:0:0:0:0:0:1"),
			},
			proto:        ProtocolUDP,
			port:         8888,
			wantOutbound: ob2,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "www.v2ex.com",
			},
			proto:        ProtocolUDP,
			port:         1234,
			wantOutbound: ob3,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "crap.v2ex.com",
			},
			proto:        ProtocolTCP,
			port:         80,
			wantOutbound: ob1,
			wantIP:       net.ParseIP("2.2.2.2"),
		},
		{
			host: HostInfo{
				Name: "crap.v2ex.com",
			},
			proto:        ProtocolTCP,
			port:         81,
			wantOutbound: 0,
		},
		{
			host: HostInfo{
				Name: "crap.v2ex.com",
			},
			proto:        ProtocolUDP,
			port:         80,
			wantOutbound: ob3,
		},
		{
			host: HostInfo{
				Name: "crap.v2ex.com",
			},
			proto:        ProtocolUDP,
			port:         81,
			wantOutbound: ob3,
		},
		{
			host: HostInfo{
				IPv4: net.ParseIP("210.140.92.187"),
			},
			proto:        ProtocolTCP,
			port:         25,
			wantOutbound: ob2,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				IPv4: net.ParseIP("175.45.176.73"),
			},
			proto:        ProtocolTCP,
			port:         80,
			wantOutbound: 0, // no match default
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "boards.4channel.org",
			},
			proto:        ProtocolTCP,
			port:         443,
			wantOutbound: ob4,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "gstatic-cn.com",
			},
			proto:        ProtocolUDP,
			port:         9999,
			wantOutbound: ob4,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "hoho.waymo.com",
			},
			proto:        ProtocolUDP,
			port:         9999,
			wantOutbound: 0, // no match default
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "microsoft.com",
			},
			proto:        ProtocolTCP,
			port:         6000,
			wantOutbound: ob5,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "real.microsoft.com",
			},
			proto:        ProtocolUDP,
			port:         5353,
			wantOutbound: ob5,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "fakemicrosoft.com",
			},
			proto:        ProtocolTCP,
			port:         5000,
			wantOutbound: 0, // no match default
			wantIP:       nil,
		},
		{
			host: HostInfo{
				IPv4: net.ParseIP("223.1.1.1"),
			},
			proto:        ProtocolTCP,
			port:         6883,
			wantOutbound: ob6, // match range port rule 6881-6889
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "crap.v2ex.com.", // trailing dot must not bypass exact domain rule
			},
			proto:        ProtocolTCP,
			port:         80,
			wantOutbound: ob1,
			wantIP:       net.ParseIP("2.2.2.2"),
		},
		{
			host: HostInfo{
				Name: "hoho.v2ex.com.", // trailing dot must not bypass wildcard domain rule
			},
			proto:        ProtocolUDP,
			port:         9999,
			wantOutbound: ob3,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "real.microsoft.com.", // trailing dot must not bypass suffix domain rule
			},
			proto:        ProtocolUDP,
			port:         5353,
			wantOutbound: ob5,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "microsoft.com...", // multiple trailing dots must also be normalized
			},
			proto:        ProtocolTCP,
			port:         6000,
			wantOutbound: ob5,
			wantIP:       nil,
		},
		{
			host: HostInfo{
				Name: "dotpattern.test", // host without dot must match rule whose pattern had a trailing dot
			},
			proto:        ProtocolTCP,
			port:         443,
			wantOutbound: ob1,
			wantIP:       nil,
		},
	}

	for _, engine := range engines {
		for _, test := range tests {
			testName := fmt.Sprintf("%s/%s|%s|%s#%s#%d", engine.Name, test.host.Name, test.host.IPv4, test.host.IPv6, test.proto, test.port)
			t.Run(testName, func(t *testing.T) {
				gotOutbound, gotIP := engine.Match(test.host, test.proto, test.port)
				assert.Equal(t, test.wantOutbound, gotOutbound)
				assert.Equal(t, test.wantIP, gotIP)
			})
		}
	}

	// Test Invalid Port Range Rule
	eb1 := 1
	invalidRules := []TextRule{
		{
			Outbound:      "eb1",
			Address:       "1.1.2.0/24",
			ProtoPort:     "*/3-1",
			HijackAddress: "",
		},
	}

	_, err := legacyCompile[int](invalidRules, map[string]int{
		"eb1": eb1,
	}, 100, &testGeoLoader{})
	assert.Error(t, err)
	_, err = translateTextRules(invalidRules, "")
	assert.Error(t, err)
}

type testEngine struct {
	Name  string
	Match func(host HostInfo, proto Protocol, port uint16) (int, net.IP)
}

// compileBoth compiles legacy rules with both the legacy compiler and the
// expr engine (through translation), so tests can run against both.
func compileBoth(t *testing.T, rules []TextRule, outbounds map[string]int) []testEngine {
	t.Helper()
	legacy, err := legacyCompile[int](rules, outbounds, 100, &testGeoLoader{})
	assert.NoError(t, err)
	translated, err := translateTextRules(rules, "")
	assert.NoError(t, err)
	compiled, err := Compile[int](translated, outbounds, 100, &testGeoLoader{})
	assert.NoError(t, err)
	return []testEngine{
		{"legacy", legacy.Match},
		{"expr", func(host HostInfo, proto Protocol, port uint16) (int, net.IP) {
			return compiled.Match(&Request{
				Proto: proto,
				Host:  host.Name,
				Port:  port,
				IPv4:  host.IPv4,
				IPv6:  host.IPv6,
			})
		}},
	}
}

func Test_parseGeoSiteName(t *testing.T) {
	tests := []struct {
		name  string
		s     string
		want  string
		want1 []string
	}{
		{
			name:  "no attrs",
			s:     "pornhub",
			want:  "pornhub",
			want1: []string{},
		},
		{
			name:  "one attr 1",
			s:     "xiaomi@cn",
			want:  "xiaomi",
			want1: []string{"cn"},
		},
		{
			name:  "one attr 2",
			s:     " google @jp ",
			want:  "google",
			want1: []string{"jp"},
		},
		{
			name:  "two attrs 1",
			s:     "netflix@jp@kr",
			want:  "netflix",
			want1: []string{"jp", "kr"},
		},
		{
			name:  "two attrs 2",
			s:     "netflix @xixi    @haha ",
			want:  "netflix",
			want1: []string{"xixi", "haha"},
		},
		{
			name:  "empty",
			s:     "",
			want:  "",
			want1: []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, got1 := parseGeoSiteName(tt.s)
			assert.Equalf(t, tt.want, got, "parseGeoSiteName(%v)", tt.s)
			assert.Equalf(t, tt.want1, got1, "parseGeoSiteName(%v)", tt.s)
		})
	}
}

func TestCompiledRuleBoundaries(t *testing.T) {
	rules, err := TranslateText(`
v4(192.0.2.129/25, TCP/65534-65535)
v6(2001:db8::1/127, udp/0-1)
exact(xn--bcher-kva.test, */443-443)
wild(**.xn--bcher-kva.test, tcp/443)
root(suffix:xn--bcher-kva.test)
`, "acl")
	if err != nil {
		t.Fatal(err)
	}
	rs, _, err := CompileWithTrace(rules, map[string]int{
		"v4": 1, "v6": 2, "exact": 3, "wild": 4, "root": 5,
	}, 16, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		req  Request
		want int
	}{
		{"first v4", Request{Host: "192.0.2.128", Proto: ProtocolTCP, Port: 65534}, 1},
		{"last v4 mapped", Request{Host: "::ffff:192.0.2.255", Proto: ProtocolTCP, Port: 65535}, 1},
		{"before v4", Request{Host: "192.0.2.127", Proto: ProtocolTCP, Port: 65535}, 0},
		{"below port", Request{IPv4: net.ParseIP("192.0.2.255"), Proto: ProtocolTCP, Port: 65533}, 0},
		{"wrong protocol", Request{IPv4: net.ParseIP("192.0.2.255"), Proto: ProtocolUDP, Port: 65535}, 0},
		{"first v6", Request{Host: "2001:db8::", Proto: ProtocolUDP, Port: 0}, 2},
		{"last v6 resolved", Request{Host: "a.test", IPv6: net.ParseIP("2001:db8::1"), Proto: ProtocolUDP, Port: 1}, 2},
		{"after v6", Request{Host: "2001:db8::2", Proto: ProtocolUDP, Port: 1}, 0},
		{"above port", Request{IPv6: net.ParseIP("2001:db8::1"), Proto: ProtocolUDP, Port: 2}, 0},
		{"exact ACE", Request{Host: "XN--BCHER-KVA.TEST.", Proto: ProtocolUDP, Port: 443}, 3},
		{"exact Unicode", Request{Host: "BÜCHER.test", Proto: ProtocolTCP, Port: 443}, 3},
		{"wildcard", Request{Host: "a.b.bücher.test", Proto: ProtocolTCP, Port: 443}, 4},
		{"suffix apex", Request{Host: "bücher.test", Proto: ProtocolTCP, Port: 444}, 5},
		{"suffix child", Request{Host: "a.xn--bcher-kva.test", Proto: ProtocolUDP, Port: 443}, 5},
		{"suffix boundary", Request{Host: "abücher.test", Proto: ProtocolUDP, Port: 443}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for range 2 {
				got, _ := rs.Match(&tt.req)
				assert.Equal(t, tt.want, got)
			}
			got, _, _ := rs.MatchWithTrace(&tt.req)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestInvalidRuleLocation(t *testing.T) {
	for _, tt := range []struct {
		name, match, source, want string
		outcome                   TraceOutcome
	}{
		{"blank expression", " \t ", "", "blank", TraceInvalidExpression},
		{"empty label", `domain("x..test")`, "", "empty label", TraceInvalidMatcher},
		{"leading dot", `suffix(".example.test")`, "acl line 7", "empty label", TraceInvalidMatcher},
		{"bad CIDR", `cidr("192.0.2.1/33")`, "", "invalid CIDR", TraceInvalidMatcher},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rules := []Rule{{Outbound: "ob"}, {Outbound: "ob", Match: tt.match, Source: tt.source}}
			rs, trace, err := CompileWithTrace(rules, map[string]int{"ob": 1}, 1, nil)
			var ce *CompilationError
			if rs != nil || !assert.ErrorAs(t, err, &ce) {
				t.Fatalf("expected a compilation error, got %v, %v", rs, err)
			}
			source := tt.source
			if source == "" {
				source = "rules[1]"
			}
			assert.Equal(t, source, ce.Source)
			assert.Contains(t, ce.Message, tt.want)
			assert.Equal(t, Trace{{0, TraceUnconditional}, {1, tt.outcome}}, trace)
		})
	}
}
