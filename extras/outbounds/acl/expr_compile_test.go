package acl

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl/v2geo"

	"github.com/stretchr/testify/assert"
)

func TestCompileWithTraceErrors(t *testing.T) {
	obs := map[string]int{"ob": 1}
	for _, tt := range []struct {
		name string
		rule Rule
		want TraceOutcome
	}{
		{"outbound", Rule{Outbound: "unknown"}, TraceInvalidOutbound},
		{"syntax", Rule{Outbound: "ob", Match: "auth.id =="}, TraceInvalidExpression},
		{"matcher", Rule{Outbound: "ob", Match: `cidr("::/129")`}, TraceInvalidMatcher},
		{"hijack", Rule{Outbound: "ob", Hijack: "[::1]"}, TraceInvalidHijack},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.rule.Source = "line 7"
			rules := []Rule{{Outbound: "ob", Match: "true"}, tt.rule, {Outbound: "ob"}}
			rs, trace, err := CompileWithTrace(rules, obs, 1, nil)
			plain, plainErr := Compile(rules, obs, 1, nil)
			if rs != nil || plain != nil || err == nil {
				t.Fatalf("expected both compilations to fail, got %v, %v, %v", rs, plain, err)
			}
			assert.Equal(t, plainErr, err)
			assert.Contains(t, err.Error(), "error at line 7:")
			assert.Equal(t, Trace{{0, TraceUnconditional}, {1, tt.want}}, trace)
		})
	}
	rs, trace, err := CompileWithTrace([]Rule{{Outbound: "ob"}}, obs, 0, nil)
	assert.Nil(t, rs)
	assert.Error(t, err)
	assert.Equal(t, Trace{{0, TraceUnconditional}, {-1, TraceInvalidCache}}, trace)
}

func TestMatchWithTrace(t *testing.T) {
	rules := []Rule{
		{Outbound: "ob", Match: `int(auth.id) > 0`},
		{Outbound: "ob", Match: `dst.port == 80`},
		{Outbound: "DNS", Match: `suffix("example.com") && cidr("2001:db8::/32")`, Hijack: "2001:db8::1"},
		{Outbound: "ob"},
	}
	rs, compiled, err := CompileWithTrace(rules, map[string]int{"ob": 1, "dns": 2}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, Trace{{0, TraceCompiled}, {1, TraceCompiled}, {2, TraceCompiled}, {3, TraceUnconditional}}, compiled)
	req := &Request{Host: "WWW.Example.COM.", IPv6: net.ParseIP("2001:db8::2"), AuthID: "private", Port: 53}
	want := Trace{{0, TraceRuntimeError}, {1, TraceMissed}, {2, TraceMatched}}
	wantIP := net.ParseIP("2001:db8::1")
	cache := rs.(*compiledRuleSetImpl[int]).Cache
	ob, ip, trace := rs.MatchWithTrace(req)
	assert.Equal(t, 2, ob)
	assert.Equal(t, wantIP, ip)
	assert.Equal(t, want, trace)
	assert.Equal(t, "WWW.Example.COM.", req.Host)
	assert.Zero(t, cache.Len())

	// Caller edits must not change a later match, even when the cache is warm.
	trace[0].Outcome = TraceMatched
	ip[0] ^= 1
	ob, ip = rs.Match(req)
	assert.Equal(t, 2, ob)
	assert.Equal(t, wantIP, ip)
	assert.Equal(t, 1, cache.Len())
	ob, ip, trace = rs.MatchWithTrace(req)
	assert.Equal(t, 2, ob)
	assert.Equal(t, wantIP, ip)
	assert.Equal(t, want, trace)

	ob, ip, trace = rs.MatchWithTrace(nil)
	assert.Zero(t, ob)
	assert.Nil(t, ip)
	assert.Equal(t, Trace{{-1, TraceNilRequest}}, trace)
}

func TestMatchWithTraceParallel(t *testing.T) {
	rs, _, err := CompileWithTrace([]Rule{
		{Outbound: "ob", Match: `auth.id == "a"`},
		{Outbound: "fallback", Match: `client.port == 443`},
	}, map[string]int{"ob": 1, "fallback": 2}, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		req   Request
		want  int
		steps Trace
	}{
		{"first", Request{AuthID: "a"}, 1, Trace{{0, TraceMatched}}},
		{"second", Request{ClientAddr: &net.TCPAddr{Port: 443}}, 2, Trace{{0, TraceMissed}, {1, TraceMatched}}},
		{"none", Request{}, 0, Trace{{0, TraceMissed}, {1, TraceMissed}}},
	}
	for worker := range 8 {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			for i := range 30 {
				tt := &tests[(worker+i)%len(tests)]
				plain, _ := rs.Match(&tt.req)
				ob, _, trace := rs.MatchWithTrace(&tt.req)
				if plain != tt.want || ob != tt.want || !assert.Equal(t, tt.steps, trace, tt.name) {
					t.Fatalf("%s: got %d and %d, want %d", tt.name, plain, ob, tt.want)
				}
				trace[0].RuleIndex = -1
			}
		})
	}
}

func TestConcurrentRecompile(t *testing.T) {
	// Publish only complete sets. Requests already in flight can retain an
	// older set, even after its loader reuses the original address bytes.
	type snapshot struct {
		TraceableRuleSet[int]
		version int
	}
	var active atomic.Pointer[snapshot]
	loader := testGeoIPList{entries: []*v2geo.CIDR{{Ip: []byte{192, 0, 2, 1}, Prefix: 32}}}
	reload := func(version int, match string) error {
		loader.entries[0].Ip[3] = byte(version)
		rules := []Rule{{Match: match, Outbound: "ob", Hijack: fmt.Sprintf("2001:db8::%d", version)}}
		rs, _, err := CompileWithTrace(rules, map[string]int{"ob": version}, 2, loader)
		if err == nil {
			active.Store(&snapshot{rs, version})
		}
		return err
	}
	const match = `geoip("test") && suffix("example.test")`
	if err := reload(1, match); err != nil {
		t.Fatal(err)
	}
	first := active.Load()
	check := func(s *snapshot) {
		req := &Request{Host: "example.test", IPv4: net.IPv4(192, 0, 2, byte(s.version))}
		want := net.ParseIP(fmt.Sprintf("2001:db8::%d", s.version))
		ob, ip := s.Match(req)
		if ob != s.version || !ip.Equal(want) {
			t.Errorf("version %d matched (%d, %v)", s.version, ob, ip)
			return
		}
		ip[15] ^= 1
		ob, ip, _ = s.MatchWithTrace(req)
		if ob != s.version || !ip.Equal(want) {
			t.Errorf("version %d traced (%d, %v)", s.version, ob, ip)
		}
	}
	check(first)
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for range 64 {
				check(active.Load())
			}
		})
	}
	defer readers.Wait()
	for v := 2; v <= 8; v++ {
		if err := reload(v, match); err != nil {
			t.Fatal(err)
		}
	}
	if err := reload(9, `geoip("test") && cidr("::/129")`); err == nil {
		t.Fatal("accepted invalid replacement")
	}
	check(first)
	check(active.Load())
}

func TestLiteralHostCacheConsistency(t *testing.T) {
	rules := []Rule{{Outbound: "ob", Match: `cidr("192.0.2.0/24") && dst.ipv4 == "" && dst.ipv6 == ""`}}
	rs, _, err := CompileWithTrace(rules, map[string]int{"ob": 1}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		ip4, ip6 net.IP
	}{
		{"absent", nil, nil},
		{"empty", net.IP{}, net.IP{}},
		{"invalid length", net.IP{1}, net.IP{1, 2, 3}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := &Request{Host: "192.0.2.1", IPv4: tt.ip4, IPv6: tt.ip6}
			got, _ := rs.Match(req)
			traced, _, _ := rs.MatchWithTrace(req)
			assert.Equal(t, 1, got)
			assert.Equal(t, got, traced)
			assert.Equal(t, tt.ip4, req.IPv4)
			assert.Equal(t, tt.ip6, req.IPv6)
		})
	}
}
