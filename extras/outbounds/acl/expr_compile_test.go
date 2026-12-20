package acl

import (
	"fmt"
	"net"
	"testing"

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
