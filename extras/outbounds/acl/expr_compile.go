package acl

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"

	lru "github.com/hashicorp/golang-lru/v2"
)

// Rule is a single ACL rule.
type Rule struct {
	Outbound string // Name of the outbound to use when the rule matches
	Match    string // Boolean expr expression. Empty means always match.
	Hijack   string // Optional IP address to redirect the request to
	Source   string // Where the rule came from, used in error messages (e.g. "line 3", "rules[2]")
}

type CompiledRuleSet[O Outbound] interface {
	// Match returns the outbound of the first matching rule and its hijack
	// address (nil if none). The address belongs to the caller.
	// A nil request or no match returns the zero value
	// of O and no hijack address.
	Match(req *Request) (O, net.IP)
}

// TraceableRuleSet adds per-request diagnostics without changing CompiledRuleSet.
type TraceableRuleSet[O Outbound] interface {
	CompiledRuleSet[O]
	// MatchWithTrace evaluates in order up to the first match, without reading
	// or populating the cache. The trace belongs to the caller.
	MatchWithTrace(req *Request) (O, net.IP, Trace)
}

// Trace lists the steps of one compilation or evaluation in execution order.
// It contains no expressions, request data, outbound values or raw errors.
type Trace []TraceStep

// TraceStep identifies a rule by its position in the original input.
type TraceStep struct {
	RuleIndex int // Zero-based, or -1 for a set-wide event.
	Outcome   TraceOutcome
}

// TraceOutcome classifies a compilation or evaluation step.
type TraceOutcome string

// Compile outcomes. The first failure ends compilation.
const (
	TraceCompiled          TraceOutcome = "compiled"
	TraceUnconditional     TraceOutcome = "unconditional"
	TraceInvalidOutbound   TraceOutcome = "invalid_outbound"
	TraceInvalidExpression TraceOutcome = "invalid_expression"
	TraceInvalidMatcher    TraceOutcome = "invalid_matcher"
	TraceInvalidHijack     TraceOutcome = "invalid_hijack"
	TraceInvalidCache      TraceOutcome = "invalid_cache"
)

// Evaluation outcomes. A runtime error skips only the current rule.
const (
	TraceMatched      TraceOutcome = "matched"
	TraceMissed       TraceOutcome = "missed"
	TraceRuntimeError TraceOutcome = "runtime_error"
	TraceNilRequest   TraceOutcome = "nil_request"
)

func (t *Trace) add(index int, outcome TraceOutcome) {
	if t != nil {
		*t = append(*t, TraceStep{RuleIndex: index, Outcome: outcome})
	}
}

type compiledRule[O Outbound] struct {
	Outbound O
	Program  *vm.Program // nil means always match
	Hijack   net.IP
}

type matchResult[O Outbound] struct {
	Outbound O
	Hijack   net.IP
}

type matchCacheKey struct {
	Proto      Protocol
	Host       string
	Port       uint16
	IPv4       netip.Addr
	IPv6       netip.Addr
	AuthID     string
	ClientIP   netip.Addr
	ClientPort uint16
}

type compiledRuleSetImpl[O Outbound] struct {
	Rules  []compiledRule[O]
	Fields keyFields // Optional fields included in the cache key
	Cache  *lru.Cache[matchCacheKey, matchResult[O]]
	VMPool sync.Pool
}

func ipToAddr(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

func (s *compiledRuleSetImpl[O]) Match(req *Request) (O, net.IP) {
	ob, hijack := s.lookup(req, nil)
	return ob, slices.Clone(hijack)
}

func (s *compiledRuleSetImpl[O]) MatchWithTrace(req *Request) (O, net.IP, Trace) {
	var trace Trace
	ob, hijack := s.lookup(req, &trace)
	return ob, slices.Clone(hijack), trace
}

func (s *compiledRuleSetImpl[O]) lookup(req *Request, trace *Trace) (O, net.IP) {
	if req == nil {
		trace.add(-1, TraceNilRequest)
		var zero O
		return zero, nil
	}
	r := *req
	r.Host = normalizeHost(r.Host)
	// Invalid IP slices share the cache key for an absent address. Give
	// expressions and literal-host matchers the same view on every path.
	ip4, ip6 := ipToAddr(r.IPv4), ipToAddr(r.IPv6)
	if !ip4.IsValid() {
		r.IPv4 = nil
	}
	if !ip6.IsValid() {
		r.IPv6 = nil
	}
	clientIP, clientPort := clientAddrPort(r.ClientAddr)
	if trace != nil {
		result := s.match(&r, clientIP, clientPort, trace)
		return result.Outbound, result.Hijack
	}

	key := matchCacheKey{
		Proto: r.Proto,
		Host:  r.Host,
		Port:  r.Port,
		IPv4:  ip4,
		IPv6:  ip6,
	}
	if s.Fields&keyAuthID != 0 {
		key.AuthID = r.AuthID
	}
	if s.Fields&keyClientIP != 0 {
		key.ClientIP = clientIP
	}
	if s.Fields&keyClientPort != 0 {
		key.ClientPort = clientPort
	}
	if result, ok := s.Cache.Get(key); ok {
		return result.Outbound, result.Hijack
	}

	result := s.match(&r, clientIP, clientPort, nil)
	// No match should also be cached
	s.Cache.Add(key, result)
	return result.Outbound, result.Hijack
}

func (s *compiledRuleSetImpl[O]) match(r *Request, clientIP netip.Addr, clientPort uint16, trace *Trace) matchResult[O] {
	var env *Env
	var machine *vm.VM
	defer func() {
		if machine != nil {
			s.VMPool.Put(machine)
		}
	}()
	for i, rule := range s.Rules {
		if rule.Program != nil {
			if env == nil {
				env = newEnv(r, clientIP, clientPort)
				machine = s.VMPool.Get().(*vm.VM)
			}
			out, err := machine.Run(rule.Program, env)
			// A runtime error (e.g. a failed conversion in the expression)
			// counts as "no match" for that rule.
			if err != nil {
				trace.add(i, TraceRuntimeError)
				continue
			}
			if out != true {
				trace.add(i, TraceMissed)
				continue
			}
		}
		trace.add(i, TraceMatched)
		return matchResult[O]{rule.Outbound, rule.Hijack}
	}
	return matchResult[O]{}
}

// Compile compiles rules into a CompiledRuleSet.
// Names in the outbounds map MUST be in all lower case.
// We want on-demand loading of GeoIP/GeoSite databases, so instead of passing the
// databases directly, we use a GeoLoader interface to load them only when needed
// by at least one rule.
func Compile[O Outbound](rules []Rule, outbounds map[string]O,
	cacheSize int, geoLoader GeoLoader,
) (CompiledRuleSet[O], error) {
	return compile(rules, outbounds, cacheSize, geoLoader, nil)
}

// CompileWithTrace is like Compile but also returns a step for each attempted
// rule, including the failing rule on error. Use RuleIndex to look up Rule.Source.
// Cache construction failures follow all rule steps and have index -1.
func CompileWithTrace[O Outbound](rules []Rule, outbounds map[string]O,
	cacheSize int, geoLoader GeoLoader,
) (TraceableRuleSet[O], Trace, error) {
	var trace Trace
	rs, err := compile(rules, outbounds, cacheSize, geoLoader, &trace)
	return rs, trace, err
}

func compile[O Outbound](rules []Rule, outbounds map[string]O,
	cacheSize int, geoLoader GeoLoader, trace *Trace,
) (TraceableRuleSet[O], error) {
	table := newMatcherTable(geoLoader)
	baseOpts := append([]expr.Option{
		expr.Env(&Env{}),
		expr.AsBool(),
		// Time-based rules would make match results non-deterministic,
		// which doesn't work with the match cache.
		expr.DisableBuiltin("now"),
		expr.DisableBuiltin("date"),
	}, exprMatcherOptions()...)

	var fields keyFields
	compiledRules := make([]compiledRule[O], len(rules))
	for i, rule := range rules {
		if rule.Source == "" {
			rule.Source = fmt.Sprintf("rules[%d]", i)
		}
		outbound, ok := outbounds[strings.ToLower(rule.Outbound)]
		if !ok {
			trace.add(i, TraceInvalidOutbound)
			return nil, &CompilationError{rule.Source, fmt.Sprintf("outbound %s not found", rule.Outbound)}
		}
		var program *vm.Program
		match := strings.TrimSpace(rule.Match)
		if match == "" && rule.Match != "" {
			trace.add(i, TraceInvalidExpression)
			return nil, &CompilationError{rule.Source, "blank match expression"}
		}
		if match != "" && match != "true" {
			mv := &matcherVisitor{Table: table}
			uv := &usageVisitor{}
			opts := append(baseOpts[:len(baseOpts):len(baseOpts)], expr.Patch(uv), expr.Patch(mv))
			p, err := expr.Compile(match, opts...)
			if mv.Err != "" {
				trace.add(i, TraceInvalidMatcher)
				return nil, &CompilationError{rule.Source, mv.Err}
			}
			if err != nil {
				trace.add(i, TraceInvalidExpression)
				return nil, &CompilationError{rule.Source, err.Error()}
			}
			program = p
			fields |= uv.fields()
		}
		var hijack net.IP
		if rule.Hijack != "" {
			hijack = net.ParseIP(rule.Hijack)
			if hijack == nil {
				trace.add(i, TraceInvalidHijack)
				return nil, &CompilationError{rule.Source, fmt.Sprintf("invalid hijack address (must be an IP address): %s", rule.Hijack)}
			}
		}
		compiledRules[i] = compiledRule[O]{outbound, program, hijack}
		if program == nil {
			trace.add(i, TraceUnconditional)
		} else {
			trace.add(i, TraceCompiled)
		}
	}
	cache, err := lru.New[matchCacheKey, matchResult[O]](cacheSize)
	if err != nil {
		trace.add(-1, TraceInvalidCache)
		return nil, err
	}
	return &compiledRuleSetImpl[O]{
		Rules:  compiledRules,
		Fields: fields,
		Cache:  cache,
		VMPool: sync.Pool{New: func() any { return &vm.VM{} }},
	}, nil
}
