package outbounds

import (
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds/acl"

	"github.com/stretchr/testify/require"
)

func TestDiagnosticsPipeline(t *testing.T) {
	var d Diagnostics
	next := checkOutbound{check: func(req *AddrEx) error {
		// Reading snapshots from the next stage must not block dispatch.
		_ = d.Snapshot()
		if req.Host != "192.0.2.2" && req.Host != "::1" {
			return errors.New("unexpected destination")
		}
		return nil
	}}
	engine, err := NewACLEngine([]acl.Rule{
		{Outbound: "reject", Match: `dst.host == "192.0.2.1"`},
		{Outbound: "route", Match: `dst.host == "192.0.2.3"`, Hijack: "192.0.2.2"},
	}, []OutboundEntry{{Name: "route", Outbound: next}}, nil)
	require.NoError(t, err)
	base := NewSystemResolver(engine)
	observed := d.Wrap(base)
	require.NoError(t, base.CheckUDP(&AddrEx{Host: "::1"}))
	require.Equal(t, Snapshot{}, d.Snapshot())

	const n = 32
	req := &AddrEx{Host: "192.0.2.3", Info: &server.RequestInfo{AuthID: "private-id"}}
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if err := observed.CheckUDP(req); err != nil {
				t.Error(err)
			}
			if _, err := observed.TCP(&AddrEx{Host: "192.0.2.1"}); !errors.Is(err, errRejected) {
				t.Error("lost built-in reject")
			}
			if err := observed.CheckUDP(&AddrEx{Host: "::1"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	_, err = observed.UDP(nil)
	require.ErrorIs(t, err, errInvalidResolverRequest)
	require.ErrorIs(t, d.Wrap(engine).CheckUDP(nil), errRejected)
	want := Snapshot{
		ACLMatched: 2 * n, ACLDefault: n, ACLRejected: n, ACLHijacked: n, ACLInvalid: 1,
		DNSLiteral: 3 * n, DNSInvalid: 1,
	}
	got := d.Snapshot()
	require.Equal(t, want, got)
	got.ACLMatched = 0
	require.NotEqual(t, got, d.Snapshot())
	require.Equal(t, want, d.Snapshot())
	raw, err := json.Marshal(d.Snapshot())
	require.NoError(t, err)
	require.NotContains(t, string(raw), req.Info.AuthID)
	require.NotContains(t, string(raw), req.Host)
}

func TestDiagnosticsDNSResults(t *testing.T) {
	var d Diagnostics
	failure := errors.New("sensitive resolver details")
	info := map[string]*ResolveInfo{
		"dual.test":    {IPv4: net.IPv4zero, IPv6: net.IPv6loopback},
		"v4.test":      {IPv4: net.IPv4zero},
		"partial.test": {IPv6: net.IPv6loopback, Err: failure},
		"empty.test":   {},
		"failure.test": {Err: failure},
	}
	next := checkOutbound{check: func(req *AddrEx) error {
		if req.ResolveInfo != info[req.Host] {
			return errors.New("resolver output changed")
		}
		return nil
	}}
	r := d.Wrap(newDNSResolver(next, func(host string) *ResolveInfo { return info[host] }))
	for host := range info {
		require.NoError(t, r.CheckUDP(&AddrEx{Host: host}))
	}
	require.Equal(t, Snapshot{
		DNSIPv4Only: 1, DNSIPv6Only: 1, DNSDualStack: 1, DNSEmpty: 2, DNSErrors: 2,
	}, d.Snapshot())
}
