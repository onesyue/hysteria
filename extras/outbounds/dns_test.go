package outbounds

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type checkOutbound struct {
	PluggableOutbound
	check func(*AddrEx) error
}

func (o checkOutbound) CheckUDP(req *AddrEx) error { return o.check(req) }

func TestDNSResolverBoundaries(t *testing.T) {
	var missing *directOutbound
	for _, r := range []PluggableOutbound{
		NewSystemResolver(nil),
		NewStandardResolverUDP("127.0.0.1", 0, missing),
		NewDoHResolver("127.0.0.1", 0, "", false, nil),
	} {
		_, err := r.TCP(&AddrEx{Host: "::1"})
		require.ErrorIs(t, err, errInvalidResolverRequest)
	}
	r := NewSystemResolver(&aclRejectOutbound{})
	_, err := r.TCP(nil)
	require.ErrorIs(t, err, errInvalidResolverRequest)
	_, err = r.UDP(nil)
	require.ErrorIs(t, err, errInvalidResolverRequest)
	require.ErrorIs(t, r.CheckUDP(nil), errInvalidResolverRequest)
	require.ErrorIs(t, r.CheckUDP(&AddrEx{}), errInvalidResolverRequest)
}

func TestLookupBothPartialResults(t *testing.T) {
	errA, errAAAA := errors.New("A failed"), errors.New("AAAA failed")
	var attempts4, attempts6 int
	a := func(string) (net.IP, error) {
		attempts4++
		return nil, errA
	}
	aaaa := func(string) (net.IP, error) {
		attempts6++
		return net.IPv6loopback, nil
	}
	info := lookupBoth("test.invalid", a, aaaa, standardResolverRetryTimes)
	require.ErrorIs(t, info.Err, errA)
	require.Equal(t, net.IPv6loopback, info.IPv6)
	require.Equal(t, 2, attempts4)
	require.Equal(t, 1, attempts6)
	info = lookupBoth("test.invalid", a, func(string) (net.IP, error) { return nil, errAAAA }, 1)
	require.ErrorIs(t, info.Err, errA)
}

func TestConcurrentDNSResolvers(t *testing.T) {
	// Both transports return the same independent A and AAAA answers.
	reply := func(req *dns.Msg) *dns.Msg {
		q := req.Question[0]
		h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET}
		resp := new(dns.Msg).SetReply(req)
		if q.Qtype == dns.TypeA {
			resp.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 1)}}
		} else {
			resp.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.IPv6loopback}}
		}
		return resp
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	udp := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		_ = w.WriteMsg(reply(m))
	})}
	go func() { _ = udp.ActivateAndServe() }()
	defer udp.Shutdown()

	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		var m dns.Msg
		if err != nil || m.Unpack(body) != nil || len(m.Question) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		answer, err := reply(&m).Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer)
	}))
	defer https.Close()

	addr := &AddrEx{Host: "dual.test", Port: 53}
	next := checkOutbound{check: func(req *AddrEx) error {
		info := req.ResolveInfo
		if req == addr || req.Host != "dual.test" || req.Port != 53 || info == nil || info.Err != nil ||
			!info.IPv4.Equal(net.IPv4(192, 0, 2, 1)) || !info.IPv6.Equal(net.IPv6loopback) {
			return errors.New("incorrect dual-stack result")
		}
		info.IPv6[0]++
		return nil
	}}
	var wg sync.WaitGroup
	for _, resolver := range []PluggableOutbound{
		NewStandardResolverUDP(pc.LocalAddr().String(), 0, next),
		NewDoHResolver(https.URL, 0, "", true, next),
	} {
		for range 8 {
			wg.Go(func() {
				if err := resolver.CheckUDP(addr); err != nil {
					t.Error(err)
				}
			})
		}
	}
	wg.Wait()
	require.Nil(t, addr.ResolveInfo)
}
