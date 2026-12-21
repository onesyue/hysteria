package tinydoh

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func testResolver(f roundTripFunc) *Resolver {
	return &Resolver{URL: "https://example.test/dns-query", HTTPClient: &http.Client{Transport: f}}
}

func response(body []byte) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/dns-message"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func reply(t *testing.T, typ dnsmessage.Type) []byte {
	t.Helper()
	name := dnsmessage.MustNewName("example.test.")
	var body dnsmessage.ResourceBody = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
	if typ == dnsmessage.TypeAAAA {
		body = &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Class: dnsmessage.ClassINET, Type: typ}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET},
			Body:   body,
		}},
	}
	wire, err := m.Pack()
	require.NoError(t, err)
	return wire
}

func TestResolver(t *testing.T) {
	a, aaaa := reply(t, dnsmessage.TypeA), reply(t, dnsmessage.TypeAAAA)
	r := testResolver(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		var m dnsmessage.Message
		if err := m.Unpack(data); err != nil {
			return nil, err
		}
		if len(m.Questions) != 1 || m.Questions[0].Name.String() != "Example.test." ||
			req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("请求格式错误")
			return response(nil), nil
		}
		if m.Questions[0].Type == dnsmessage.TypeA {
			return response(a), nil
		}
		return response(aaaa), nil
	})
	want := DiagnosticSnapshot{Configured: true, CustomClient: true, Timeout: fallbackTimeout}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			v4, err := r.LookupA("Example.test")
			if err != nil || len(v4) != 1 || !v4[0].Equal(net.IPv4(192, 0, 2, 1)) {
				t.Errorf("A %v, %v", v4, err)
			}
			v6, err := r.LookupAAAA("Example.test.")
			if err != nil || len(v6) != 1 || !v6[0].Equal(net.IPv6loopback) {
				t.Errorf("AAAA %v, %v", v6, err)
			}
			if got := r.Snapshot(); got != want {
				t.Errorf("快照 %+v", got)
			}
		})
	}
	wg.Wait()
	require.Zero(t, r.HTTPClient.Timeout)
}

func TestMalformedResponses(t *testing.T) {
	wire := reply(t, dnsmessage.TypeA)
	for name, corrupt := range map[string]func([]byte) []byte{
		"short header":          func(b []byte) []byte { return b[:11] },
		"query":                 func(b []byte) []byte { b[2] &^= 0x80; return b },
		"wrong id":              func(b []byte) []byte { b[1]++; return b },
		"truncated flag":        func(b []byte) []byte { b[2] |= 2; return b },
		"server failure":        func(b []byte) []byte { b[3] = 2; return b },
		"other name":            func(b []byte) []byte { b[13] = 'x'; return b },
		"other type":            func([]byte) []byte { return reply(t, dnsmessage.TypeAAAA) },
		"short answer":          func(b []byte) []byte { return b[:len(b)-1] },
		"wrong address length":  func(b []byte) []byte { b[len(b)-5]++; return b },
		"missing authority":     func(b []byte) []byte { b[9]++; return b },
		"missing additional":    func(b []byte) []byte { b[11]++; return b },
		"oversize valid prefix": func(b []byte) []byte { return append(b, make([]byte, 65536-len(b))...) },
	} {
		t.Run(name, func(t *testing.T) {
			body := corrupt(bytes.Clone(wire))
			r := testResolver(func(*http.Request) (*http.Response, error) { return response(body), nil })
			ips, err := r.LookupA("example.test")
			require.Error(t, err)
			require.Empty(t, ips)
		})
	}
}

func TestLookupTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, timeout := range []time.Duration{0, 5 * time.Second} {
			r := testResolver(func(req *http.Request) (*http.Response, error) {
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			r.HTTPClient.Timeout = timeout
			want := timeout
			if want == 0 {
				want = fallbackTimeout
			}
			start := time.Now()
			_, err := r.LookupA("example.test")
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Equal(t, want, time.Since(start))
			require.Equal(t, want, r.Snapshot().Timeout)
		}
	})
}

func TestTruncatedAliasAfterAddress(t *testing.T) {
	wire := reply(t, dnsmessage.TypeA)
	wire[7]++ // A second answer, pointing back to the question name.
	wire = append(wire,
		0xc0, 0x0c, 0, 5, 0, 1, // CNAME, IN
		0, 0, 0, 0, 0, 3, // TTL, RDLENGTH
		0xc0, 0x0c, // Valid name, but only two bytes instead of three.
	)
	r := testResolver(func(*http.Request) (*http.Response, error) { return response(wire), nil })
	ips, err := r.LookupA("example.test")
	require.Error(t, err)
	require.Empty(t, ips)
}

func TestNilResolver(t *testing.T) {
	var r *Resolver
	require.Zero(t, r.Snapshot())
	for _, r := range []*Resolver{nil, {}} {
		_, err := r.LookupAAAA("example.test")
		require.Error(t, err)
	}
}
