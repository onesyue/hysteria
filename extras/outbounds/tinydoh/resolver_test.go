package tinydoh

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type responseBody struct {
	*bytes.Reader
	closed bool
}

func (b *responseBody) Close() error {
	b.closed = true
	return nil
}

func TestResolver(t *testing.T) {
	const host = "resolver.test"
	for _, tc := range []struct {
		typ    dnsmessage.Type
		lookup func(*Resolver, string) ([]net.IP, error)
		body   dnsmessage.ResourceBody
		want   net.IP
	}{
		{dnsmessage.TypeA, (*Resolver).LookupA, &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}, net.IPv4(1, 2, 3, 4)},
		{dnsmessage.TypeAAAA, (*Resolver).LookupAAAA, &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}, net.IPv6loopback},
	} {
		for _, truncated := range []bool{false, true} {
			body := &responseBody{}
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				raw, err := io.ReadAll(req.Body)
				var m dnsmessage.Message
				if err != nil || m.Unpack(raw) != nil || len(m.Questions) != 1 {
					t.Fatal("bad DNS request")
				}
				q := m.Questions[0]
				if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/dns-message" ||
					q.Type != tc.typ || q.Class != dnsmessage.ClassINET || q.Name.String() != host+"." {
					t.Fatal("unexpected DNS question")
				}
				m.Response = true
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
					Body:   tc.body,
				}}
				reply, err := m.Pack()
				if err != nil {
					t.Fatal("cannot build synthetic response")
				}
				if truncated {
					reply = reply[:len(reply)-1]
				}
				body.Reader = bytes.NewReader(reply)
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/dns-message"}}, Body: body}, nil
			})}
			r := &Resolver{URL: "https://resolver.test/dns-query", HTTPClient: client}
			got, err := tc.lookup(r, host)
			if !body.closed {
				t.Fatal("response body left open")
			}
			if truncated {
				if err == nil || len(got) != 0 {
					t.Fatal("accepted truncated answer")
				}
			} else if err != nil || len(got) != 1 || !tc.want.Equal(got[0]) {
				t.Fatal("wrong DNS answer")
			}
		}
	}
}
