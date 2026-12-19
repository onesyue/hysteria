package http

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/apernet/hysteria/core/v2/client"
)

type inboundConn struct {
	net.Conn
	input     io.Reader
	output    bytes.Buffer
	failWrite bool
	closed    bool
}

func (c *inboundConn) Read(b []byte) (int, error) { return c.input.Read(b) }

func (c *inboundConn) Write(b []byte) (int, error) {
	if c.failWrite {
		return 0, io.ErrClosedPipe
	}
	return c.output.Write(b)
}

func (c *inboundConn) Close() error { c.closed = true; return nil }

type dialClient struct {
	client.Client
	dial func(string) (net.Conn, error)
}

func (c dialClient) TCP(addr string) (net.Conn, error) { return c.dial(addr) }

func dispatchRequest(t *testing.T, s *Server, input string) string {
	t.Helper()
	c := &inboundConn{input: strings.NewReader(input)}
	s.dispatch(c)
	if !c.closed {
		t.Fatal("connection left open")
	}
	return c.output.String()
}

func TestConnectTarget(t *testing.T) {
	for _, tc := range []struct {
		name, target, headers, want string
	}{
		{"default", "example.test", "", "example.test:80"},
		{"maximum", "example.test:65535", "", "example.test:65535"},
		{"empty host", ":80", "", ""},
		{"zero port", "example.test:0", "", ""},
		{"missing port", "example.test:", "", ""},
		{"overflow", "example.test:65536", "", ""},
		{"bad port", "example.test:abc", "", ""},
		{"extra colon", "example.test:1:2", "", ""},
		{"invalid literal", "[example.test]:80", "", ""},
		{"path", "example.test:80/path", "", ""},
		{"query", "example.test:80?x", "", ""},
		{"userinfo", "x@example.test:80", "", ""},
		{"body", "example.test:80", "Content-Length: 1\r\n", ""},
		{"transfer", "example.test:80", "Transfer-Encoding: chunked\r\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialed string
			s := &Server{HyClient: dialClient{dial: func(addr string) (net.Conn, error) { dialed = addr; return nil, net.ErrClosed }}}
			resp := dispatchRequest(t, s, "CONNECT "+tc.target+" HTTP/1.1\r\n"+tc.headers+"\r\n")
			status := "400"
			if tc.want != "" {
				status = "502"
			}
			if dialed != tc.want || !strings.HasPrefix(resp, "HTTP/1.1 "+status) {
				t.Fatal("unexpected CONNECT destination or response")
			}
		})
	}
}

func TestConnectPreReadAndReplyFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, server := net.Pipe()
		remote, target := net.Pipe()
		defer local.Close()
		defer target.Close()
		host := net.JoinHostPort(net.IPv6loopback.String(), "443")
		s := &Server{HyClient: dialClient{dial: func(addr string) (net.Conn, error) {
			if addr != host {
				return nil, net.ErrClosed
			}
			return remote, nil
		}}}
		go s.dispatch(server)
		_, _ = io.WriteString(local, "CONNECT "+host+" HTTP/1.1\r\n\r\nearly")
		resp, err := http.ReadResponse(bufio.NewReader(local), nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatal("CONNECT failed")
		}
		defer resp.Body.Close()
		b := make([]byte, 5)
		if _, err := io.ReadFull(target, b); err != nil || string(b) != "early" {
			t.Fatal("lost pre-read data")
		}
	})
	remote := &inboundConn{}
	s := &Server{HyClient: dialClient{dial: func(string) (net.Conn, error) { return remote, nil }}}
	local := &inboundConn{input: strings.NewReader("CONNECT example.test HTTP/1.1\r\n\r\n"), failWrite: true}
	s.dispatch(local)
	if !remote.closed || !local.closed {
		t.Fatal("failed reply left tunnel open")
	}
}

func TestProxyAuthentication(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("u:p:q"))
	auth := "Proxy-Authorization: bAsIc " + encoded + "\r\n"
	for _, header := range []string{"", auth + auth, "Proxy-Authorization: Basic !\r\n", "Proxy-Authorization: Bearer x\r\n", "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("u")) + "\r\n"} {
		s := &Server{AuthFunc: func(string, string) bool {
			t.Fatal("ambiguous or malformed authentication reached callback")
			return false
		}}
		resp := dispatchRequest(t, s, "CONNECT example.test HTTP/1.1\r\n"+header+"\r\n")
		if !strings.HasPrefix(resp, "HTTP/1.1 407") {
			t.Fatal("missing authentication challenge")
		}
	}
	s := &Server{AuthFunc: func(u, p string) bool { return u == "u" && p == "p:q" }}
	if !s.authorized(http.Header{"Proxy-Authorization": {"bAsIc " + encoded}}) {
		t.Fatal("valid authentication rejected")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

func TestHeaderBoundPerRequest(t *testing.T) {
	const prefix = "GET http://example.test/ HTTP/1.1\r\nX-Field: "
	header := prefix + strings.Repeat("x", http.DefaultMaxHeaderBytes-len(prefix)-4) + "\r\n\r\n"
	oversized := prefix + "x" + header[len(prefix):]
	if dispatchRequest(t, &Server{}, "") != "" {
		t.Fatal("response on clean EOF")
	}
	if !strings.HasPrefix(dispatchRequest(t, &Server{}, oversized), "HTTP/1.1 431") {
		t.Fatal("oversized header admitted")
	}

	var calls int
	s := &Server{}
	s.clientOnce.Do(func() {
		s.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Header.Get("X-Hop") != "" || req.Header.Get("Proxy-Authorization") != "" {
				t.Fatal("forwarded hop headers")
			}
			if req.Body != nil {
				n, err := io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				if err != nil || n != req.ContentLength {
					t.Fatal("header bound leaked into body")
				}
			}
			return &http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: http.NoBody}, nil
		})}
	})
	if !strings.HasPrefix(dispatchRequest(t, s, header), "HTTP/1.1 200") {
		t.Fatal("exact header limit rejected")
	}
	// Force the reader to fetch the start of the next header along with
	// a short request. Streaming a large body can leave no buffered bytes.
	const first = "GET http://example.test/ HTTP/1.1\r\nConnection: keep-alive\r\n\r\n"
	if resp := dispatchRequest(t, s, first+oversized); calls != 2 || !strings.Contains(resp, "HTTP/1.1 431") {
		t.Fatal("pre-read bytes were not charged to the next header")
	}
	const post = "POST http://example.test/ HTTP/1.1\r\nConnection: keep-alive\r\nConnection: X-Hop, X-Other\r\nX-Hop: x\r\nProxy-Authorization: x\r\nContent-Length: 1048577\r\n\r\n"
	resp := dispatchRequest(t, s, post+strings.Repeat("a", 1048577)+oversized)
	if calls != 3 || !strings.Contains(resp, "HTTP/1.1 431") {
		t.Fatal("incorrect pipelined header budget")
	}
}

func TestConcurrentHTTPClient(t *testing.T) {
	s := &Server{HyClient: dialClient{dial: func(string) (net.Conn, error) { return nil, net.ErrClosed }}}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			conn := &inboundConn{input: strings.NewReader("GET http://example.test/ HTTP/1.1\r\n\r\n")}
			s.dispatch(conn)
			if !strings.HasPrefix(conn.output.String(), "HTTP/1.1 502") {
				t.Error("missing gateway error")
			}
		})
	}
	group.Wait()
}

func TestResponseBodyClosedOnWriteFailure(t *testing.T) {
	s := &Server{}
	body := &trackedBody{Reader: strings.NewReader("response")}
	s.clientOnce.Do(func() {
		s.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: body}, nil
		})}
	})
	s.dispatch(&inboundConn{input: strings.NewReader("GET http://example.test/ HTTP/1.1\r\n\r\n"), failWrite: true})
	if !body.closed {
		t.Fatal("response body not closed")
	}
}

func TestEarlyResponseDoesNotReuseRequestReader(t *testing.T) {
	s := &Server{}
	var body io.ReadCloser
	calls := 0
	s.clientOnce.Do(func() {
		s.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			body = req.Body
			return &http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: http.NoBody}, nil
		})}
	})
	// The next bytes are still owned by the transport's request body.
	const input = "POST http://example.test/ HTTP/1.1\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\nXGET http://example.test/ HTTP/1.1\r\n\r\n"
	resp := dispatchRequest(t, s, input)
	if calls != 1 || strings.Contains(resp, "keep-alive") || body == nil {
		t.Fatal("reused a connection before request body close")
	}
	if err := body.Close(); err != nil {
		t.Fatal("failed to finish pending request body")
	}
}
