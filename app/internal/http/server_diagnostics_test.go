package http

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/internal/proxymux/diagnostics"
	"github.com/apernet/hysteria/core/v2/client"
)

type dialClient struct {
	client.Client
	dial func() (net.Conn, error)
}

func (c *dialClient) TCP(string) (net.Conn, error) { return c.dial() }

type requestConn struct {
	net.Conn
	in       *strings.Reader
	out      bytes.Buffer
	closed   bool
	writeErr error
}

func (c *requestConn) Read(p []byte) (int, error) { return c.in.Read(p) }
func (c *requestConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.out.Write(p)
}
func (c *requestConn) Close() error { c.closed = true; return nil }

const connectHeader = "CONNECT example.invalid:443 HTTP/1.1\r\n"

func TestServerDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		auth      bool
		status    string
		want      diagnostics.Snapshot
	}{
		{"idle", "", false, "", diagnostics.Snapshot{}},
		{"truncated header", connectHeader + "X-Test:", false, "", diagnostics.Snapshot{Malformed: 1}},
		{"invalid header", connectHeader + "invalid\r\n\r\n", false, "", diagnostics.Snapshot{Malformed: 1}},
		{"relative target", "GET / HTTP/1.1\r\n\r\n", false, "400", diagnostics.Snapshot{Malformed: 1}},
		{"missing auth", connectHeader + "\r\n", true, "407", diagnostics.Snapshot{AuthRejected: 1}},
		{"malformed auth", connectHeader + "Proxy-Authorization: Basic !\r\n\r\n", true, "407", diagnostics.Snapshot{AuthRejected: 1}},
		{"unsupported auth", connectHeader + "Proxy-Authorization: Unsupported\r\n\r\n", true, "407", diagnostics.Snapshot{UnsupportedMethods: 1}},
		{"connect dial", connectHeader + "\r\n", false, "502", diagnostics.Snapshot{Accepted: 1, DialErrors: diagnostics.DialErrors{DNS: 1}}},
		{"extension verb", "CUSTOM http://example.invalid/ HTTP/1.1\r\n\r\n", false, "502", diagnostics.Snapshot{Accepted: 1, DialErrors: diagnostics.DialErrors{DNS: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{HyClient: &dialClient{dial: func() (net.Conn, error) { return nil, &net.DNSError{} }}}
			if tc.auth {
				s.AuthFunc = func(string, string) bool { return false }
			}
			for _, enabled := range []bool{false, true} {
				if enabled {
					s.EnableDiagnostics()
				}
				conn := &requestConn{in: strings.NewReader(tc.raw)}
				s.dispatch(conn)
				require.True(t, conn.closed)
				if tc.status == "" {
					require.Zero(t, conn.out.Len())
				} else {
					require.True(t, strings.HasPrefix(conn.out.String(), "HTTP/1.1 "+tc.status+" "))
				}
				if enabled {
					require.Equal(t, tc.want, s.Snapshot())
				} else {
					require.Equal(t, diagnostics.Snapshot{}, s.Snapshot())
				}
			}
		})
	}
}

func TestConnectReplyFailure(t *testing.T) {
	upstream := &requestConn{in: strings.NewReader("unread")}
	s := &Server{HyClient: &dialClient{dial: func() (net.Conn, error) { return upstream, nil }}}
	s.EnableDiagnostics()
	local := &requestConn{in: strings.NewReader(connectHeader + "\r\n"), writeErr: io.ErrClosedPipe}
	s.dispatch(local)
	require.True(t, local.closed && upstream.closed)
	require.Equal(t, len("unread"), upstream.in.Len())
	require.Equal(t, diagnostics.Snapshot{Accepted: 1, ReplyErrors: 1}, s.Snapshot())
}

func TestConnectBufferedData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		upstream, peer := net.Pipe()
		defer peer.Close()
		s := &Server{HyClient: &dialClient{dial: func() (net.Conn, error) { return upstream, nil }}}
		s.EnableDiagnostics()
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		go s.dispatch(serverSide)
		_, err := io.WriteString(clientSide, connectHeader+"\r\nprefix")
		require.NoError(t, err)
		go func() { _, _ = io.Copy(io.Discard, clientSide) }()
		var b [6]byte
		_, err = io.ReadFull(peer, b[:])
		require.NoError(t, err)
		require.Equal(t, "prefix", string(b[:]))
		require.Equal(t, diagnostics.Snapshot{Accepted: 1}, s.Snapshot())
	})
}

func TestDialCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls int
	upstream := &requestConn{}
	s := &Server{HyClient: &dialClient{dial: func() (net.Conn, error) {
		calls++
		cancel()
		return upstream, nil
	}}}
	s.EnableDiagnostics()
	for range 2 {
		conn, err := s.dialContext(ctx, "tcp", "example.invalid:80")
		require.Nil(t, conn)
		require.ErrorIs(t, err, context.Canceled)
	}
	require.True(t, upstream.closed)
	require.Equal(t, 1, calls)
	require.Equal(t, diagnostics.Snapshot{DialErrors: diagnostics.DialErrors{Canceled: 1}}, s.Snapshot())
}

func TestConcurrentHTTPRequests(t *testing.T) {
	var calls atomic.Uint64
	s := &Server{HyClient: &dialClient{dial: func() (net.Conn, error) {
		calls.Add(1)
		return nil, context.DeadlineExceeded
	}}}
	s.EnableDiagnostics()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			s.dispatch(&requestConn{in: strings.NewReader("GET http://example.invalid/ HTTP/1.1\r\n\r\n")})
			_ = s.Snapshot()
		})
	}
	wg.Wait()
	require.Equal(t, uint64(16), calls.Load())
	require.Equal(t, diagnostics.Snapshot{Accepted: 16, DialErrors: diagnostics.DialErrors{Timeout: 16}}, s.Snapshot())
}

type responseTransport struct{ body io.ReadCloser }

func (tr responseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ProtoMajor: 1, ProtoMinor: 1, Body: tr.body, ContentLength: 1}, nil
}

func TestResponseHeaderWriteFailureClosesBody(t *testing.T) {
	body := &requestConn{in: strings.NewReader("x")}
	s := &Server{}
	s.clientOnce.Do(func() { s.httpClient = &http.Client{Transport: responseTransport{body}} })
	local := &requestConn{in: strings.NewReader("GET http://example.invalid/ HTTP/1.1\r\n\r\n"), writeErr: io.ErrClosedPipe}
	s.dispatch(local)
	require.True(t, body.closed)
	require.True(t, local.closed)
}
