package http

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

const (
	httpResponseHeaderTimeout = 10 * time.Second
)

// Server is an HTTP server using a Hysteria client as outbound.
type Server struct {
	HyClient    client.Client
	AuthFunc    func(username, password string) bool // nil = no authentication
	AuthRealm   string
	EventLogger EventLogger

	clientOnce sync.Once
	httpClient *http.Client
}

type EventLogger interface {
	ConnectRequest(addr net.Addr, reqAddr string)
	ConnectError(addr net.Addr, reqAddr string, err error)
	HTTPRequest(addr net.Addr, reqURL string)
	HTTPError(addr net.Addr, reqURL string, err error)
}

func (s *Server) Serve(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go s.dispatch(conn)
	}
}

func (s *Server) dispatch(conn net.Conn) {
	// Charge bytes already buffered by the previous request to this header.
	// Lift the limit for the body and for any pipelined CONNECT payload.
	limited := &io.LimitedReader{R: conn}
	reader := bufio.NewReader(limited)
	for {
		limited.N = int64(http.DefaultMaxHeaderBytes - reader.Buffered())
		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				code := http.StatusBadRequest
				if limited.N == 0 {
					code = http.StatusRequestHeaderFieldsTooLarge
				}
				_ = sendSimpleResponse(conn, &http.Request{Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}, code)
			}
			_ = conn.Close()
			return
		}
		limited.N = math.MaxInt64
		if s.AuthFunc != nil && !s.authorized(req.Header) {
			_ = sendProxyAuthRequired(conn, req, s.AuthRealm)
			_ = conn.Close()
			return
		}
		if req.Method == http.MethodConnect {
			s.handleConnect(conn, reader, req)
			return
		}
		if !s.handleRequest(conn, req) {
			_ = conn.Close()
			return
		}
	}
}

func (s *Server) authorized(header http.Header) bool {
	values := header.Values("Proxy-Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, credentials, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	data, err := base64.StdEncoding.DecodeString(credentials)
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(data), ":")
	return ok && s.AuthFunc(user, pass)
}

func connectAddress(req *http.Request) (string, bool) {
	u := req.URL
	if u.Host == "" || u.User != nil || strings.ContainsAny(req.RequestURI, "/?#@") ||
		req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		return "", false
	}
	host, port := u.Hostname(), u.Port()
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() {
			return "", false
		}
	} else if strings.ContainsAny(host, "[]:") {
		return "", false
	}
	if port == "" {
		port = "80"
	} else if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", false
	}
	return net.JoinHostPort(host, port), true
}

func (s *Server) handleConnect(conn net.Conn, reader *bufio.Reader, req *http.Request) {
	defer conn.Close()

	reqAddr, ok := connectAddress(req)
	if !ok {
		_ = sendSimpleResponse(conn, req, http.StatusBadRequest)
		return
	}

	// Connect request & error log
	if s.EventLogger != nil {
		s.EventLogger.ConnectRequest(conn.RemoteAddr(), reqAddr)
	}
	var closeErr error
	defer func() {
		if s.EventLogger != nil {
			s.EventLogger.ConnectError(conn.RemoteAddr(), reqAddr, closeErr)
		}
	}()

	// Dial
	rConn, err := s.HyClient.TCP(reqAddr)
	if err != nil {
		_ = sendSimpleResponse(conn, req, http.StatusBadGateway)
		closeErr = err
		return
	}
	defer rConn.Close()

	// Send 200 OK response and start relaying
	if err := sendSimpleResponse(conn, req, http.StatusOK); err != nil {
		closeErr = err
		return
	}
	copyErrChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(rConn, reader)
		copyErrChan <- err
	}()
	go func() {
		_, err := io.Copy(conn, rConn)
		copyErrChan <- err
	}()
	closeErr = <-copyErrChan
}

// A transport may still be reading the request after returning a response.
// Reuse of the buffered inbound reader must wait for a successful body close.
type requestBody struct {
	io.ReadCloser
	closed atomic.Bool
}

func (b *requestBody) Close() error {
	err := b.ReadCloser.Close()
	b.closed.Store(err == nil)
	return err
}

func (s *Server) handleRequest(conn net.Conn, req *http.Request) bool {
	// Some clients use Connection, some use Proxy-Connection
	// https://www.oreilly.com/library/view/http-the-definitive/1565925092/re40.html
	keepAlive := req.ProtoAtLeast(1, 1) &&
		(strings.ToLower(req.Header.Get("Proxy-Connection")) == "keep-alive" ||
			strings.ToLower(req.Header.Get("Connection")) == "keep-alive")
	req.RequestURI = "" // Outgoing request should not have RequestURI

	removeHopByHopHeaders(req.Header)
	removeExtraHTTPHostPort(req)

	if req.URL.Scheme == "" || req.URL.Host == "" {
		_ = sendSimpleResponse(conn, req, http.StatusBadRequest)
		return false
	}

	// Request & error log
	if s.EventLogger != nil {
		s.EventLogger.HTTPRequest(conn.RemoteAddr(), req.URL.String())
	}
	var closeErr error
	defer func() {
		if s.EventLogger != nil {
			s.EventLogger.HTTPError(conn.RemoteAddr(), req.URL.String(), closeErr)
		}
	}()

	s.clientOnce.Do(s.initHTTPClient)

	var body *requestBody
	if keepAlive && req.Body != nil && req.Body != http.NoBody {
		body = &requestBody{ReadCloser: req.Body}
		req.Body = body
	}

	// Do the request and send the response back
	resp, err := s.httpClient.Do(req)
	if err != nil {
		closeErr = err
		_ = sendSimpleResponse(conn, req, http.StatusBadGateway)
		return false
	}

	defer resp.Body.Close()
	if body != nil && !body.closed.Load() {
		// Don't block on a client still waiting for the upstream response.
		keepAlive = false
		resp.Close = true
	}
	removeHopByHopHeaders(resp.Header)
	if keepAlive {
		resp.Header.Set("Connection", "keep-alive")
		resp.Header.Set("Proxy-Connection", "keep-alive")
		resp.Header.Set("Keep-Alive", "timeout=60")
	}

	closeErr = resp.Write(conn)
	return closeErr == nil && keepAlive
}

func (s *Server) initHTTPClient() {
	s.httpClient = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				// HyClient doesn't support context for now
				return s.HyClient.TCP(addr)
			},
			ResponseHeaderTimeout: httpResponseHeaderTimeout,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func removeHopByHopHeaders(header http.Header) {
	for _, line := range header.Values("Connection") {
		for field := range strings.SplitSeq(line, ",") {
			header.Del(strings.TrimSpace(field))
		}
	}
	header.Del("Proxy-Connection") // Not in RFC but common
	// https://www.ietf.org/rfc/rfc2616.txt
	header.Del("Connection")
	header.Del("Keep-Alive")
	header.Del("Proxy-Authenticate")
	header.Del("Proxy-Authorization")
	header.Del("TE")
	header.Del("Trailer")
	header.Del("Trailers")
	header.Del("Transfer-Encoding")
	header.Del("Upgrade")
}

func removeExtraHTTPHostPort(req *http.Request) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if pHost, port, err := net.SplitHostPort(host); err == nil && port == "80" {
		host = pHost
	}
	req.Host = host
	req.URL.Host = host
}

// sendSimpleResponse sends a simple HTTP response with the given status code.
func sendSimpleResponse(conn net.Conn, req *http.Request, statusCode int) error {
	resp := &http.Response{
		StatusCode: statusCode,
		Status:     http.StatusText(statusCode),
		Proto:      req.Proto,
		ProtoMajor: req.ProtoMajor,
		ProtoMinor: req.ProtoMinor,
		Header:     http.Header{},
	}
	// Remove the "Content-Length: 0" header, some clients (e.g. ffmpeg) may not like it.
	resp.ContentLength = -1
	// Also, prevent the "Connection: close" header.
	resp.Close = false
	resp.Uncompressed = true
	return resp.Write(conn)
}

// sendProxyAuthRequired sends a 407 Proxy Authentication Required response.
func sendProxyAuthRequired(conn net.Conn, req *http.Request, realm string) error {
	resp := &http.Response{
		StatusCode: http.StatusProxyAuthRequired,
		Status:     http.StatusText(http.StatusProxyAuthRequired),
		Proto:      req.Proto,
		ProtoMajor: req.ProtoMajor,
		ProtoMinor: req.ProtoMinor,
		Header:     http.Header{},
	}
	resp.Header.Set("Proxy-Authenticate", fmt.Sprintf("Basic realm=%q", realm))
	return resp.Write(conn)
}
