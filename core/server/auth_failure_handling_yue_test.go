package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

// tokenAuthenticator accepts only the literal test token. A rejected call still
// returns an id so a tracker invocation on the failure path is visible.
type tokenAuthenticator struct{}

func (tokenAuthenticator) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	if auth == "accept" {
		return true, "user-accept"
	}
	return false, "should-not-track"
}

// authAttemptTracker is the yue-node ConnectionTracker shape: it would accept
// every id it is offered. Auth failure must not offer one.
type authAttemptTracker struct {
	mu       sync.Mutex
	tracked  []string
	online   []string
	untracks int
}

func (t *authAttemptTracker) TrackConnection(id string, _ func() error) (func(), bool) {
	t.mu.Lock()
	t.tracked = append(t.tracked, id)
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		t.untracks++
		t.mu.Unlock()
	}, true
}

func (t *authAttemptTracker) LogTraffic(string, uint64, uint64) bool { return true }
func (t *authAttemptTracker) LogOnlineState(id string, online bool) {
	if !online {
		return
	}
	t.mu.Lock()
	t.online = append(t.online, id)
	t.mu.Unlock()
}
func (t *authAttemptTracker) TraceStream(HyStream, *StreamStats) {}
func (t *authAttemptTracker) UntraceStream(HyStream)             {}
func (t *authAttemptTracker) WantsStreamStats() bool             { return false }

func (t *authAttemptTracker) snapshot() (tracked, online []string, untracks int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.tracked...), append([]string(nil), t.online...), t.untracks
}

// authAttemptEvents records publication hooks. QUICConnLogger replaces Connect.
type authAttemptEvents struct {
	mu                       sync.Mutex
	connects, authenticated  int
	tcpRequests, udpRequests int
}

func (e *authAttemptEvents) Connect(net.Addr, string, uint64) { e.add(&e.connects) }
func (e *authAttemptEvents) AuthenticatedQUICConn(net.Addr, string, uint64, *quic.Conn) {
	e.add(&e.authenticated)
}
func (e *authAttemptEvents) Disconnect(net.Addr, string, error)          {}
func (e *authAttemptEvents) TCPRequest(net.Addr, string, string)         { e.add(&e.tcpRequests) }
func (e *authAttemptEvents) TCPError(net.Addr, string, string, error)    {}
func (e *authAttemptEvents) UDPRequest(net.Addr, string, uint32, string) { e.add(&e.udpRequests) }
func (e *authAttemptEvents) UDPError(net.Addr, string, uint32, error)    {}

func (e *authAttemptEvents) add(p *int) {
	e.mu.Lock()
	*p++
	e.mu.Unlock()
}

func (e *authAttemptEvents) counts() (connects, authenticated, tcpReq, udpReq int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.connects, e.authenticated, e.tcpRequests, e.udpRequests
}

// authAttemptOutbound counts every dial entry the yue-node extensions use.
type authAttemptOutbound struct {
	mu       sync.Mutex
	tcp, udp int
}

func (o *authAttemptOutbound) markTCP() {
	o.mu.Lock()
	o.tcp++
	o.mu.Unlock()
}

func (o *authAttemptOutbound) markUDP() {
	o.mu.Lock()
	o.udp++
	o.mu.Unlock()
}

func (o *authAttemptOutbound) dials() (tcp, udp int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.tcp, o.udp
}

func (o *authAttemptOutbound) TCP(*RequestInfo, string) (net.Conn, error) {
	o.markTCP()
	return nil, errors.New("unexpected tcp")
}

func (o *authAttemptOutbound) TCPAuthenticated(string, string) (net.Conn, error) {
	o.markTCP()
	return nil, errors.New("unexpected tcp")
}

func (o *authAttemptOutbound) TCPAuthenticatedContext(context.Context, string, string) (net.Conn, error) {
	o.markTCP()
	return nil, errors.New("unexpected tcp")
}

func (o *authAttemptOutbound) UDP(*RequestInfo, string) (UDPConn, error) {
	o.markUDP()
	return nil, errors.New("unexpected udp")
}

func (o *authAttemptOutbound) UDPAuthenticated(string, string) (UDPConn, error) {
	o.markUDP()
	return nil, errors.New("unexpected udp")
}
func (o *authAttemptOutbound) CheckUDP(*RequestInfo, string) error { return nil }

var (
	_ QUICConnLogger               = (*authAttemptEvents)(nil)
	_ ConnectionTracker            = (*authAttemptTracker)(nil)
	_ ContextAuthenticatedOutbound = (*authAttemptOutbound)(nil)
	_ AuthenticatedUDPOutbound     = (*authAttemptOutbound)(nil)
)

type authAttemptServer struct {
	impl    *serverImpl
	tracker *authAttemptTracker
	events  *authAttemptEvents
	out     *authAttemptOutbound
}

func startAuthAttemptServer(t *testing.T) *authAttemptServer {
	t.Helper()
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	require.NoError(t, err)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	tracker := &authAttemptTracker{}
	events := &authAttemptEvents{}
	out := &authAttemptOutbound{}
	srv, err := NewServer(&Config{
		Conn:          udp,
		TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator: tokenAuthenticator{},
		TrafficLogger: tracker,
		EventLogger:   events,
		Outbound:      out,
		DisableUDP:    false,
	})
	require.NoError(t, err)
	impl := srv.(*serverImpl)
	t.Cleanup(func() { _ = impl.Close() })
	go func() { _ = impl.Serve() }()
	return &authAttemptServer{impl: impl, tracker: tracker, events: events, out: out}
}

func dialAuthClient(t *testing.T, addr net.Addr) (*quic.Conn, *http3.ClientConn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	conn, err := quic.DialAddr(ctx, addr.String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	return conn, (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
}

func postAuth(t *testing.T, httpClient *http3.ClientConn, auth string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
	require.NoError(t, err)
	protocol.AuthRequestToHeader(req.Header, protocol.AuthRequest{Auth: auth})
	resp, err := httpClient.RoundTrip(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func handlerFor(t *testing.T, s *serverImpl) *h3sHandler {
	t.Helper()
	s.mutex.Lock()
	defer s.mutex.Unlock()
	require.Len(t, s.conns, 1)
	for _, h := range s.conns {
		return h
	}
	return nil
}

// A rejected or empty login is masqueraded, leaves the handler unpublished,
// and does not dial when the client then writes a TCP request and a datagram.
func TestAuthFailureDoesNotPublishOrProxy(t *testing.T) {
	s := startAuthAttemptServer(t)
	conn, httpClient := dialAuthClient(t, s.impl.config.Conn.LocalAddr())

	require.Equal(t, http.StatusNotFound, postAuth(t, httpClient, ""))
	require.Equal(t, http.StatusNotFound, postAuth(t, httpClient, "reject"))

	h := handlerFor(t, s.impl)
	h.authMutex.Lock()
	authenticated, authID := h.authenticated, h.authID
	h.authMutex.Unlock()
	require.False(t, authenticated)
	require.Empty(t, authID)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msg := protocol.UDPMessage{SessionID: 1, FragCount: 1, Addr: "example.com:53", Data: []byte("x")}
	require.NoError(t, conn.SendDatagram(serializeUDP(msg)))

	stream, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)
	frame := quicvarint.Append(nil, protocol.FrameTypeTCPRequest)
	frame = append(frame, encodeTCPRequestBody("example.com:443")...)
	_, err = stream.Write(frame)
	require.NoError(t, err)
	require.NoError(t, stream.Close())
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = stream.Read(make([]byte, 64))

	tracked, online, untracks := s.tracker.snapshot()
	require.Empty(t, tracked)
	require.Empty(t, online)
	require.Zero(t, untracks)
	connects, authenticatedCalls, tcpReq, udpReq := s.events.counts()
	require.Zero(t, connects)
	require.Zero(t, authenticatedCalls)
	require.Zero(t, tcpReq)
	require.Zero(t, udpReq)
	tcpDials, udpDials := s.out.dials()
	require.Zero(t, tcpDials)
	require.Zero(t, udpDials)
}

// Failures on a connection do not stick: a later accepted token publishes once.
func TestAuthFailureThenSuccessOnSameConnection(t *testing.T) {
	s := startAuthAttemptServer(t)
	_, httpClient := dialAuthClient(t, s.impl.config.Conn.LocalAddr())

	require.Equal(t, http.StatusNotFound, postAuth(t, httpClient, ""))
	require.Equal(t, http.StatusNotFound, postAuth(t, httpClient, "reject"))
	require.Equal(t, protocol.StatusAuthOK, postAuth(t, httpClient, "accept"))

	h := handlerFor(t, s.impl)
	h.authMutex.Lock()
	authenticated, authID := h.authenticated, h.authID
	h.authMutex.Unlock()
	require.True(t, authenticated)
	require.Equal(t, "user-accept", authID)

	tracked, online, untracks := s.tracker.snapshot()
	require.Equal(t, []string{"user-accept"}, tracked)
	require.Equal(t, []string{"user-accept"}, online)
	require.Zero(t, untracks)
	connects, authenticatedCalls, tcpReq, udpReq := s.events.counts()
	require.Zero(t, connects)
	require.Equal(t, 1, authenticatedCalls)
	require.Zero(t, tcpReq)
	require.Zero(t, udpReq)
	tcpDials, udpDials := s.out.dials()
	require.Zero(t, tcpDials)
	require.Zero(t, udpDials)
}
