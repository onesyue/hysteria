package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type delayedPreAuthAuthenticator struct {
	entered chan struct{}
	resume  chan struct{}
}

func (a *delayedPreAuthAuthenticator) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	if auth == "reject" {
		return false, ""
	}
	close(a.entered)
	<-a.resume
	return true, "preauth-lifecycle-test"
}

type preAuthLifecycleLogger struct {
	meterLogger
	online chan struct{}
}

func (l *preAuthLifecycleLogger) LogOnlineState(_ string, online bool) {
	if online {
		close(l.online)
	}
}

type delayedPreAuthTracker struct {
	*preAuthLifecycleLogger
	entered, resume, untracked chan struct{}
	reject                     bool
}

func (l *delayedPreAuthTracker) TrackConnection(string, func() error) (func(), bool) {
	close(l.entered)
	<-l.resume
	return func() { close(l.untracked) }, !l.reject
}

// Exercise the actual HTTP/3 authentication handler and QUIC close callback.
// NotifyConnectionClosed runs before Conn.Context is canceled, so both sides
// of that cancellation boundary must discard late authentication results.
func TestPreAuthStateReleasedAfterDelayedAuthentication(t *testing.T) {
	for _, order := range []string{
		"authenticated_before_close", "during_close_notification", "after_context_cancellation",
		"close_during_registration", "tracker_rejected",
		"timeout_during_auth", "timeout_during_registration", "timeout_during_rejection",
	} {
		t.Run(order, func(t *testing.T) {
			auth := &delayedPreAuthAuthenticator{entered: make(chan struct{}), resume: make(chan struct{})}
			resumeAuth := sync.OnceFunc(func() { close(auth.resume) })
			logger := &preAuthLifecycleLogger{online: make(chan struct{})}
			var traffic TrafficLogger = logger
			var timeout time.Duration
			var tracker *delayedPreAuthTracker
			var resumeTracker func()
			switch order {
			case "timeout_during_auth":
				timeout = time.Second
			case "close_during_registration", "tracker_rejected", "timeout_during_registration", "timeout_during_rejection":
				if order == "timeout_during_registration" || order == "timeout_during_rejection" {
					timeout = time.Second
				}
				tracker = &delayedPreAuthTracker{
					preAuthLifecycleLogger: logger,
					entered:                make(chan struct{}), resume: make(chan struct{}), untracked: make(chan struct{}),
					reject: order == "timeout_during_rejection" || order == "tracker_rejected",
				}
				resumeTracker = sync.OnceFunc(func() { close(tracker.resume) })
				defer resumeTracker()
				traffic = tracker
			}
			notified := make(chan *quic.Conn, 1)
			resumeClosed := make(chan struct{})
			finishClosed := sync.OnceFunc(func() { close(resumeClosed) })
			if order != "during_close_notification" && order != "close_during_registration" {
				finishClosed()
			}
			limit := uint64(64 << 10)
			if order == "close_during_registration" {
				limit = 0 // Teardown must also work without the receive cap.
			}
			cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
			require.NoError(t, err)
			udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			srv, err := NewServer(&Config{
				Conn:          udp,
				TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
				Authenticator: auth,
				TrafficLogger: traffic,
				AuthTimeout:   timeout,
				DisableUDP:    true,
				QUICConfig: QUICConfig{
					PreAuthReceiveLimit: limit,
					NotifyConnectionClosed: func(conn *quic.Conn) {
						notified <- conn
						<-resumeClosed
					},
				},
			})
			require.NoError(t, err)
			s := srv.(*serverImpl)
			t.Cleanup(func() {
				resumeAuth()
				finishClosed()
				_ = s.Close()
			})
			go s.Serve()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := quic.DialAddr(ctx, udp.LocalAddr().String(), &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{http3.NextProtoH3},
			}, &quic.Config{EnableDatagrams: true})
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.CloseWithError(0, "") })
			transport := &http3.Transport{EnableDatagrams: true}
			httpClient := transport.NewClientConn(client)
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
			require.NoError(t, err)
			if order == "authenticated_before_close" {
				rejected := request.Clone(ctx)
				protocol.AuthRequestToHeader(rejected.Header, protocol.AuthRequest{Auth: "reject"})
				resp, err := httpClient.RoundTrip(rejected)
				require.NoError(t, err)
				_ = resp.Body.Close()
				require.Equal(t, http.StatusNotFound, resp.StatusCode)
			}
			protocol.AuthRequestToHeader(request.Header, protocol.AuthRequest{Auth: "test"})
			response := make(chan int, 1)
			go func() {
				resp, err := httpClient.RoundTrip(request)
				if err != nil {
					response <- 0
					return
				}
				_ = resp.Body.Close()
				response <- resp.StatusCode
			}()
			expectTrafficSignal(t, auth.entered, "real authentication handler")
			if tracker != nil {
				resumeAuth()
				expectTrafficSignal(t, tracker.entered, "connection registration")
			}
			if order == "authenticated_before_close" || order == "tracker_rejected" {
				wantStatus := http.StatusNotFound
				if order == "authenticated_before_close" {
					resumeAuth()
					expectTrafficSignal(t, logger.online, "authentication publication")
					wantStatus = protocol.StatusAuthOK
				} else {
					resumeTracker()
				}
				select {
				case status := <-response:
					require.Equal(t, wantStatus, status)
				case <-ctx.Done():
					t.Fatal("client did not receive its authentication response")
				}
			}
			if timeout == 0 {
				require.NoError(t, client.CloseWithError(0, ""))
			}
			var serverConn *quic.Conn
			select {
			case serverConn = <-notified:
			case <-ctx.Done():
				t.Fatal("QUIC close notification was not reached")
			}
			require.False(t, s.preAuth.tracked(serverConn), "QUIC close must first remove the existing entry")
			if timeout > 0 {
				resumeAuth()
				if tracker != nil {
					resumeTracker()
				}
				require.NoError(t, s.Close())
				select {
				case <-logger.online:
					t.Fatal("published authentication after timeout")
				default:
				}
				if tracker != nil {
					expectTrafficSignal(t, tracker.untracked, "late registration rollback")
				}
				require.False(t, s.preAuth.tracked(serverConn))
				return
			}
			switch order {
			case "after_context_cancellation":
				expectTrafficSignal(t, serverConn.Context().Done(), "connection context cancellation")
			case "during_close_notification", "close_during_registration":
				require.NoError(t, serverConn.Context().Err(), "test must reach the pre-cancellation close window")
			}
			if order == "during_close_notification" {
				// The delayed authenticator holds authMutex. Join its result
				// before letting QUIC cancel the connection context.
				s.mutex.Lock()
				handler := s.conns[serverConn]
				s.mutex.Unlock()
				require.NotNil(t, handler)
				resumeAuth()
				handler.authMutex.Lock()
				published := handler.authenticated
				handler.authMutex.Unlock()
				require.False(t, published, "authentication published inside close notification")
			}
			resumeAuth()
			if tracker != nil {
				resumeTracker()
				expectTrafficSignal(t, tracker.untracked, "registration rollback")
			}
			require.False(t, s.preAuth.tracked(serverConn), "late authentication recreated closed receive state")
			finishClosed()
			require.NoError(t, s.Close())
			if order != "authenticated_before_close" {
				select {
				case <-logger.online:
					t.Fatal("published authentication after teardown or rejection")
				default:
				}
			}
			require.False(t, s.preAuth.tracked(serverConn), "completed HTTP/3 handlers must not retain a closed QUIC connection")
		})
	}
}

// A rejected login may reach a slow HTTP backend. It must not keep the
// connection alive by blocking the authentication timeout decision.
func TestAuthTimeoutDuringRejectedRequest(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	require.NoError(t, err)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	entered, release := make(chan struct{}), make(chan struct{})
	srv, err := NewServer(&Config{
		Conn:          udp,
		TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator: noopAuthenticator{},
		AuthTimeout:   time.Second,
		MasqHandler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			close(entered)
			<-release
		}),
	})
	require.NoError(t, err)
	defer srv.Close()
	defer close(release)
	go srv.Serve()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, udp.LocalAddr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	tr := &http3.Transport{EnableDatagrams: true}
	httpClient := tr.NewClientConn(conn)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := httpClient.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	expectTrafficSignal(t, entered, "rejected request in masquerade handler")
	select {
	case <-conn.Context().Done():
		expectTrafficSignal(t, done, "rejected request shutdown")
	case <-ctx.Done():
		t.Fatal("masquerade handler blocked the authentication timeout")
	}
}
