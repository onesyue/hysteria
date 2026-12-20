package server

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"

	"github.com/apernet/hysteria/core/v2/internal/congestion"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/internal/utils"
)

const (
	closeErrCodeOK                  = 0x100 // HTTP3 ErrCodeNoError
	closeErrCodeTrafficLimitReached = 0x107 // HTTP3 ErrCodeExcessiveLoad
)

type Server interface {
	Serve() error
	Close() error
}

// GracefulServer is an optional extension implemented by NewServer.
type GracefulServer interface {
	Server
	// Shutdown stops accepting clients and lets established connections
	// finish. Supply a deadline to bound the drain. Cancellation of any
	// caller forces remaining connections closed and returns ctx.Err() to
	// that caller. Cleanup continues in the background. Close can also
	// interrupt the drain and always waits for cleanup and its final error.
	Shutdown(ctx context.Context) error
}

type serverListener interface {
	Accept(context.Context) (*quic.Conn, error)
	Close() error
}

func convertToStdTLSConfig(config *Config) *tls.Config {
	var clientAuth tls.ClientAuthType
	if config.TLSConfig.ClientCAs != nil {
		clientAuth = tls.RequireAndVerifyClientCert
	} else {
		clientAuth = tls.NoClientCert
	}
	return http3.ConfigureTLSConfig(&tls.Config{
		Certificates:                config.TLSConfig.Certificates,
		GetCertificate:              config.TLSConfig.GetCertificate,
		ClientCAs:                   config.TLSConfig.ClientCAs,
		ClientAuth:                  clientAuth,
		EncryptedClientHelloKeys:    config.TLSConfig.ECHKeys,
		GetEncryptedClientHelloKeys: config.TLSConfig.GetECHKeys,
	})
}

func NewServer(config *Config) (Server, error) {
	if err := config.fill(); err != nil {
		return nil, err
	}
	tlsConfig := convertToStdTLSConfig(config)
	quicConfig := &quic.Config{
		// The first server flight must also fit the peer's minimum-sized path unless
		// the embedder configures an explicit tunnel-safe datagram size (e.g. 1350).
		InitialPacketSize:              1200,
		InitialStreamReceiveWindow:     config.QUICConfig.InitialStreamReceiveWindow,
		MaxStreamReceiveWindow:         config.QUICConfig.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: config.QUICConfig.InitialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     config.QUICConfig.MaxConnectionReceiveWindow,
		AllowConnectionWindowIncrease:  config.QUICConfig.AllowConnectionWindowIncrease,
		AllowConnectionReceive:         config.QUICConfig.AllowConnectionReceive,
		ReleaseConnectionReceive:       config.QUICConfig.ReleaseConnectionReceive,
		NotifyConnectionClosed:         config.QUICConfig.NotifyConnectionClosed,
		MaxIdleTimeout:                 config.QUICConfig.MaxIdleTimeout,
		KeepAlivePeriod:                config.QUICConfig.KeepAlivePeriod,
		MaxIncomingStreams:             config.QUICConfig.MaxIncomingStreams,
		DisablePathMTUDiscovery:        config.QUICConfig.DisablePathMTUDiscovery,
		EnableDatagrams:                true,
		// The YueLink client always dials with early=true. Without Allow0RTT the
		// server rejects that flight and the handshake stays 1-RTT. The first
		// flight can be replayed, the same property as TCP Fast Open.
		Allow0RTT:                      true,
		MaxDatagramFrameSize:           protocol.MaxDatagramFrameSize,
		AssumePeerMaxDatagramFrameSize: protocol.MaxDatagramFrameSize,
		DisablePathManager:             true,
	}
	if config.QUICConfig.InitialPacketSize != 0 {
		quicConfig.InitialPacketSize = config.QUICConfig.InitialPacketSize
	}
	preAuth := newPreAuthReceive(config.QUICConfig.PreAuthReceiveLimit)
	preAuth.wrapQUICConfig(quicConfig)
	tr := &quic.Transport{
		Conn:       config.Conn,
		DisableGSO: config.QUICConfig.DisableGSO,
	}
	// A nil key means quic-go never sends stateless resets. Clients then have to
	// wait for the idle timeout to notice the server is gone, so keep them on
	// unless the user explicitly asks otherwise.
	if !config.QUICConfig.DisableStatelessReset {
		srk := config.StatelessResetKey
		if srk == nil {
			var k quic.StatelessResetKey
			if _, err := crand.Read(k[:]); err != nil {
				return nil, err
			}
			srk = &k
		}
		tr.StatelessResetKey = srk
	}
	listener, err := tr.Listen(tlsConfig, quicConfig)
	if err != nil {
		err = errors.Join(err, tr.Close(), config.Conn.Close())
		if config.Cleanup != nil {
			err = errors.Join(err, config.Cleanup.Close())
		}
		return nil, err
	}
	return newServerImpl(config, tr, listener, preAuth), nil
}

func newServerImpl(config *Config, tr io.Closer, listener serverListener, preAuth *preAuthReceive) *serverImpl {
	acceptCtx, cancelAccept := context.WithCancel(context.Background())
	return &serverImpl{
		config:       config,
		tr:           tr,
		listener:     listener,
		conns:        make(map[*quic.Conn]struct{}),
		acceptCtx:    acceptCtx,
		cancelAccept: cancelAccept,
		drained:      make(chan struct{}),
		force:        make(chan struct{}),
		closeDone:    make(chan struct{}),
		preAuth:      preAuth,
	}
}

type serverImpl struct {
	config       *Config
	tr           io.Closer
	listener     serverListener
	acceptCtx    context.Context
	cancelAccept context.CancelFunc

	mutex   sync.Mutex
	closing bool
	conns   map[*quic.Conn]struct{}
	serveWG sync.WaitGroup
	drained chan struct{} // closed under mutex when closing and conns is empty

	closeOnce sync.Once
	forceOnce sync.Once
	force     chan struct{}
	closeDone chan struct{}
	closeErr  error

	preAuth *preAuthReceive // nil unless QUICConfig.PreAuthReceiveLimit > 0
}

func (s *serverImpl) Serve() error {
	s.mutex.Lock()
	if s.closing {
		s.mutex.Unlock()
		return quic.ErrServerClosed
	}
	s.serveWG.Add(1)
	s.mutex.Unlock()
	defer s.serveWG.Done()

	for {
		conn, err := s.listener.Accept(s.acceptCtx)
		if err != nil {
			if errors.Is(err, context.Canceled) && s.acceptCtx.Err() != nil {
				return quic.ErrServerClosed
			}
			return err
		}

		// Register accepted connections before publishing the handler goroutine.
		// Close sets closing under the same lock and waits for Serve to return,
		// so no connection can slip past the shutdown snapshot.
		s.mutex.Lock()
		if s.closing {
			s.mutex.Unlock()
			_ = conn.CloseWithError(closeErrCodeOK, "")
			continue
		}
		s.conns[conn] = struct{}{}
		s.mutex.Unlock()
		go s.serveClient(conn)
	}
}

func (s *serverImpl) startShutdown() {
	s.closeOnce.Do(func() {
		s.mutex.Lock()
		s.closing = true
		if len(s.conns) == 0 {
			close(s.drained)
		}
		s.mutex.Unlock()
		go s.shutdown()
	})
}

func (s *serverImpl) forceClose() {
	s.forceOnce.Do(func() { close(s.force) })
}

func (s *serverImpl) Shutdown(ctx context.Context) error {
	select {
	case <-s.closeDone:
		return s.closeErr
	default:
	}
	s.startShutdown()
	if err := ctx.Err(); err != nil {
		s.forceClose()
		return err
	}
	select {
	case <-ctx.Done():
		s.forceClose()
		return ctx.Err()
	case <-s.closeDone:
		return s.closeErr
	}
}

func (s *serverImpl) Close() error {
	s.forceClose()
	s.startShutdown()
	<-s.closeDone
	return s.closeErr
}

func (s *serverImpl) shutdown() {
	defer close(s.closeDone)
	// On success let Serve drain the listener's accept queue. On failure
	// Accept might still be blocked, so explicitly cancel it before waiting.
	s.closeErr = s.listener.Close()
	if s.closeErr != nil {
		s.cancelAccept()
		s.forceClose()
	}
	// No more connections can be registered once closing is set. Don't
	// let a late accept delay the close signal to established clients.
	select {
	case <-s.drained:
	case <-s.force:
		s.mutex.Lock()
		conns := make([]*quic.Conn, 0, len(s.conns))
		for conn := range s.conns {
			conns = append(conns, conn)
		}
		s.mutex.Unlock()

		// Transport.Close is intentionally abrupt and doesn't send CONNECTION_CLOSE.
		// Close established connections first so peers learn about shutdown now,
		// instead of waiting for their idle timeout. Do it concurrently so shutdown
		// latency doesn't grow linearly with the number of clients.
		connErrs := make([]error, len(conns))
		var closeWG sync.WaitGroup
		for i, conn := range conns {
			closeWG.Add(1)
			go func() {
				defer closeWG.Done()
				connErrs[i] = conn.CloseWithError(closeErrCodeOK, "")
			}()
		}
		closeWG.Wait()
		s.closeErr = errors.Join(s.closeErr, errors.Join(connErrs...))

		<-s.drained
	}

	// Late accepts must also finish closing before shared resources go away.
	s.serveWG.Wait()
	s.cancelAccept()
	s.closeErr = errors.Join(s.closeErr, s.tr.Close(), s.config.Conn.Close())
	if s.config.Cleanup != nil {
		s.closeErr = errors.Join(s.closeErr, s.config.Cleanup.Close())
	}
}

func (s *serverImpl) serveClient(conn *quic.Conn) {
	defer func() {
		s.mutex.Lock()
		delete(s.conns, conn)
		if s.closing && len(s.conns) == 0 {
			close(s.drained)
		}
		s.mutex.Unlock()
	}()
	s.handleClient(conn)
}

func (s *serverImpl) handleClient(conn *quic.Conn) {
	handler := newH3sHandler(s.config, conn)
	handler.preAuth = s.preAuth
	var authTimer *time.Timer
	var expired chan struct{}
	if s.config.AuthTimeout > 0 {
		expired = make(chan struct{})
		authTimer = time.AfterFunc(s.config.AuthTimeout, func() {
			defer close(expired)
			handler.expireIfUnauthenticated()
		})
	}
	h3s := http3.Server{
		Handler:          handler,
		StreamDispatcher: handler.ProxyStreamHijacker,
	}
	err := h3s.ServeQUICConn(conn)
	if authTimer != nil && !authTimer.Stop() {
		<-expired
	}
	// The UDP reader and hijacked streams depend on connection cancellation
	// even if HTTP/3 returned before the peer closed the transport.
	_ = conn.CloseWithError(closeErrCodeOK, "")
	// StreamDispatcher transfers ownership of proxy streams to h3sHandler, so
	// http3.Server's own wait group can't account for them. Join those workers
	// before publishing this connection as fully closed.
	handler.backgroundWG.Wait()
	authenticated, authID, untrack := handler.finish()
	if untrack != nil {
		untrack()
	}
	// If the client is authenticated, we need to log the disconnect event
	if authenticated {
		if tl := s.config.TrafficLogger; tl != nil {
			tl.LogOnlineState(authID, false)
		}
		if el := s.config.EventLogger; el != nil {
			el.Disconnect(conn.RemoteAddr(), authID, err)
		}
	}
	// A slow Authenticate can publish pre-auth state after QUIC's close
	// notification already forgot it. HTTP/3 has joined every request handler
	// above, and CloseWithError joins the receive loop, so neither producer can
	// recreate the entry after this final cleanup.
	s.preAuth.forget(conn)
}

type h3sHandler struct {
	config *Config
	conn   *quic.Conn

	authenticated bool
	authExpired   bool // AuthTimeout passed before authentication (yue fork)
	authMutex     sync.Mutex
	authID        string
	preAuth       *preAuthReceive
	untrack       func()
	connID        uint32 // a random id for dump streams

	backgroundWG sync.WaitGroup
}

func (h *h3sHandler) finish() (authenticated bool, authID string, untrack func()) {
	h.authMutex.Lock()
	defer h.authMutex.Unlock()
	untrack = h.untrack
	h.untrack = nil
	return h.authenticated, h.authID, untrack
}

// expireIfUnauthenticated closes a connection still unauthenticated when
// Config.AuthTimeout fires (yue fork). It decides under authMutex, so an
// authentication either completed before it (and the connection stays) or can
// no longer complete after it.
func (h *h3sHandler) expireIfUnauthenticated() {
	h.authMutex.Lock()
	if h.authenticated {
		h.authMutex.Unlock()
		return
	}
	h.authExpired = true
	h.authMutex.Unlock()
	_ = h.conn.CloseWithError(closeErrCodeOK, "")
}

func newH3sHandler(config *Config, conn *quic.Conn) *h3sHandler {
	return &h3sHandler{
		config: config,
		conn:   conn,
		connID: rand.Uint32(),
	}
}

func (h *h3sHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.Host == protocol.URLHost && r.URL.Path == protocol.URLPath {
		h.authMutex.Lock()
		defer h.authMutex.Unlock()
		if h.authExpired {
			// AuthTimeout already closed this connection (yue fork).
			h.masqHandler(w, r)
			return
		}
		if h.authenticated {
			// Already authenticated
			protocol.AuthResponseToHeader(w.Header(), protocol.AuthResponse{
				UDPEnabled: !h.config.DisableUDP,
				Rx:         h.config.BandwidthConfig.MaxRx,
				RxAuto:     h.config.IgnoreClientBandwidth,
			})
			w.WriteHeader(protocol.StatusAuthOK)
			return
		}
		authReq := protocol.AuthRequestFromHeader(r.Header)
		actualTx := authReq.Rx
		ok, id := h.config.Authenticator.Authenticate(h.conn.RemoteAddr(), authReq.Auth, actualTx)
		if ok {
			if tracker, ok := h.config.TrafficLogger.(ConnectionTracker); ok {
				var accepted bool
				h.untrack, accepted = tracker.TrackConnection(id, func() error {
					return h.conn.CloseWithError(closeErrCodeTrafficLimitReached, "")
				})
				if !accepted {
					// Authorization changed between Authenticate and registration.
					// Never publish a successful response for that stale result.
					h.masqHandler(w, r)
					return
				}
			}
			// Publish the authenticated state only after registration succeeds.
			h.authenticated = true
			h.authID = id
			h.preAuth.markAuthenticated(h.conn)
			if h.config.IgnoreClientBandwidth {
				// Ignore client bandwidth and use the configured congestion controller.
				congestion.UseConfigured(h.conn, h.config.CongestionConfig.Type, h.config.CongestionConfig.BBRProfile)
				actualTx = 0
			} else {
				// actualTx = min(serverTx, clientRx)
				if h.config.BandwidthConfig.MaxTx > 0 && actualTx > h.config.BandwidthConfig.MaxTx {
					// We have a maxTx limit and the client is asking for more than that,
					// return and use the limit instead
					actualTx = h.config.BandwidthConfig.MaxTx
				}
				if actualTx > 0 {
					congestion.UseBrutal(h.conn, actualTx, h.config.BandwidthConfig.DisableLossCompensation)
				} else {
					// Client doesn't know its own bandwidth, use the configured congestion controller.
					congestion.UseConfigured(h.conn, h.config.CongestionConfig.Type, h.config.CongestionConfig.BBRProfile)
				}
			}
			// Auth OK, send response
			protocol.AuthResponseToHeader(w.Header(), protocol.AuthResponse{
				UDPEnabled: !h.config.DisableUDP,
				Rx:         h.config.BandwidthConfig.MaxRx,
				RxAuto:     h.config.IgnoreClientBandwidth,
			})
			w.WriteHeader(protocol.StatusAuthOK)
			// Call event logger
			if tl := h.config.TrafficLogger; tl != nil {
				tl.LogOnlineState(id, true)
			}
			if el := h.config.EventLogger; el != nil {
				el.Connect(h.conn.RemoteAddr(), id, actualTx)
			}
			// Initialize UDP session manager (if UDP is enabled)
			// authMutex and the authenticated check above allow one manager.
			if !h.config.DisableUDP {
				h.backgroundWG.Add(1)
				go func() {
					defer h.backgroundWG.Done()
					udpIO := &udpIOImpl{
						Conn:          h.conn,
						AuthID:        id,
						TrafficLogger: h.config.TrafficLogger,
						RequestHook:   h.config.RequestHook,
						Outbound:      h.config.Outbound,
						Context:       h.conn.Context(),
						RequestInfo:   &RequestInfo{AuthID: id, ClientAddr: h.conn.RemoteAddr()},
					}
					sm := newUDPSessionManager(
						udpIO,
						&udpEventLoggerImpl{h.conn, id, h.config.EventLogger},
						h.config.UDPIdleTimeout,
						h.config.MaxUDPSessions,
					)
					udpIO.CanAdmitSession = sm.canAdmit
					_ = sm.Run()
				}()
			}
		} else {
			// Auth failed, pretend to be a normal HTTP server
			h.masqHandler(w, r)
		}
	} else {
		// Not an auth request, pretend to be a normal HTTP server
		h.masqHandler(w, r)
	}
}

func (h *h3sHandler) ProxyStreamHijacker(ft http3.FrameType, stream *quic.Stream, err error) (bool, error) {
	h.authMutex.Lock()
	authenticated, authID := h.authenticated, h.authID
	h.authMutex.Unlock()
	if err != nil || !authenticated {
		return false, nil
	}

	switch ft {
	case protocol.FrameTypeTCPRequest:
		// StreamDispatcher only peeks the frame type. Consume it so ReadTCPRequest
		// starts at address length, matching pre-upgrade StreamHijacker behavior.
		if _, err := quicvarint.Read(quicvarint.NewReader(stream)); err != nil {
			return false, err
		}
		// Wraps the stream with QStream, which handles Close() properly
		qStream := &utils.QStream{Stream: stream}
		h.backgroundWG.Add(1)
		go func() {
			defer h.backgroundWG.Done()
			h.handleTCPRequest(qStream, authID)
		}()
		return true, nil
	default:
		return false, nil
	}
}

type tcpRequestStream interface {
	HyStream
	Context() context.Context
}

func (h *h3sHandler) clientAddr() net.Addr {
	if h.conn == nil {
		return nil
	}
	return h.conn.RemoteAddr()
}

func (h *h3sHandler) handleTCPRequest(stream *utils.QStream, authID string) {
	h.handleTCPStream(stream, authID)
}

func acceptTCPStream(stream tcpRequestStream, message string) error {
	err := protocol.WriteTCPResponse(stream, true, message)
	if err == nil {
		return nil
	}
	// A fast-open client can finish its upload and cancel the response
	// before we acknowledge it. Its request body is still readable.
	var streamErr *quic.StreamError
	if errors.As(err, &streamErr) && streamErr.Remote && streamErr.ErrorCode == 0 {
		return nil
	}
	return err
}

func (h *h3sHandler) handleTCPStream(stream tcpRequestStream, authID string) {
	trafficLogger := h.config.TrafficLogger
	// A logger that opted out of stream statistics (yue fork) — or a nil
	// TrafficLogger — is neither told about the stream nor charged the
	// StreamStats struct and atomic.Value boxing allocations; LogTraffic still runs.
	var streamStats *StreamStats
	if wantsStreamStats(trafficLogger) {
		now := time.Now()
		streamStats = &StreamStats{
			AuthID:      authID,
			ConnID:      h.connID,
			InitialTime: now,
		}
		streamStats.State.Store(StreamStateInitial)
		streamStats.LastActiveTime.Store(now)
		trafficLogger.TraceStream(stream, streamStats)
		defer trafficLogger.UntraceStream(stream)
		// Set the final state before UntraceStream releases the logger's reference.
		defer func() {
			streamStats.State.Store(StreamStateClosed)
		}()
	}

	// Read request
	reqAddr, err := protocol.ReadTCPRequest(stream)
	if err != nil {
		_ = stream.Close()
		return
	}
	if streamStats != nil {
		streamStats.ReqAddr.Store(reqAddr)
	}
	// Call the hook if set
	var putback []byte
	var hooked bool
	if h.config.RequestHook != nil {
		hooked = h.config.RequestHook.Check(false, reqAddr)
		// When the hook is enabled, the server should always accept a connection
		// so that the client will send whatever request the hook wants to see.
		// This is essentially a server-side fast-open.
		if hooked {
			if streamStats != nil {
				streamStats.State.Store(StreamStateHooking)
			}
			if err := acceptTCPStream(stream, "RequestHook enabled"); err != nil {
				_ = stream.Close()
				return
			}
			putback, err = h.config.RequestHook.TCP(stream, &reqAddr)
			if err != nil {
				_ = stream.Close()
				return
			}
			if streamStats != nil {
				streamStats.setHookedReqAddr(reqAddr)
			}
		}
	}
	// Stream.Context describes the send side only. STOP_SENDING can arrive
	// before the final upload bytes, so only a disconnected client should
	// abort target I/O in both directions.
	ctx := stream.Context()
	if h.conn != nil {
		ctx = h.conn.Context()
	}
	if ctx.Err() != nil {
		_ = stream.Close()
		return
	}
	clientAddr := h.clientAddr()
	// Log the event
	if h.config.EventLogger != nil {
		h.config.EventLogger.TCPRequest(clientAddr, authID, reqAddr)
	}
	// Dial target
	if streamStats != nil {
		streamStats.State.Store(StreamStateConnecting)
	}
	tConn, err := dialOutboundTCP(ctx, h.config.Outbound, &RequestInfo{
		AuthID:     authID,
		ClientAddr: clientAddr,
	}, reqAddr)
	if err != nil {
		if !hooked {
			_ = protocol.WriteTCPResponse(stream, false, err.Error())
		}
		_ = stream.Close()
		// Log the error
		if h.config.EventLogger != nil {
			h.config.EventLogger.TCPError(clientAddr, authID, reqAddr, err)
		}
		return
	}
	err = ctx.Err()
	if !hooked && err == nil {
		err = acceptTCPStream(stream, "Connected")
	}
	if streamStats != nil && err == nil {
		streamStats.State.Store(StreamStateEstablished)
	}
	targetClosed := false
	if len(putback) > 0 && err == nil {
		// No copy worker is running yet to interrupt a blocked putback.
		done := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = tConn.Close()
			close(done)
		})
		var n int
		n, err = tConn.Write(putback)
		if !stop() {
			<-done
			targetClosed = true
			err = ctx.Err()
		} else if err == nil && n != len(putback) {
			err = io.ErrShortWrite
		}
		if streamStats != nil {
			streamStats.Tx.Add(uint64(n))
		}
	}
	// Both copy paths take ownership of the target and join both directions.
	if err != nil {
		if !targetClosed {
			_ = tConn.Close()
		}
	} else if trafficLogger != nil {
		err = copyTwoWayEx(ctx, authID, stream, tConn, trafficLogger, streamStats)
	} else {
		// Use the fast path if no traffic logger is set
		err = copyTwoWay(ctx, stream, tConn)
	}
	if h.config.EventLogger != nil {
		h.config.EventLogger.TCPError(clientAddr, authID, reqAddr, err)
	}
	// Cleanup
	_ = stream.Close()
	// Disconnect the client if TrafficLogger requested
	if err == errDisconnect && h.conn != nil {
		_ = h.conn.CloseWithError(closeErrCodeTrafficLimitReached, "")
	}
}

func (h *h3sHandler) masqHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.config.MasqHandler != nil {
		h.config.MasqHandler.ServeHTTP(w, r)
	} else {
		// Return 404 for everything
		http.NotFound(w, r)
	}
}

// udpQUICConn is the slice of *quic.Conn the downstream UDP path actually uses.
//
// It exists so the accounting in SendMessage can be exercised by a test. That
// is not academic: charging before the send double-billed every fragmented
// downstream datagram for as long as native HY2 has run, and no test could
// observe it while this field was a concrete *quic.Conn. *quic.Conn satisfies
// this interface unchanged.
type udpQUICConn interface {
	SendDatagram(b []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	CloseWithError(code quic.ApplicationErrorCode, desc string) error
}

// udpIOImpl is the IO implementation for udpSessionManager with TrafficLogger support
type udpIOImpl struct {
	Context         context.Context
	Conn            udpQUICConn
	AuthID          string
	TrafficLogger   TrafficLogger
	RequestHook     RequestHook
	Outbound        Outbound
	CanAdmitSession func(uint32) bool
	RequestInfo     *RequestInfo

	lastAddr string // Address of the last message received
}

func (io *udpIOImpl) ReceiveMessage() (*protocol.UDPMessage, error) {
	ctx := io.Context
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		msg, err := io.Conn.ReceiveDatagram(ctx)
		if err != nil {
			// Connection error, this will stop the session manager
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			// A queued datagram can win the race with disconnect.
			return nil, err
		}
		udpMsg, err := protocol.ParseUDPMessageReuseAddr(msg, io.lastAddr)
		if err != nil {
			// Invalid message, this is fine - just wait for the next
			continue
		}
		// A local resource rejection is not forwarded traffic: discard it
		// before either legacy or verdict loggers can bill it or spend tokens.
		if io.CanAdmitSession != nil && !io.CanAdmitSession(udpMsg.SessionID) {
			continue
		}
		io.lastAddr = udpMsg.Addr
		if io.TrafficLogger != nil {
			if vl, isVerdict := io.TrafficLogger.(TrafficVerdictLogger); isVerdict {
				// This loop is shared by every UDP session of the connection:
				// the verdict logger answers without blocking, and a rejected
				// datagram is dropped here instead of queued (yue fork).
				switch vl.LogDatagramTraffic(io.AuthID, uint64(len(udpMsg.Data)), 0) {
				case TrafficAccept:
					return udpMsg, nil
				case TrafficReject:
					continue
				default:
					_ = io.Conn.CloseWithError(closeErrCodeTrafficLimitReached, "")
					return nil, errDisconnect
				}
			}
			ok := io.TrafficLogger.LogTraffic(io.AuthID, uint64(len(udpMsg.Data)), 0)
			if !ok {
				// TrafficLogger requested to disconnect the client
				_ = io.Conn.CloseWithError(closeErrCodeTrafficLimitReached, "")
				return nil, errDisconnect
			}
		}
		return udpMsg, nil
	}
}

func (io *udpIOImpl) SendMessage(buf []byte, msg *protocol.UDPMessage) error {
	// 🚨 Account AFTER the datagram is actually on the wire, never before.
	//
	// sendMessageAutoFrag sends the whole message first and, on
	// quic.DatagramTooLargeError, re-sends it as fragments through this same
	// method. Charging up-front therefore billed the payload twice for every
	// downstream UDP packet above the datagram limit (MaxDatagramFrameSize
	// 1200, so anything past ~1150 bytes): once for the attempt that could
	// never succeed, then once more across the fragments. Measured
	// payload=1400 -> billed 2800, exactly 2.00x. Video, games, DNS and
	// QUIC-over-UDP all live above that threshold.
	//
	// The two early returns below are also non-sends and must not be charged:
	// a serialize overflow is a silent drop, and a failed SendDatagram never
	// left the host.
	//
	// Moving the call after the send means a user can overshoot their limit by
	// at most one datagram before the disconnect lands. That is the correct
	// trade: the alternative — the one being replaced — overstates real usage
	// by 100% on an entire traffic class, and it overstates it permanently.
	msgN := msg.Serialize(buf)
	if msgN < 0 {
		// Message larger than buffer, silent drop
		return nil
	}
	if err := io.Conn.SendDatagram(buf[:msgN]); err != nil {
		return err
	}
	if io.TrafficLogger != nil {
		if vl, isVerdict := io.TrafficLogger.(TrafficVerdictLogger); isVerdict {
			// Already sent: a rejection has nothing left to refuse, so only a
			// disconnect verdict changes anything (yue fork).
			verdict := TrafficAccept
			if contextual, ok := vl.(ContextTrafficVerdictLogger); ok {
				ctx := io.Context
				if ctx == nil {
					ctx = context.Background()
				}
				verdict = contextual.LogSentDatagramTrafficContext(ctx, io.AuthID, 0, uint64(len(msg.Data)))
			} else {
				verdict = vl.LogSentDatagramTraffic(io.AuthID, 0, uint64(len(msg.Data)))
			}
			if verdict == TrafficDisconnect {
				_ = io.Conn.CloseWithError(closeErrCodeTrafficLimitReached, "")
				return errDisconnect
			}
			return nil
		}
		var ok bool
		// The datagram is already on the wire: tell a logger that can tell the
		// difference, so a refusal here still charges these bytes.
		if sent, isSent := io.TrafficLogger.(SentTrafficLogger); isSent {
			ok = sent.LogSentTraffic(io.AuthID, 0, uint64(len(msg.Data)))
		} else {
			ok = io.TrafficLogger.LogTraffic(io.AuthID, 0, uint64(len(msg.Data)))
		}
		if !ok {
			// TrafficLogger requested to disconnect the client
			_ = io.Conn.CloseWithError(closeErrCodeTrafficLimitReached, "")
			return errDisconnect
		}
	}
	return nil
}

func (io *udpIOImpl) Hook(packets [][]byte, reqAddr *string) (bool, error) {
	if io.RequestHook != nil && io.RequestHook.Check(true, *reqAddr) {
		return io.RequestHook.UDP(packets, reqAddr)
	} else {
		return true, nil
	}
}

func (io *udpIOImpl) UDP(reqAddr string) (UDPConn, error) {
	return dialOutboundUDP(io.Outbound, io.RequestInfo, reqAddr)
}

func (io *udpIOImpl) CheckUDP(reqAddr string) error {
	return io.Outbound.CheckUDP(io.RequestInfo, reqAddr)
}

type udpEventLoggerImpl struct {
	Conn        *quic.Conn
	AuthID      string
	EventLogger EventLogger
}

func (l *udpEventLoggerImpl) New(sessionID uint32, reqAddr string) {
	if l.EventLogger != nil {
		l.EventLogger.UDPRequest(l.Conn.RemoteAddr(), l.AuthID, sessionID, reqAddr)
	}
}

func (l *udpEventLoggerImpl) Close(sessionID uint32, err error) {
	if l.EventLogger != nil {
		l.EventLogger.UDPError(l.Conn.RemoteAddr(), l.AuthID, sessionID, err)
	}
}
