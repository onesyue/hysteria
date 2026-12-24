package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/congestion"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/internal/utils"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

const (
	closeErrCodeOK            = 0x100 // HTTP3 ErrCodeNoError
	closeErrCodeProtocolError = 0x101 // HTTP3 ErrCodeGeneralProtocolError
)

type Client interface {
	TCP(addr string) (net.Conn, error)
	UDP() (HyUDPConn, error)
	Close() error
}

type HyUDPConn interface {
	Receive() ([]byte, string, error)
	Send([]byte, string) error
	Close() error
}

type HandshakeInfo struct {
	UDPEnabled  bool
	Tx          uint64 // 0 if using BBR
	ServerAddr  net.Addr
	ECHAccepted bool
}

func NewClient(config *Config) (Client, *HandshakeInfo, error) {
	return newClient(context.Background(), config)
}

func newClient(ctx context.Context, config *Config) (Client, *HandshakeInfo, error) {
	cfg, err := config.validated()
	if err != nil {
		return nil, nil, err
	}
	c := &clientImpl{
		config: cfg,
	}
	info, err := c.connect(ctx)
	if err != nil {
		return nil, nil, err
	}
	return c, info, nil
}

type clientImpl struct {
	config *Config

	pktConn net.PacketConn
	tr      *quic.Transport
	conn    *quic.Conn

	udpSM     *udpSessionManager
	closeOnce sync.Once
	stateMu   sync.Mutex // Publishes the close reason and final UDP counts together.
	reason    CloseReason
}

func (c *clientImpl) connect(ctx context.Context) (*HandshakeInfo, error) {
	// Close may have won while the configuration was being validated.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pktConn, err := c.config.ConnFactory.New(c.config.ServerAddr)
	if err != nil {
		// Socket setup is part of connecting. Preserve any more specific
		// classification supplied by a custom factory.
		switch coreErrs.Classify(err).Kind {
		case coreErrs.KindNone, coreErrs.KindUnknown:
			err = coreErrs.ConnectError{Err: err}
		}
		return nil, err
	}
	if isNil(pktConn) {
		return nil, coreErrs.ConfigError{Field: "ConnFactory", Reason: "连接工厂未返回有效连接"}
	}
	// A synchronous factory can outlive Close. Do not start a new transport
	// on a socket returned after cancellation.
	if err := ctx.Err(); err != nil {
		_ = pktConn.Close()
		return nil, err
	}
	// Convert config to TLS config & QUIC config
	tlsConfig := &tls.Config{
		ServerName:                     c.config.TLSConfig.ServerName,
		InsecureSkipVerify:             c.config.TLSConfig.InsecureSkipVerify,
		VerifyPeerCertificate:          c.config.TLSConfig.VerifyPeerCertificate,
		RootCAs:                        c.config.TLSConfig.RootCAs,
		GetClientCertificate:           c.config.TLSConfig.GetClientCertificate,
		EncryptedClientHelloConfigList: c.config.TLSConfig.ECHConfigList,
	}
	if get := tlsConfig.GetClientCertificate; get != nil {
		tlsConfig.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := get(req)
			// Match the Chrome profile: crypto/tls requires an empty
			// certificate, not a nil pointer, to decline a request.
			if cert == nil && err == nil {
				return &tls.Certificate{}, nil
			}
			return cert, err
		}
	}
	quicConfig := &quic.Config{
		// Start at the RFC 9000 minimum before probing larger datagrams.
		// Obfuscation adds overhead outside QUIC, including on 1280-byte paths.
		InitialPacketSize:              1200,
		InitialStreamReceiveWindow:     c.config.QUICConfig.InitialStreamReceiveWindow,
		MaxStreamReceiveWindow:         c.config.QUICConfig.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: c.config.QUICConfig.InitialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     c.config.QUICConfig.MaxConnectionReceiveWindow,
		MaxIdleTimeout:                 c.config.QUICConfig.MaxIdleTimeout,
		KeepAlivePeriod:                c.config.QUICConfig.KeepAlivePeriod,
		DisablePathMTUDiscovery:        c.config.QUICConfig.DisablePathMTUDiscovery,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           protocol.MaxDatagramFrameSize,
		OmitMaxDatagramFrameSize:       true,
		DisablePathManager:             true,
		ChromeParrot:                   !c.config.QUICConfig.DisableChromeParrot,
	}
	tr := &quic.Transport{Conn: pktConn, DisableGSO: c.config.QUICConfig.DisableGSO}
	if !c.config.QUICConfig.DisableChromeParrot {
		// Chrome uses a zero-length source connection ID. This has to be set on the
		// Transport, since it fixes the length at which incoming packets' connection
		// IDs are parsed; leaving it default yields 4-byte IDs, visible on the wire.
		tr.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
	}
	// Prepare RoundTripper
	var conn *quic.Conn
	rt := &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig:      quicConfig,
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			qc, err := tr.DialEarly(ctx, c.config.ServerAddr, tlsCfg, cfg)
			if err != nil {
				return nil, err
			}
			conn = qc
			return qc, nil
		},
	}
	// Send auth HTTP request
	req := &http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   protocol.URLHost,
			Path:   protocol.URLPath,
		},
		Header: make(http.Header),
	}
	protocol.AuthRequestToHeader(req.Header, protocol.AuthRequest{
		Auth: c.config.Auth,
		Rx:   c.config.BandwidthConfig.MaxRx,
	})
	resp, err := rt.RoundTrip(req.WithContext(ctx))
	if err != nil {
		if ctx.Err() != nil {
			// A canceled RoundTrip can return while the transport is still dialing.
			// Join that dial before tearing down its socket.
			_ = rt.Close()
		} else if conn != nil {
			_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		}
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, coreErrs.ConnectError{Err: err}
	}
	// Only the headers carry auth results. Close the body even on rejection
	// so HTTP/3 can release its request cancellation goroutine.
	_ = resp.Body.Close()
	if resp.StatusCode != protocol.StatusAuthOK {
		_ = resp.Body.Close()
		_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, coreErrs.AuthError{StatusCode: resp.StatusCode}
	}
	// Auth OK
	authResp := protocol.AuthResponseFromHeader(resp.Header)
	var actualTx uint64
	if authResp.RxAuto {
		// Server asks client to use bandwidth detection,
		// ignore local bandwidth config and use the configured congestion controller.
		congestion.UseConfigured(conn, c.config.CongestionConfig.Type, c.config.CongestionConfig.BBRProfile)
	} else {
		// actualTx = min(serverRx, clientTx)
		actualTx = authResp.Rx
		if actualTx == 0 || actualTx > c.config.BandwidthConfig.MaxTx {
			// Server doesn't have a limit, or our clientTx is smaller than serverRx
			actualTx = c.config.BandwidthConfig.MaxTx
		}
		if actualTx > 0 {
			congestion.UseBrutal(conn, actualTx, c.config.BandwidthConfig.DisableLossCompensation)
		} else {
			// We don't know our own bandwidth either, use the configured congestion controller.
			congestion.UseConfigured(conn, c.config.CongestionConfig.Type, c.config.CongestionConfig.BBRProfile)
		}
	}
	c.pktConn = pktConn
	c.tr = tr
	c.conn = conn
	if authResp.UDPEnabled {
		c.udpSM = newUDPSessionManager(&udpIOImpl{Conn: conn})
	}
	// This transport and socket belong to just this connection. An idle
	// timeout or peer close may never be followed by another client call.
	context.AfterFunc(conn.Context(), func() { _ = c.Close() })
	return &HandshakeInfo{
		UDPEnabled:  authResp.UDPEnabled,
		Tx:          actualTx,
		ServerAddr:  c.config.ServerAddr,
		ECHAccepted: conn.ConnectionState().TLS.ECHAccepted,
	}, nil
}

// openStream wraps the stream with QStream, which handles Close() properly
func (c *clientImpl) openStream() (*utils.QStream, error) {
	stream, err := c.conn.OpenStream()
	if err != nil {
		return nil, err
	}
	return &utils.QStream{Stream: stream}, nil
}

func (c *clientImpl) TCP(addr string) (net.Conn, error) {
	if err := c.closedError(); err != nil {
		return nil, err
	}
	stream, err := c.openStream()
	if err != nil {
		return nil, wrapIfConnectionClosed(err)
	}
	conn := &tcpConn{
		Orig:             stream,
		PseudoLocalAddr:  c.conn.LocalAddr(),
		PseudoRemoteAddr: c.conn.RemoteAddr(),
	}
	if c.config.FastOpen {
		conn.response = &fastOpenResponse{}
		conn.hasPendingAddr = true
		conn.pendingAddr = addr
	} else {
		// Send request
		err = protocol.WriteTCPRequest(stream, addr)
		if err != nil {
			_ = stream.Close()
			return nil, c.streamError(err)
		}
		ok, msg, err := protocol.ReadTCPResponse(stream)
		if err != nil {
			_ = stream.Close()
			return nil, c.streamError(err)
		}
		if !ok {
			_ = stream.Close()
			return nil, c.streamError(coreErrs.DialError{Message: msg})
		}
		conn.reqDispatched.Store(true)
	}
	// Detach can win while the request or response is in flight.
	if err := c.closedError(); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return conn, nil
}

// Detach publishes a close reason before transport teardown cancels the context.
func (c *clientImpl) closedError() error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if cause := context.Cause(c.conn.Context()); cause != nil || c.reason != "" {
		return coreErrs.ClosedError{Err: cause}
	}
	return nil
}

// A peer can reject or reset just this stream. Keep other streams and UDP
// sessions alive unless the underlying connection has also shut down.
func (c *clientImpl) streamError(err error) error {
	// QUIC may wake stream readers before canceling its connection context.
	if !errors.Is(err, net.ErrClosed) && c.closedError() == nil {
		return err
	}
	return wrapIfConnectionClosed(err)
}

func (c *clientImpl) UDP() (HyUDPConn, error) {
	if err := c.closedError(); err != nil {
		return nil, err
	}
	if c.udpSM == nil {
		return nil, coreErrs.DialError{Message: "UDP not enabled"}
	}
	return c.udpSM.NewUDP()
}

// stopSessions is also used when detaching a connection before transport I/O.
// Preserve the first reason even when Close races a reconnect.
func (c *clientImpl) stopSessions(reason CloseReason) UDPCloseCounts {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.reason == "" {
		if c.conn.Context().Err() != nil {
			reason = CloseTransport
		}
		c.reason = reason
	}
	if c.udpSM != nil {
		return c.udpSM.shutdown(c.reason)
	}
	return UDPCloseCounts{}
}

func (c *clientImpl) Close() error {
	c.closeOnce.Do(func() {
		c.stopSessions(CloseClient)
		_ = c.conn.CloseWithError(closeErrCodeOK, "")
		_ = c.tr.Close()
		_ = c.pktConn.Close()
	})
	return nil
}

// wrapIfConnectionClosed checks if the error returned by quic-go
// is recoverable (stream limit reached) or permanent.
// Recoverable errors are returned as-is,
// permanent ones are wrapped as ClosedError.
func wrapIfConnectionClosed(err error) error {
	if err == nil {
		return nil
	}
	// quic-go returns *StreamLimitReachedError, which errors.Is
	// does not match against a StreamLimitReachedError{} value.
	var streamLimitErr *quic.StreamLimitReachedError
	if errors.As(err, &streamLimitErr) || errors.Is(err, quic.StreamLimitReachedError{}) {
		return err
	}
	return coreErrs.ClosedError{Err: err}
}

type tcpStream interface {
	io.ReadWriteCloser
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type tcpConn struct {
	Orig             tcpStream
	PseudoLocalAddr  net.Addr
	PseudoRemoteAddr net.Addr

	response       *fastOpenResponse
	writeMu        sync.Mutex
	reqDispatched  atomic.Bool
	closed         bool
	hasPendingAddr bool
	pendingAddr    string
	pendingReq     []byte
	closeOnce      sync.Once
}

// Only the first reader consumes the response. A deadline may interrupt
// any field, so retain the bounded header prefix for a later retry.
type fastOpenResponse struct {
	mu      sync.Mutex
	partial bytes.Buffer
	done    bool
	err     error
}

func (r *fastOpenResponse) read(stream io.Reader) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return r.err
	}
	src := io.TeeReader(stream, &r.partial)
	if r.partial.Len() > 0 {
		src = io.MultiReader(bytes.NewReader(r.partial.Bytes()), src)
	}
	ok, msg, err := protocol.ReadTCPResponse(src)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	if err == nil && !ok {
		err = coreErrs.DialError{Message: msg}
	}
	r.partial = bytes.Buffer{}
	r.done, r.err = true, err
	return err
}

func (c *tcpConn) flushPendingRequest() error {
	if c.reqDispatched.Load() {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.flushPendingRequestLocked()
}

func (c *tcpConn) flushPendingRequestLocked() error {
	if c.reqDispatched.Load() {
		return nil
	}
	if c.closed {
		return net.ErrClosed
	}
	if c.hasPendingAddr {
		addr := c.pendingAddr
		c.hasPendingAddr = false
		c.pendingAddr = ""
		_, unsent, err := protocol.WriteTCPRequestCoalesced(c.Orig, addr, nil)
		if len(unsent) > 0 {
			c.pendingReq = unsent
			return err
		}
		c.reqDispatched.Store(true)
		return err
	}
	if len(c.pendingReq) > 0 {
		req := c.pendingReq
		c.pendingReq = nil
		nw, err := c.Orig.Write(req)
		if nw < 0 {
			nw = 0
		}
		if nw < len(req) {
			c.pendingReq = req[nw:]
			return err
		}
		c.reqDispatched.Store(true)
		return err
	}
	return nil
}

func (c *tcpConn) Read(b []byte) (n int, err error) {
	if c.response != nil {
		if err := c.flushPendingRequest(); err != nil {
			return 0, err
		}
		if err := c.response.read(c.Orig); err != nil {
			return 0, err
		}
	}
	return c.Orig.Read(b)
}

func (c *tcpConn) Write(b []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.hasPendingAddr {
		addr := c.pendingAddr
		c.hasPendingAddr = false
		c.pendingAddr = ""
		n, unsent, err := protocol.WriteTCPRequestCoalesced(c.Orig, addr, b)
		if len(unsent) > 0 {
			c.pendingReq = unsent
			return 0, err
		}
		c.reqDispatched.Store(true)
		return n, err
	}
	if len(c.pendingReq) > 0 {
		reqLen := len(c.pendingReq)
		combined := make([]byte, reqLen+len(b))
		copy(combined, c.pendingReq)
		copy(combined[reqLen:], b)
		c.pendingReq = nil
		nw, err := c.Orig.Write(combined)
		if nw < 0 {
			nw = 0
		}
		if nw < reqLen {
			c.pendingReq = combined[nw:reqLen]
			return 0, err
		}
		c.reqDispatched.Store(true)
		return min(len(b), nw-reqLen), err
	}
	return c.Orig.Write(b)
}

func (c *tcpConn) Close() (err error) {
	c.closeOnce.Do(func() {
		// QUIC Close sends a FIN but cannot interrupt a flow-controlled Write.
		// Only reset the send side when a writer is active or a FastOpen stream
		// closes before dispatching its TCPRequest header.
		if c.writeMu.TryLock() {
			defer c.writeMu.Unlock()
			c.closed = true
			if c.hasPendingAddr || len(c.pendingReq) > 0 {
				c.hasPendingAddr = false
				c.pendingAddr = ""
				c.pendingReq = nil
				c.Orig.CancelRead(0)
				c.Orig.CancelWrite(0)
				return
			}
			err = c.Orig.Close()
			return
		}
		c.Orig.CancelRead(0)
		c.Orig.CancelWrite(0)
	})
	return err
}

func (c *tcpConn) LocalAddr() net.Addr {
	return c.PseudoLocalAddr
}

func (c *tcpConn) RemoteAddr() net.Addr {
	return c.PseudoRemoteAddr
}

func (c *tcpConn) SetDeadline(t time.Time) error {
	return c.Orig.SetDeadline(t)
}

func (c *tcpConn) SetReadDeadline(t time.Time) error {
	return c.Orig.SetReadDeadline(t)
}

func (c *tcpConn) SetWriteDeadline(t time.Time) error {
	return c.Orig.SetWriteDeadline(t)
}

type udpIOImpl struct {
	Conn *quic.Conn

	lastAddr string // Address of the last message received
}

func (io *udpIOImpl) ReceiveMessage() (*protocol.UDPMessage, error) {
	for {
		msg, err := io.Conn.ReceiveDatagram(context.Background())
		if err != nil {
			// Connection error, this will stop the session manager
			return nil, err
		}
		udpMsg, err := protocol.ParseUDPMessageReuseAddr(msg, io.lastAddr)
		if err != nil {
			// Invalid message, this is fine - just wait for the next
			continue
		}
		io.lastAddr = udpMsg.Addr
		return udpMsg, nil
	}
}

func (io *udpIOImpl) SendMessage(buf []byte, msg *protocol.UDPMessage) error {
	msgN := msg.Serialize(buf)
	if msgN < 0 {
		// Message larger than buffer, silent drop
		return nil
	}
	return io.Conn.SendDatagram(buf[:msgN])
}
