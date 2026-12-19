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
	"sync"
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
	if err := config.verifyAndFill(); err != nil {
		return nil, nil, err
	}
	c := &clientImpl{
		config: config,
	}
	info, err := c.connect()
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
	lifecycle *sessionLifecycle
	closeOnce sync.Once
}

func (c *clientImpl) connect() (*HandshakeInfo, error) {
	pktConn, err := c.config.ConnFactory.New(c.config.ServerAddr)
	if err != nil {
		if l := c.config.Lifecycle; l != nil {
			l.mu.Lock()
			l.snapshot.SocketFailures++
			l.mu.Unlock()
		}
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
	resp, err := rt.RoundTrip(req)
	if err != nil {
		if l := c.config.Lifecycle; l != nil {
			l.mu.Lock()
			l.snapshot.HandshakeFailures++
			l.mu.Unlock()
		}
		if conn != nil {
			_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		}
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, coreErrs.ConnectError{Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != protocol.StatusAuthOK {
		if l := c.config.Lifecycle; l != nil {
			l.mu.Lock()
			l.snapshot.AuthRejections++
			l.mu.Unlock()
		}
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
	c.lifecycle = c.config.Lifecycle.start(conn.Context())
	if authResp.UDPEnabled {
		c.udpSM = newUDPSessionManager(&udpIOImpl{Conn: conn}, c.lifecycle)
	}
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
	stream, err := c.openStream()
	if err != nil {
		return nil, wrapIfConnectionClosed(err)
	}
	// Send request
	err = protocol.WriteTCPRequest(stream, addr)
	if err != nil {
		_ = stream.Close()
		return nil, wrapIfConnectionClosed(err)
	}
	// Fast open defers the response to the first Read.
	if !c.config.FastOpen {
		if err := readTCPResponse(stream); err != nil {
			_ = stream.Close()
			return nil, wrapIfConnectionClosed(err)
		}
	}
	c.lifecycle.add(1, 0)
	return &tcpConn{
		Orig:             stream,
		PseudoLocalAddr:  c.conn.LocalAddr(),
		PseudoRemoteAddr: c.conn.RemoteAddr(),
		Established:      !c.config.FastOpen,
		lifecycle:        c.lifecycle,
	}, nil
}

func (c *clientImpl) UDP() (HyUDPConn, error) {
	if c.udpSM == nil {
		return nil, coreErrs.DialError{Message: "UDP not enabled"}
	}
	return c.udpSM.NewUDP()
}

func (c *clientImpl) Close() error {
	c.closeOnce.Do(func() {
		_ = c.conn.CloseWithError(closeErrCodeOK, "")
		if c.udpSM != nil {
			c.udpSM.closeCleanup()
		}
		c.lifecycle.close(context.Cause(c.conn.Context()))
		_ = c.tr.Close()
		_ = c.pktConn.Close()
	})
	return nil
}

func readTCPResponse(r io.Reader) error {
	ok, msg, err := protocol.ReadTCPResponse(r)
	if err != nil {
		return err
	}
	if !ok {
		return coreErrs.DialError{Message: msg}
	}
	return nil
}

// QUIC connection errors wrap net.ErrClosed. A stream reset, EOF, or a bad
// response on one stream must not evict an otherwise healthy connection.
func wrapIfConnectionClosed(err error) error {
	if errors.Is(err, net.ErrClosed) {
		return coreErrs.ClosedError{Err: err}
	}
	return err
}

type tcpStream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type tcpConn struct {
	Orig             tcpStream
	PseudoLocalAddr  net.Addr
	PseudoRemoteAddr net.Addr
	Established      bool
	responseMu       sync.Mutex
	responseErr      error
	responsePrefix   []byte
	writeMu          sync.Mutex
	deadlineMu       sync.Mutex
	closed           bool
	closeErr         error
	lifecycle        *sessionLifecycle
}

func (c *tcpConn) Read(b []byte) (n int, err error) {
	c.responseMu.Lock()
	if !c.Established && c.responseErr == nil {
		// A deadline can interrupt any field. Replay the consumed prefix on
		// retry so a length or message byte cannot become the status byte.
		// ReadTCPResponse bounds the message and padding lengths.
		var r io.Reader = c.Orig
		if len(c.responsePrefix) != 0 {
			r = io.MultiReader(bytes.NewReader(c.responsePrefix), r)
		}
		var consumed bytes.Buffer
		err = readTCPResponse(io.TeeReader(r, &consumed))
		c.responsePrefix = nil
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			c.responsePrefix = consumed.Bytes()
			c.responseMu.Unlock()
			return 0, err
		}
		c.responseErr = err
		c.Established = err == nil
		if err != nil {
			_ = c.Close()
		}
	}
	err = c.responseErr
	c.responseMu.Unlock()
	if err != nil {
		return 0, err
	}
	return c.Orig.Read(b)
}

func (c *tcpConn) Write(b []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.Orig.Write(b)
}

func (c *tcpConn) Close() error {
	// A concurrent deadline reset must not undo the write interruption.
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	// quic.Stream.Close may not run concurrently with Write. Interrupt a
	// blocked writer before waiting for exclusive access to the send side.
	if !c.writeMu.TryLock() {
		_ = c.Orig.SetWriteDeadline(time.Now())
		c.writeMu.Lock()
	}
	defer c.writeMu.Unlock()
	if !c.closed {
		c.closed = true
		c.closeErr = c.Orig.Close()
		c.lifecycle.add(-1, 0)
	}
	return c.closeErr
}

func (c *tcpConn) LocalAddr() net.Addr {
	return c.PseudoLocalAddr
}

func (c *tcpConn) RemoteAddr() net.Addr {
	return c.PseudoRemoteAddr
}

func (c *tcpConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.Orig.SetDeadline(t)
}

func (c *tcpConn) SetReadDeadline(t time.Time) error {
	return c.Orig.SetReadDeadline(t)
}

func (c *tcpConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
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
