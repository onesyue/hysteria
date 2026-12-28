package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/internal/utils"
)

const (
	quicV1TypeInitial   uint8 = 0b00
	quicV1Type0RTT      uint8 = 0b01
	quicV1TypeHandshake uint8 = 0b10
	quicV1TypeRetry     uint8 = 0b11
)

// datagramHasQUICv1LongType walks all coalesced QUIC v1 long-header packets in
// a UDP datagram (e.g. client Flight 3 coalesces [Initial ACK | Handshake Finished]).
func datagramHasQUICv1LongType(b []byte, wantType uint8) bool {
	for len(b) >= 7 && b[0]&0x80 != 0 {
		if binary.BigEndian.Uint32(b[1:5]) != 1 {
			return false
		}
		pktType := (b[0] >> 4) & 0b11
		if pktType == wantType {
			return true
		}
		if pktType == quicV1TypeRetry {
			return false
		}
		dcidLen := int(b[5])
		if len(b) < 7+dcidLen {
			return false
		}
		scidLen := int(b[6+dcidLen])
		if len(b) < 7+dcidLen+scidLen {
			return false
		}
		rest := b[7+dcidLen+scidLen:]
		if pktType == quicV1TypeInitial {
			tokLen, n, err := quicvarint.Parse(rest)
			if err != nil || uint64(len(rest)-n) < tokLen {
				return false
			}
			rest = rest[n+int(tokLen):]
		}
		payloadLen, n, err := quicvarint.Parse(rest)
		if err != nil || uint64(len(rest)-n) < payloadLen {
			return false
		}
		b = rest[n+int(payloadLen):]
	}
	return false
}

type capturedDatagram struct {
	data []byte
	addr net.Addr
}

// zeroRTTTapConn wraps a server net.PacketConn without exposing OOBCapablePacketConn
// so quic.Transport reads through ReadFrom deterministically in tests.
type zeroRTTTapConn struct {
	raw       net.PacketConn
	deliverCh chan capturedDatagram
	readErrCh chan error
	closeOnce sync.Once
	closedCh  chan struct{}

	zeroRTTPackets atomic.Uint32

	// When armReorder is set, holds the next Initial packet until a 0-RTT packet
	// arrives, then delivers the 0-RTT packet ahead of the Initial packet.
	armReorder     atomic.Bool
	reordered      atomic.Bool
	handshakeDelay atomic.Int64 // nanoseconds

	// When gateHandshake is set, client->server Handshake packets are held until
	// releaseHandshake() is called.
	gateHandshake     atomic.Bool
	handshakeHeldCh   chan struct{}
	gateMu            sync.Mutex
	heldHandshakes    []capturedDatagram
	handshakeReleased bool
}

func newZeroRTTTapConn(raw net.PacketConn) *zeroRTTTapConn {
	c := &zeroRTTTapConn{
		raw:             raw,
		deliverCh:       make(chan capturedDatagram, 256),
		readErrCh:       make(chan error, 1),
		closedCh:        make(chan struct{}),
		handshakeHeldCh: make(chan struct{}, 1),
	}
	go c.pump()
	return c
}

func (c *zeroRTTTapConn) enqueue(d capturedDatagram) {
	select {
	case c.deliverCh <- d:
	case <-c.closedCh:
	}
}

func (c *zeroRTTTapConn) pump() {
	var heldInitial *capturedDatagram
	var reorderTimer <-chan time.Time

	buf := make([]byte, 4096)
	type rawRead struct {
		d   capturedDatagram
		err error
	}
	rawCh := make(chan rawRead, 64)
	go func() {
		for {
			n, addr, err := c.raw.ReadFrom(buf)
			if err != nil {
				select {
				case rawCh <- rawRead{err: err}:
				case <-c.closedCh:
				}
				return
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			select {
			case rawCh <- rawRead{d: capturedDatagram{data: cp, addr: addr}}:
			case <-c.closedCh:
				return
			}
		}
	}()

	for {
		select {
		case <-c.closedCh:
			return
		case <-reorderTimer:
			if heldInitial != nil {
				c.enqueue(*heldInitial)
				heldInitial = nil
			}
			reorderTimer = nil
		case item := <-rawCh:
			if item.err != nil {
				if heldInitial != nil {
					c.enqueue(*heldInitial)
					heldInitial = nil
				}
				select {
				case c.readErrCh <- item.err:
				default:
				}
				return
			}
			hasInitial := datagramHasQUICv1LongType(item.d.data, quicV1TypeInitial)
			has0RTT := datagramHasQUICv1LongType(item.d.data, quicV1Type0RTT)
			hasHandshake := datagramHasQUICv1LongType(item.d.data, quicV1TypeHandshake)
			if has0RTT {
				c.zeroRTTPackets.Add(1)
			}
			if hasInitial && !hasHandshake && heldInitial == nil && c.armReorder.CompareAndSwap(true, false) {
				cp := item.d
				heldInitial = &cp
				reorderTimer = time.After(250 * time.Millisecond)
				continue
			}
			if has0RTT && heldInitial != nil {
				// Deliver 0-RTT packet BEFORE Initial packet!
				c.enqueue(item.d)
				c.enqueue(*heldInitial)
				heldInitial = nil
				reorderTimer = nil
				c.reordered.Store(true)
				continue
			}
			if hasHandshake {
				if c.gateHandshake.Load() {
					c.gateMu.Lock()
					if !c.handshakeReleased {
						c.heldHandshakes = append(c.heldHandshakes, item.d)
						c.gateMu.Unlock()
						select {
						case c.handshakeHeldCh <- struct{}{}:
						default:
						}
						continue
					}
					c.gateMu.Unlock()
				}
				if delay := time.Duration(c.handshakeDelay.Load()); delay > 0 {
					pkt := item.d
					time.AfterFunc(delay, func() { c.enqueue(pkt) })
					continue
				}
			}
			c.enqueue(item.d)
		}
	}
}

func (c *zeroRTTTapConn) releaseHandshake() {
	c.gateMu.Lock()
	c.handshakeReleased = true
	held := c.heldHandshakes
	c.heldHandshakes = nil
	c.gateMu.Unlock()
	for _, d := range held {
		c.enqueue(d)
	}
}

func (c *zeroRTTTapConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case d := <-c.deliverCh:
		return copy(p, d.data), d.addr, nil
	case err := <-c.readErrCh:
		return 0, nil, err
	case <-c.closedCh:
		return 0, nil, net.ErrClosed
	}
}

func (c *zeroRTTTapConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.raw.WriteTo(p, addr)
}

func (c *zeroRTTTapConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closedCh)
		err = c.raw.Close()
	})
	return err
}

func (c *zeroRTTTapConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *zeroRTTTapConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *zeroRTTTapConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *zeroRTTTapConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

type notifyingSessionCache struct {
	inner  tls.ClientSessionCache
	stored chan struct{}
}

func newNotifyingSessionCache() *notifyingSessionCache {
	return &notifyingSessionCache{
		inner:  tls.NewLRUClientSessionCache(4),
		stored: make(chan struct{}, 4),
	}
}

func (c *notifyingSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	return c.inner.Get(key)
}

func (c *notifyingSessionCache) Put(key string, cs *tls.ClientSessionState) {
	c.inner.Put(key, cs)
	if cs != nil {
		select {
		case c.stored <- struct{}{}:
		default:
		}
	}
}

type counting0RTTAuth struct {
	calls atomic.Int32
}

func (a *counting0RTTAuth) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	a.calls.Add(1)
	if auth != "valid-0rtt-secret" {
		return false, ""
	}
	return true, "user-0rtt"
}

func TestServer0RTTListenEarly(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	require.NoError(t, err)

	t.Run("early_0rtt_stream_and_reordered_0rtt_before_initial", func(t *testing.T) {
		rawUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		tap := newZeroRTTTapConn(rawUDP)

		srv, err := NewServer(&Config{
			Conn:          tap,
			TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
			Authenticator: &counting0RTTAuth{},
			DisableUDP:    true,
			MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				early := r.TLS != nil && !r.TLS.HandshakeComplete
				w.Header().Set("X-Early-Data", strconv.FormatBool(early))
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "masq-0rtt-ok")
			}),
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })
		go func() { _ = srv.Serve() }()

		cache := newNotifyingSessionCache()
		baseTLS := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			NextProtos:         []string{http3.NextProtoH3},
			ClientSessionCache: cache,
		}
		clientQConf := &quic.Config{
			EnableDatagrams:   true,
			InitialPacketSize: 1200,
		}

		// Connection 1: cold start stores a 0-RTT session ticket.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		cUDP1, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		cTr1 := &quic.Transport{Conn: cUDP1}
		t.Cleanup(func() {
			_ = cTr1.Close()
			_ = cUDP1.Close()
		})
		var conn1 *quic.Conn
		h3Tr1 := &http3.Transport{
			TLSClientConfig: baseTLS,
			QUICConfig:      clientQConf,
			EnableDatagrams: true,
			Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				qc, dialErr := cTr1.DialEarly(ctx, tap.LocalAddr(), tlsCfg, cfg)
				conn1 = qc
				return qc, dialErr
			},
		}
		t.Cleanup(func() { _ = h3Tr1.Close() })

		req1, err := http.NewRequestWithContext(ctx, http3.MethodGet0RTT, "https://localhost/0rtt-probe", nil)
		require.NoError(t, err)
		resp1, err := h3Tr1.RoundTrip(req1)
		require.NoError(t, err)
		body1, err := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		require.NoError(t, err)
		require.Equal(t, "masq-0rtt-ok", string(body1))
		require.Equal(t, "false", resp1.Header.Get("X-Early-Data"))
		require.NotNil(t, conn1)
		require.False(t, conn1.ConnectionState().Used0RTT)

		select {
		case <-cache.stored:
		case <-ctx.Done():
			t.Fatal("timed out waiting for TLS session ticket")
		}
		require.NoError(t, h3Tr1.Close())
		require.Zero(t, tap.zeroRTTPackets.Load())

		// Connection 2: reorder 0-RTT packet ahead of Initial AND delay client
		// Handshake Finished so MasqHandler executes in 0.5-RTT before HandshakeComplete.
		tap.armReorder.Store(true)
		tap.handshakeDelay.Store(int64(60 * time.Millisecond))

		cUDP2, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		cTr2 := &quic.Transport{Conn: cUDP2}
		t.Cleanup(func() {
			_ = cTr2.Close()
			_ = cUDP2.Close()
		})
		var conn2 *quic.Conn
		h3Tr2 := &http3.Transport{
			TLSClientConfig: baseTLS,
			QUICConfig:      clientQConf,
			EnableDatagrams: true,
			Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				qc, dialErr := cTr2.DialEarly(ctx, tap.LocalAddr(), tlsCfg, cfg)
				conn2 = qc
				return qc, dialErr
			},
		}
		t.Cleanup(func() { _ = h3Tr2.Close() })

		req2, err := http.NewRequestWithContext(ctx, http3.MethodGet0RTT, "https://localhost/0rtt-probe", nil)
		require.NoError(t, err)
		resp2, err := h3Tr2.RoundTrip(req2)
		require.NoError(t, err)
		body2, err := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		require.NoError(t, err)
		require.Equal(t, "masq-0rtt-ok", string(body2))
		require.Equal(t, "true", resp2.Header.Get("X-Early-Data"), "ListenEarly must serve 0-RTT request before HandshakeComplete")
		require.True(t, tap.reordered.Load(), "0-RTT packet must have arrived ahead of Initial and been buffered by ListenEarly")
		require.Positive(t, tap.zeroRTTPackets.Load())

		require.NotNil(t, conn2)
		select {
		case <-conn2.HandshakeComplete():
		case <-ctx.Done():
			t.Fatal("second connection handshake did not complete")
		}
		require.True(t, conn2.ConnectionState().Used0RTT)
	})

	t.Run("hy2_0rtt_auth_waits_for_handshake_complete_then_proxies_tcp", func(t *testing.T) {
		echoLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = echoLn.Close() })
		go func() {
			for {
				c, acceptErr := echoLn.Accept()
				if acceptErr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					buf := make([]byte, 64)
					for {
						n, readErr := c.Read(buf)
						if n > 0 {
							if _, writeErr := c.Write(append([]byte("echo:"), buf[:n]...)); writeErr != nil {
								return
							}
						}
						if readErr != nil {
							return
						}
					}
				}(c)
			}
		}()

		rawUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		tap := newZeroRTTTapConn(rawUDP)
		auth := &counting0RTTAuth{}

		srv, err := NewServer(&Config{
			Conn:          tap,
			TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
			Authenticator: auth,
			DisableUDP:    true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })
		go func() { _ = srv.Serve() }()

		cache := newNotifyingSessionCache()
		baseTLS := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			NextProtos:         []string{http3.NextProtoH3},
			ClientSessionCache: cache,
		}
		clientQConf := &quic.Config{
			EnableDatagrams:   true,
			InitialPacketSize: 1200,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Connection 1: establish session and store 0-RTT ticket.
		cUDP1, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		cTr1 := &quic.Transport{Conn: cUDP1}
		t.Cleanup(func() {
			_ = cTr1.Close()
			_ = cUDP1.Close()
		})
		conn1, err := cTr1.DialEarly(ctx, tap.LocalAddr(), baseTLS, clientQConf)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn1.CloseWithError(0, "") })
		h3Client1 := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn1)
		authReq1, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
		require.NoError(t, err)
		protocol.AuthRequestToHeader(authReq1.Header, protocol.AuthRequest{Auth: "valid-0rtt-secret"})
		authResp1, err := h3Client1.RoundTrip(authReq1)
		require.NoError(t, err)
		_ = authResp1.Body.Close()
		require.Equal(t, protocol.StatusAuthOK, authResp1.StatusCode)
		require.Equal(t, int32(1), auth.calls.Load())

		select {
		case <-cache.stored:
		case <-ctx.Done():
			t.Fatal("timed out waiting for session ticket on connection 1")
		}
		require.NoError(t, conn1.CloseWithError(0, ""))

		// Connection 2: hold client Handshake (Finished) while sending POST /auth in 0-RTT.
		tap.gateHandshake.Store(true)
		t.Cleanup(tap.releaseHandshake)

		cUDP2, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		cTr2 := &quic.Transport{Conn: cUDP2}
		t.Cleanup(func() {
			_ = cTr2.Close()
			_ = cUDP2.Close()
		})
		conn2, err := cTr2.DialEarly(ctx, tap.LocalAddr(), baseTLS, clientQConf)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn2.CloseWithError(0, "") })

		h3Client2 := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn2)
		reqStream, err := h3Client2.OpenRequestStream(ctx)
		require.NoError(t, err)
		authReq2, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
		require.NoError(t, err)
		protocol.AuthRequestToHeader(authReq2.Header, protocol.AuthRequest{Auth: "valid-0rtt-secret"})
		require.NoError(t, reqStream.SendRequestHeader(authReq2))
		require.NoError(t, reqStream.Close())

		// Wait until client's TLS Finished packet is held at the server gate.
		select {
		case <-tap.handshakeHeldCh:
		case <-ctx.Done():
			t.Fatal("client Handshake Finished packet did not reach gate")
		}
		require.Positive(t, tap.zeroRTTPackets.Load(), "POST /auth and H3 control stream must be transmitted in 0-RTT")

		// Give ServeHTTP a brief window to confirm it stays blocked on HandshakeComplete
		// rather than authenticating an unverified/replayed 0-RTT POST /auth flight.
		time.Sleep(30 * time.Millisecond)
		require.Equal(t, int32(1), auth.calls.Load(), "Authenticate must not run before HandshakeComplete on 0-RTT POST /auth")

		// Release TLS Finished: POST /auth completes immediately with 233 StatusAuthOK.
		tap.releaseHandshake()
		authResp2, err := reqStream.ReadResponse()
		require.NoError(t, err)
		_ = authResp2.Body.Close()
		require.Equal(t, protocol.StatusAuthOK, authResp2.StatusCode)
		require.Equal(t, int32(2), auth.calls.Load())
		require.True(t, conn2.ConnectionState().Used0RTT)

		// Verify end-to-end Hysteria2 TCP stream proxying over the 0-RTT connection.
		rawProxyStream, err := conn2.OpenStreamSync(ctx)
		require.NoError(t, err)
		proxyStream := &utils.QStream{Stream: rawProxyStream}
		t.Cleanup(func() { _ = proxyStream.Close() })

		require.NoError(t, protocol.WriteTCPRequest(proxyStream, echoLn.Addr().String()))
		ok, msg, err := protocol.ReadTCPResponse(proxyStream)
		require.NoError(t, err)
		require.True(t, ok, "TCP proxy response rejected: %s", msg)

		const payload = "hello-0rtt-hy2-stream"
		_, err = proxyStream.Write([]byte(payload))
		require.NoError(t, err)

		wantReply := "echo:" + payload
		reply := make([]byte, len(wantReply))
		_ = proxyStream.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err = io.ReadFull(proxyStream, reply)
		require.NoError(t, err)
		require.Equal(t, wantReply, string(reply))
	})

	t.Run("masq_0rtt_rfc8470_safe_methods_immediate_while_unsafe_waits_or_rejects_replay", func(t *testing.T) {
		rawUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		tap := newZeroRTTTapConn(rawUDP)

		var safeCalls, unsafeCalls atomic.Int32
		srv, err := NewServer(&Config{
			Conn:          tap,
			TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
			Authenticator: &counting0RTTAuth{},
			DisableUDP:    true,
			MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				early := r.TLS != nil && !r.TLS.HandshakeComplete
				if r.Method == http.MethodGet || r.Method == http.MethodHead {
					safeCalls.Add(1)
				} else {
					unsafeCalls.Add(1)
				}
				w.Header().Set("X-Early-Data", strconv.FormatBool(early))
				w.Header().Set("X-Masq-Method", r.Method)
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, "masq-method-ok")
				}
			}),
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })
		go func() { _ = srv.Serve() }()

		cache := newNotifyingSessionCache()
		baseTLS := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			NextProtos:         []string{http3.NextProtoH3},
			ClientSessionCache: cache,
		}
		clientQConf := &quic.Config{
			EnableDatagrams:   true,
			InitialPacketSize: 1200,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// 1. Warm 0-RTT session ticket.
		cUDP1, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		cTr1 := &quic.Transport{Conn: cUDP1}
		t.Cleanup(func() {
			_ = cTr1.Close()
			_ = cUDP1.Close()
		})
		conn1, err := cTr1.DialEarly(ctx, tap.LocalAddr(), baseTLS, clientQConf)
		require.NoError(t, err)
		h3Client1 := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn1)
		warmReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/warm", nil)
		require.NoError(t, err)
		warmResp, err := h3Client1.RoundTrip(warmReq)
		require.NoError(t, err)
		_ = warmResp.Body.Close()
		select {
		case <-cache.stored:
		case <-ctx.Done():
			t.Fatal("timed out waiting for session ticket")
		}
		require.NoError(t, conn1.CloseWithError(0, ""))
		safeCalls.Store(0)
		unsafeCalls.Store(0)

		// 2. Connection 2 (aborted before TLS Finished — simulates replayed 0-RTT flight):
		// safe HEAD is served immediately in 0.5-RTT, while 0-RTT POST never reaches MasqHandler!
		tap.gateHandshake.Store(true)

		cUDP2, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		cTr2 := &quic.Transport{Conn: cUDP2}
		t.Cleanup(func() {
			_ = cTr2.Close()
			_ = cUDP2.Close()
		})
		conn2, err := cTr2.DialEarly(ctx, tap.LocalAddr(), baseTLS, clientQConf)
		require.NoError(t, err)
		h3Client2 := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn2)

		// 0-RTT HEAD must succeed immediately while Handshake Finished is gated!
		headStream, err := h3Client2.OpenRequestStream(ctx)
		require.NoError(t, err)
		headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://localhost/safe-head", nil)
		require.NoError(t, err)
		require.NoError(t, headStream.SendRequestHeader(headReq))
		require.NoError(t, headStream.Close())
		headResp, err := headStream.ReadResponse()
		require.NoError(t, err)
		_ = headResp.Body.Close()
		require.Equal(t, http.StatusOK, headResp.StatusCode)
		require.Equal(t, "true", headResp.Header.Get("X-Early-Data"), "0-RTT HEAD must execute immediately before HandshakeComplete")
		require.Equal(t, int32(1), safeCalls.Load())

		// 0-RTT POST on the same gated connection must NOT reach MasqHandler before HandshakeComplete.
		postReplayStream, err := h3Client2.OpenRequestStream(ctx)
		require.NoError(t, err)
		postReplayReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost/api/mutate", nil)
		require.NoError(t, err)
		require.NoError(t, postReplayStream.SendRequestHeader(postReplayReq))
		require.NoError(t, postReplayStream.Close())

		select {
		case <-tap.handshakeHeldCh:
		case <-ctx.Done():
			t.Fatal("client Handshake Finished did not reach gate")
		}
		time.Sleep(35 * time.Millisecond)
		require.Zero(t, unsafeCalls.Load(), "0-RTT POST must never reach MasqHandler before HandshakeComplete")

		// Abort connection without ever delivering client TLS Finished (exact replay scenario):
		// MasqHandler must still record 0 unsafe calls!
		require.NoError(t, conn2.CloseWithError(0, "abort-replay"))
		time.Sleep(25 * time.Millisecond)
		require.Zero(t, unsafeCalls.Load(), "aborted/replayed 0-RTT POST must never execute on MasqHandler")

		// Reset tap gate for Connection 3.
		tap.gateMu.Lock()
		tap.heldHandshakes = nil
		tap.handshakeReleased = false
		tap.gateMu.Unlock()
		for len(tap.handshakeHeldCh) > 0 {
			<-tap.handshakeHeldCh
		}

		// 3. Connection 3: legitimate 0-RTT POST waits for HandshakeComplete, then succeeds once with HandshakeComplete=true!
		cUDP3, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		cTr3 := &quic.Transport{Conn: cUDP3}
		t.Cleanup(func() {
			_ = cTr3.Close()
			_ = cUDP3.Close()
		})
		conn3, err := cTr3.DialEarly(ctx, tap.LocalAddr(), baseTLS, clientQConf)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn3.CloseWithError(0, "") })
		h3Client3 := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn3)

		postStream, err := h3Client3.OpenRequestStream(ctx)
		require.NoError(t, err)
		postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost/api/mutate", nil)
		require.NoError(t, err)
		require.NoError(t, postStream.SendRequestHeader(postReq))
		require.NoError(t, postStream.Close())

		select {
		case <-tap.handshakeHeldCh:
		case <-ctx.Done():
			t.Fatal("connection 3 Handshake Finished did not reach gate")
		}
		time.Sleep(30 * time.Millisecond)
		require.Zero(t, unsafeCalls.Load(), "0-RTT POST must wait for HandshakeComplete")

		tap.releaseHandshake()
		postResp, err := postStream.ReadResponse()
		require.NoError(t, err)
		postBody, err := io.ReadAll(postResp.Body)
		_ = postResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, postResp.StatusCode)
		require.Equal(t, "masq-method-ok", string(postBody))
		require.Equal(t, "false", postResp.Header.Get("X-Early-Data"), "MasqHandler must observe HandshakeComplete=true after wait")
		require.Equal(t, int32(1), unsafeCalls.Load())
	})

	t.Run("masq_early_tls_without_quic_conn_returns_425_for_unsafe_methods", func(t *testing.T) {
		var backendCalls atomic.Int32
		h := &h3sHandler{
			config: &Config{
				MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					backendCalls.Add(1)
					w.WriteHeader(http.StatusOK)
				}),
			},
		}

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
			rec := &statusRecorder{header: make(http.Header)}
			req, reqErr := http.NewRequest(method, "https://localhost/unsafe", nil)
			require.NoError(t, reqErr)
			req.TLS = &tls.ConnectionState{HandshakeComplete: false}
			h.masqHandler(rec, req)
			require.Equal(t, http.StatusTooEarly, rec.code, "method %s in early TLS without live QUIC wait must fail closed with 425", method)
		}
		require.Zero(t, backendCalls.Load())

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			rec := &statusRecorder{header: make(http.Header)}
			req, reqErr := http.NewRequest(method, "https://localhost/safe", nil)
			require.NoError(t, reqErr)
			req.TLS = &tls.ConnectionState{HandshakeComplete: false}
			h.masqHandler(rec, req)
			require.Equal(t, http.StatusOK, rec.code, "safe method %s must pass through in 0-RTT", method)
		}
		require.Equal(t, int32(2), backendCalls.Load())
	})
}

type statusRecorder struct {
	header http.Header
	code   int
}

func (r *statusRecorder) Header() http.Header         { return r.header }
func (r *statusRecorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *statusRecorder) WriteHeader(statusCode int)  { r.code = statusCode }
