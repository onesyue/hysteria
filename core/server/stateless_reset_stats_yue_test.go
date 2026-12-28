package server

import (
	"context"
	"crypto/tls"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/internal/utils"
)

func TestServerStatelessResetPeerFilter(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	require.NoError(t, err)

	serverUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)

	trustedUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = trustedUDP.Close() })

	untrustedUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = untrustedUDP.Close() })

	trustedAddr := trustedUDP.LocalAddr().(*net.UDPAddr)
	srk := quic.StatelessResetKey{
		0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
		0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
	}

	srv, err := NewServer(&Config{
		Conn:              serverUDP,
		TLSConfig:         TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator:     &counting0RTTAuth{},
		StatelessResetKey: &srk,
		StatelessResetPeerFilter: func(addr net.Addr) bool {
			u, ok := addr.(*net.UDPAddr)
			return ok && u.IP.Equal(trustedAddr.IP) && u.Port == trustedAddr.Port
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve() }()

	// Untrusted active prober sends 50-byte short-header packets across 0x40..0x7F:
	// must elicit 0 stateless reset replies.
	rng := rand.New(rand.NewPCG(20261228, 99))
	for firstByte := byte(0x40); firstByte <= 0x7f; firstByte++ {
		probe := make([]byte, 50)
		probe[0] = firstByte
		for i := 1; i < len(probe); i++ {
			probe[i] = byte(rng.UintN(256))
		}
		_, err := untrustedUDP.WriteTo(probe, serverUDP.LocalAddr())
		require.NoError(t, err)
	}

	_ = untrustedUDP.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	_, _, err = untrustedUDP.ReadFrom(make([]byte, 128))
	require.Error(t, err, "untrusted prober must not receive any stateless reset packet")

	// Trusted peer sends a 50-byte short-header packet for an unknown CID:
	// must receive the 42-byte RFC 9000 stateless reset reply.
	trustedProbe := make([]byte, 50)
	trustedProbe[0] = 0x43
	for i := 1; i < len(trustedProbe); i++ {
		trustedProbe[i] = byte(i)
	}
	_, err = trustedUDP.WriteTo(trustedProbe, serverUDP.LocalAddr())
	require.NoError(t, err)

	_ = trustedUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 128)
	n, from, err := trustedUDP.ReadFrom(reply)
	require.NoError(t, err)
	require.Equal(t, serverUDP.LocalAddr().String(), from.String())
	require.Equal(t, 42, n)
	require.Equal(t, byte(0x40), reply[0]&0xc0)
}

func TestServerActiveConnectionStats(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	require.NoError(t, err)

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
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	serverUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)

	srv, err := NewServer(&Config{
		Conn:          serverUDP,
		TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator: &counting0RTTAuth{},
		DisableUDP:    true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve() }()

	require.Empty(t, srv.ActiveConnectionStats())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clientUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	clientTr := &quic.Transport{Conn: clientUDP}
	t.Cleanup(func() {
		_ = clientTr.Close()
		_ = clientUDP.Close()
	})

	conn, err := clientTr.DialEarly(ctx, serverUDP.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "localhost",
		NextProtos:         []string{http3.NextProtoH3},
	}, &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: 1200,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })

	h3Client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	authReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
	require.NoError(t, err)
	protocol.AuthRequestToHeader(authReq.Header, protocol.AuthRequest{Auth: "valid-0rtt-secret"})
	authResp, err := h3Client.RoundTrip(authReq)
	require.NoError(t, err)
	_ = authResp.Body.Close()
	require.Equal(t, protocol.StatusAuthOK, authResp.StatusCode)

	rawStream, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)
	proxyStream := &utils.QStream{Stream: rawStream}
	t.Cleanup(func() { _ = proxyStream.Close() })

	require.NoError(t, protocol.WriteTCPRequest(proxyStream, echoLn.Addr().String()))
	ok, msg, err := protocol.ReadTCPResponse(proxyStream)
	require.NoError(t, err)
	require.True(t, ok, "TCP proxy response rejected: %s", msg)

	const payload = "active-connection-stats-probe-payload"
	_, err = proxyStream.Write([]byte(payload))
	require.NoError(t, err)
	echoed := make([]byte, len(payload))
	_ = proxyStream.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = io.ReadFull(proxyStream, echoed)
	require.NoError(t, err)
	require.Equal(t, payload, string(echoed))

	stats := srv.ActiveConnectionStats()
	require.Len(t, stats, 1)
	require.Positive(t, stats[0].PacketsSent)
	require.Positive(t, stats[0].PacketsReceived)
	require.Positive(t, stats[0].BytesSent)
	require.Positive(t, stats[0].BytesReceived)
	require.Positive(t, stats[0].CongestionWindow)
	require.Greater(t, stats[0].LatestRTT, time.Duration(0))

	// Exercise concurrent stats sampling alongside active connection close under -race.
	stopSampling := make(chan struct{})
	var sampleWG sync.WaitGroup
	for range 4 {
		sampleWG.Go(func() {
			for {
				select {
				case <-stopSampling:
					return
				default:
					_ = srv.ActiveConnectionStats()
				}
			}
		})
	}

	require.NoError(t, conn.CloseWithError(0, ""))
	require.Eventually(t, func() bool {
		return len(srv.ActiveConnectionStats()) == 0
	}, 2*time.Second, 10*time.Millisecond)

	close(stopSampling)
	sampleWG.Wait()

	require.NoError(t, srv.Close())
	require.Empty(t, srv.ActiveConnectionStats())
}
