package udphop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/client"
	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"
)

// hopRedirector models Linux nftables `udp dport <range> redirect to :<serverPort>`
// on loopback: each hop port forwards incoming client packets to the server's
// single listening socket while preserving per-client-port return paths (and
// optional one-way delay or first-packet-per-5-tuple drop).
type hopRedirector struct {
	serverAddr  *net.UDPAddr
	hopConns    []*net.UDPConn
	hopPorts    []uint16
	oneWayDelay time.Duration
	dropFirst   atomic.Bool

	mu           sync.Mutex
	closed       bool
	seenClient   map[string]int // "clientAddr->hopPort" -> packets seen
	returnRoutes map[string]*hopRoute
	wg           sync.WaitGroup
}

type hopRoute struct {
	hopConn    *net.UDPConn
	clientAddr *net.UDPAddr
	relayConn  *net.UDPConn // dedicated loopback socket representing clientAddr to server
}

func newHopRedirector(t *testing.T, serverAddr *net.UDPAddr, numPorts int, oneWayDelay time.Duration) *hopRedirector {
	t.Helper()
	r := &hopRedirector{
		serverAddr:   serverAddr,
		oneWayDelay:  oneWayDelay,
		seenClient:   make(map[string]int),
		returnRoutes: make(map[string]*hopRoute),
	}
	for range numPorts {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		r.hopConns = append(r.hopConns, pc)
		r.hopPorts = append(r.hopPorts, uint16(pc.LocalAddr().(*net.UDPAddr).Port))
	}
	for i, hc := range r.hopConns {
		hopPort := r.hopPorts[i]
		r.wg.Add(1)
		go func(conn *net.UDPConn, port uint16) {
			defer r.wg.Done()
			buf := make([]byte, 4096)
			for {
				n, clientAddr, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				pkt := append([]byte(nil), buf[:n]...)
				r.forwardClientToServer(conn, port, clientAddr, pkt)
			}
		}(hc, hopPort)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func (r *hopRedirector) forwardClientToServer(hopConn *net.UDPConn, _ uint16, clientAddr *net.UDPAddr, pkt []byte) {
	tupleKey := clientAddr.String() + "->" + hopConn.LocalAddr().String()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.seenClient[tupleKey]++
	count := r.seenClient[tupleKey]
	if r.dropFirst.Load() && count == 1 {
		r.mu.Unlock()
		return
	}
	route := r.returnRoutes[tupleKey]
	if route == nil {
		// One loopback socket per (clientPort, hopPort) gives the server a distinct
		// remote UDP port per client hop — matching NAT/nftables redirect semantics
		// where the server sees the client's new source port and replies back through
		// the matching conntrack reverse-NAT mapping.
		relayConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			r.mu.Unlock()
			return
		}
		route = &hopRoute{
			hopConn:    hopConn,
			clientAddr: clientAddr,
			relayConn:  relayConn,
		}
		r.returnRoutes[tupleKey] = route
		r.wg.Add(1)
		go r.forwardServerToClient(route)
	}
	r.mu.Unlock()

	send := func() {
		_, _ = route.relayConn.WriteToUDP(pkt, r.serverAddr)
	}
	if r.oneWayDelay > 0 {
		time.AfterFunc(r.oneWayDelay, send)
	} else {
		send()
	}
}

func (r *hopRedirector) forwardServerToClient(route *hopRoute) {
	defer r.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, _, err := route.relayConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		send := func() {
			_, _ = route.hopConn.WriteToUDP(pkt, route.clientAddr)
		}
		if r.oneWayDelay > 0 {
			time.AfterFunc(r.oneWayDelay, send)
		} else {
			send()
		}
	}
}

// dropClientPort closes all return routes associated with clientAddr,
// simulating a NAT/relay that immediately tears down the pre-hop mapping.
func (r *hopRedirector) dropClientPort(clientAddr string) {
	r.mu.Lock()
	var toClose []*hopRoute
	for key, rt := range r.returnRoutes {
		if rt.clientAddr.String() == clientAddr {
			toClose = append(toClose, rt)
			delete(r.returnRoutes, key)
		}
	}
	r.mu.Unlock()
	for _, rt := range toClose {
		_ = rt.relayConn.Close()
	}
}

func (r *hopRedirector) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	routes := make([]*hopRoute, 0, len(r.returnRoutes))
	for _, rt := range r.returnRoutes {
		routes = append(routes, rt)
	}
	r.mu.Unlock()
	for _, hc := range r.hopConns {
		_ = hc.Close()
	}
	for _, rt := range routes {
		_ = rt.relayConn.Close()
	}
	r.wg.Wait()
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

type testStaticAuth struct{}

func (testStaticAuth) Authenticate(net.Addr, string, uint64) (bool, string) {
	return true, "probe-user"
}

type testOutbound struct {
	tcpFn func(reqAddr string) (net.Conn, error)
	udpFn func(reqAddr string) (server.UDPConn, error)
}

func (o *testOutbound) TCP(_ *server.RequestInfo, reqAddr string) (net.Conn, error) {
	if o.tcpFn != nil {
		return o.tcpFn(reqAddr)
	}
	return net.DialTimeout("tcp4", reqAddr, 2*time.Second)
}

func (o *testOutbound) UDP(_ *server.RequestInfo, reqAddr string) (server.UDPConn, error) {
	if o.udpFn != nil {
		return o.udpFn(reqAddr)
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return &loopUDPConn{c}, nil
}

func (o *testOutbound) CheckUDP(_ *server.RequestInfo, _ string) error { return nil }

type loopUDPConn struct{ *net.UDPConn }

func (c *loopUDPConn) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := c.UDPConn.ReadFrom(b)
	if addr != nil {
		return n, addr.String(), err
	}
	return n, "", err
}

func (c *loopUDPConn) WriteTo(b []byte, addr string) (int, error) {
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return 0, err
	}
	return c.UDPConn.WriteTo(b, ua)
}

type countingEventLogger struct {
	udpNewCount atomic.Int32
	tcpReqCount atomic.Int32
	tcpErrCount atomic.Int32
}

func (l *countingEventLogger) Connect(net.Addr, string, uint64)            {}
func (l *countingEventLogger) Disconnect(net.Addr, string, error)          {}
func (l *countingEventLogger) TCPRequest(net.Addr, string, string)         { l.tcpReqCount.Add(1) }
func (l *countingEventLogger) TCPError(net.Addr, string, string, error)    { l.tcpErrCount.Add(1) }
func (l *countingEventLogger) UDPRequest(net.Addr, string, uint32, string) { l.udpNewCount.Add(1) }
func (l *countingEventLogger) UDPError(net.Addr, string, uint32, error)    {}

type fixedFactory struct {
	conn net.PacketConn
}

func (f fixedFactory) New(net.Addr) (net.PacketConn, error) { return f.conn, nil }

// TestPostHopFirstRequestLatencyAndUDPSessionContinuity exercises the HY2
// udphop + gecko + FastOpen + DisablePathManager path on loopback and verifies:
//  1. Pre-hop, post-hop-1, between-hop, and post-hop-2 first-request latency
//     with zero network loss (client udphop + server quic-go do NOT drop or
//     stall the first post-hop packet, even with a dead pre-hop NAT mapping).
//  2. In-flight reply continuity across a hop (prevConn delivers responses
//     emitted to the pre-hop client port while currentConn is already swapped).
//  3. Server UDP session continuity across hops (same SessionID, no new session
//     or first-datagram loss when the client's source port changes).
//  4. Simulated first-packet drop on a fresh post-hop 5-tuple with ~40ms RTT
//     (measuring QUIC PTO recovery time vs probe timeouts).
//  5. Server outbound dial failure under FastOpen: client receives
//     `dial error: Failed to connect`, proving the post-hop QUIC round-trip
//     itself succeeded before outbound dialing failed.
func TestPostHopFirstRequestLatencyAndUDPSessionContinuity(t *testing.T) {
	const obfsPSK = "evo030-loopback-gecko-psk"

	// Local TCP echo target (simulates trace endpoint).
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(buf[:n])
			}(c)
		}
	}()

	// Local UDP echo target (verifies server UDP session continuity across hops).
	udpTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], addr)
		}
	}()

	runRoundTrip := func(t *testing.T, c client.Client, addr string) time.Duration {
		t.Helper()
		start := time.Now()
		conn, err := c.TCP(addr)
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		req := []byte("GET /cdn-cgi/trace HTTP/1.1\r\n")
		_, err = conn.Write(req)
		require.NoError(t, err)
		got := make([]byte, len(req))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.Equal(t, req, got)
		return time.Since(start)
	}

	t.Run("zero-loss loopback post-hop latency, prevConn in-flight reply, dead old path, and UDP continuity", func(t *testing.T) {
		rawSrvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		srvAddr := rawSrvConn.LocalAddr().(*net.UDPAddr)
		srvConn, err := obfs.WrapPacketConnGecko(rawSrvConn, obfs.GeckoOptions{Password: []byte(obfsPSK)})
		require.NoError(t, err)

		events := &countingEventLogger{}
		var failOutbound atomic.Bool
		var holdOutbound atomic.Bool
		outboundEntered := make(chan struct{}, 1)
		releaseOutbound := make(chan struct{})
		srv, err := server.NewServer(&server.Config{
			TLSConfig:             server.TLSConfig{Certificates: []tls.Certificate{generateSelfSignedCert(t)}},
			Conn:                  srvConn,
			Authenticator:         testStaticAuth{},
			EventLogger:           events,
			IgnoreClientBandwidth: true,
			Outbound: &testOutbound{
				tcpFn: func(reqAddr string) (net.Conn, error) {
					if holdOutbound.CompareAndSwap(true, false) {
						outboundEntered <- struct{}{}
						<-releaseOutbound
					}
					if failOutbound.Load() {
						return nil, errors.New("simulated outbound dial timeout")
					}
					return net.DialTimeout("tcp4", reqAddr, 2*time.Second)
				},
			},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })
		go func() { _ = srv.Serve() }()

		redir := newHopRedirector(t, srvAddr, 4, 0)
		hopAddr := &UDPHopAddr{
			IP:      net.IPv4(127, 0, 0, 1),
			Ports:   redir.hopPorts,
			PortStr: "loopback-hop",
		}
		// Large automatic interval so the test triggers hops deterministically.
		hopPC, err := NewUDPHopPacketConn(hopAddr, HopIntervalConfig{Min: time.Hour, Max: time.Hour}, func() (net.PacketConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		})
		require.NoError(t, err)
		rawHop := hopPC.(*udpHopPacketConn)
		clientObfs, err := obfs.WrapPacketConnGecko(hopPC, obfs.GeckoOptions{Password: []byte(obfsPSK)})
		require.NoError(t, err)

		cli, _, err := client.NewClient(&client.Config{
			ConnFactory: fixedFactory{conn: clientObfs},
			ServerAddr:  hopAddr,
			Auth:        "test-auth",
			FastOpen:    true,
			TLSConfig:   client.TLSConfig{InsecureSkipVerify: true, ServerName: "localhost"},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = cli.Close() })

		// 1. Pre-hop TCP + UDP baseline.
		preHopDur := runRoundTrip(t, cli, tcpLn.Addr().String())
		hyUDP, err := cli.UDP()
		require.NoError(t, err)
		defer hyUDP.Close()
		require.NoError(t, hyUDP.Send([]byte("udp-pre-hop"), udpTarget.LocalAddr().String()))
		gotUDP, _, err := hyUDP.Receive()
		require.NoError(t, err)
		require.Equal(t, "udp-pre-hop", string(gotUDP))
		require.Equal(t, int32(1), events.udpNewCount.Load())

		// 2. In-flight reply across a hop: send request BEFORE hop, trigger hop
		// while the server is still dialing, then let server reply to old port.
		// prevConn must deliver the reply with zero loss.
		holdOutbound.Store(true)
		inFlightDone := make(chan time.Duration, 1)
		go func() {
			inFlightDone <- runRoundTrip(t, cli, tcpLn.Addr().String())
		}()
		select {
		case <-outboundEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("in-flight request did not reach server outbound")
		}
		prevLocal := rawHop.LocalAddr().String()
		rawHop.hop(30 * time.Second)
		require.NotEqual(t, prevLocal, rawHop.LocalAddr().String())
		close(releaseOutbound)
		select {
		case dur := <-inFlightDone:
			require.Less(t, dur, 2*time.Second)
		case <-time.After(3 * time.Second):
			t.Fatal("in-flight reply lost across hop despite prevConn")
		}

		// 3. First request immediately after Hop #1 + UDP session continuity.
		postHop1Dur := runRoundTrip(t, cli, tcpLn.Addr().String())
		require.NoError(t, hyUDP.Send([]byte("udp-post-hop-1"), udpTarget.LocalAddr().String()))
		gotUDP, _, err = hyUDP.Receive()
		require.NoError(t, err)
		require.Equal(t, "udp-post-hop-1", string(gotUDP))
		// Server UDP session must NOT be recreated on source-port change.
		require.Equal(t, int32(1), events.udpNewCount.Load())

		// 4. Between-hop request (same socket).
		betweenHopDur := runRoundTrip(t, cli, tcpLn.Addr().String())

		// 5. Hop #2 with dead pre-hop NAT mapping: immediately kill the old port's
		// return route so any server packet sent to the old address is lost.
		// Server DisablePathManager switches RemoteAddr on packet 1 without stalling.
		oldClientAddr := rawHop.LocalAddr().String()
		rawHop.hop(30 * time.Second)
		require.NotEqual(t, oldClientAddr, rawHop.LocalAddr().String())
		redir.dropClientPort(oldClientAddr)

		postHop2DeadOldDur := runRoundTrip(t, cli, tcpLn.Addr().String())
		require.NoError(t, hyUDP.Send([]byte("udp-post-hop-2"), udpTarget.LocalAddr().String()))
		gotUDP, _, err = hyUDP.Receive()
		require.NoError(t, err)
		require.Equal(t, "udp-post-hop-2", string(gotUDP))
		require.Equal(t, int32(1), events.udpNewCount.Load())

		t.Logf("loopback latencies (zero loss): preHop=%s postHop1=%s betweenHop=%s postHop2DeadOld=%s",
			preHopDur, postHop1Dur, betweenHopDur, postHop2DeadOldDur)
		require.Less(t, postHop1Dur, time.Second)
		require.Less(t, postHop2DeadOldDur, time.Second)

		// 6. FastOpen outbound failure after hop returns `dial error: Failed to connect`
		// over the post-hop QUIC path, proving the hop transport itself delivered both
		// the TCPRequest and TCPResponse.
		rawHop.hop(30 * time.Second)
		failOutbound.Store(true)
		conn, err := cli.TCP(tcpLn.Addr().String())
		require.NoError(t, err)
		_, err = conn.Write([]byte("ClientHello"))
		require.NoError(t, err)
		_, err = conn.Read(make([]byte, 16))
		_ = conn.Close()
		var dialErr coreErrs.DialError
		require.ErrorAs(t, err, &dialErr)
		require.Equal(t, "dial error: Failed to connect", dialErr.Error())
	})

	t.Run("simulated 40ms RTT with first-packet drop on new post-hop 5-tuple recovers via QUIC PTO", func(t *testing.T) {
		rawSrvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		srvAddr := rawSrvConn.LocalAddr().(*net.UDPAddr)
		srvConn, err := obfs.WrapPacketConnGecko(rawSrvConn, obfs.GeckoOptions{Password: []byte(obfsPSK)})
		require.NoError(t, err)

		srv, err := server.NewServer(&server.Config{
			TLSConfig:             server.TLSConfig{Certificates: []tls.Certificate{generateSelfSignedCert(t)}},
			Conn:                  srvConn,
			Authenticator:         testStaticAuth{},
			IgnoreClientBandwidth: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })
		go func() { _ = srv.Serve() }()

		const oneWay = 20 * time.Millisecond // ~40ms RTT
		redir := newHopRedirector(t, srvAddr, 4, oneWay)
		hopAddr := &UDPHopAddr{
			IP:      net.IPv4(127, 0, 0, 1),
			Ports:   redir.hopPorts,
			PortStr: "loopback-hop-rtt",
		}
		hopPC, err := NewUDPHopPacketConn(hopAddr, HopIntervalConfig{Min: time.Hour, Max: time.Hour}, func() (net.PacketConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		})
		require.NoError(t, err)
		rawHop := hopPC.(*udpHopPacketConn)
		clientObfs, err := obfs.WrapPacketConnGecko(hopPC, obfs.GeckoOptions{Password: []byte(obfsPSK)})
		require.NoError(t, err)

		cli, _, err := client.NewClient(&client.Config{
			ConnFactory: fixedFactory{conn: clientObfs},
			ServerAddr:  hopAddr,
			Auth:        "test-auth",
			FastOpen:    true,
			TLSConfig:   client.TLSConfig{InsecureSkipVerify: true, ServerName: "localhost"},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = cli.Close() })

		preHopDur := runRoundTrip(t, cli, tcpLn.Addr().String())

		// Enable dropping the very first packet seen on any new (clientPort, hopPort) 5-tuple.
		redir.dropFirst.Store(true)
		rawHop.hop(30 * time.Second)
		postHopDropDur := runRoundTrip(t, cli, tcpLn.Addr().String())
		betweenHopDur := runRoundTrip(t, cli, tcpLn.Addr().String())

		t.Logf("40ms RTT with 1st-packet drop on new 5-tuple: preHop=%s postHopDrop=%s betweenHop=%s",
			preHopDur, postHopDropDur, betweenHopDur)
		// The first datagram of the new post-hop 5-tuple is not always the one
		// carrying the request (a PTO probe or ACK can absorb the drop), so the
		// post-hop latency is not reliably above the pre-hop baseline. Assert only
		// the recovery bound: well under 2s and far below the 12s probe timeout.
		require.Less(t, postHopDropDur, 2*time.Second)
		require.Less(t, betweenHopDur, 2*time.Second)
	})
}
