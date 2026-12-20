package realm

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiscoverSTUNIPv4(t *testing.T) {
	server := newFakeSTUNServer(t, "udp4", "127.0.0.1:0", []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.10:4433"),
	})
	defer server.Close()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()

	addrs, err := Discover(context.Background(), conn, STUNConfig{
		Servers: []string{server.Addr().String()},
		Timeout: time.Second,
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.10:4433")}, addrs)
}

func TestDiscoverSTUNDeduplicatesResponses(t *testing.T) {
	mappedAddr := netip.MustParseAddrPort("203.0.113.10:4433")
	server := newFakeSTUNServer(t, "udp4", "127.0.0.1:0", []netip.AddrPort{mappedAddr, mappedAddr})
	defer server.Close()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()

	addrs, err := Discover(context.Background(), conn, STUNConfig{
		Servers: []string{server.Addr().String()},
		Timeout: time.Second,
	})
	require.NoError(t, err)
	assert.Equal(t, []netip.AddrPort{mappedAddr}, addrs)
}

func TestDiscoverSTUNIPv6(t *testing.T) {
	server := newFakeSTUNServer(t, "udp6", "[::1]:0", []netip.AddrPort{
		netip.MustParseAddrPort("[2001:db8::10]:4433"),
	})
	defer server.Close()

	conn, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer conn.Close()

	addrs, err := Discover(context.Background(), conn, STUNConfig{
		Servers: []string{server.Addr().String()},
		Timeout: time.Second,
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::10]:4433")}, addrs)
}

func TestDiscoverSTUNWithDemux(t *testing.T) {
	server := newFakeSTUNServer(t, "udp4", "127.0.0.1:0", []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.10:4433"),
	})
	defer server.Close()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()
	wrapped, err := NewPunchPacketConn(conn, 4)
	require.NoError(t, err)
	go pumpPunchPacketConn(wrapped)

	addrs, err := DiscoverWithDemux(context.Background(), wrapped, STUNConfig{
		Servers: []string{server.Addr().String()},
		Timeout: time.Second,
	})
	require.NoError(t, err)
	assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.10:4433")}, addrs)
}

func TestResolveSTUNServersUsesAllResolvedAddresses(t *testing.T) {
	resolver := fakeSTUNResolver{
		"stun.example.com": {
			{IP: net.ParseIP("192.0.2.1")},
			{IP: net.ParseIP("2001:db8::1")},
			{IP: net.ParseIP("192.0.2.1")},
		},
	}

	addrs, err := resolveSTUNServers(context.Background(), resolver, []string{"stun.example.com:19302"}, AddrFamilyAny)
	require.NoError(t, err)
	require.Len(t, addrs, 2)
	assert.ElementsMatch(t, []string{"192.0.2.1:19302", "[2001:db8::1]:19302"}, udpAddrStrings(addrs))
}

func TestResolveSTUNServersFiltersByLocalFamily(t *testing.T) {
	resolver := fakeSTUNResolver{
		"stun.example.com": {
			{IP: net.ParseIP("192.0.2.1")},
			{IP: net.ParseIP("2001:db8::1")},
		},
	}

	addrs, err := resolveSTUNServers(context.Background(), resolver, []string{"stun.example.com"}, AddrFamilyIPv4)
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.1:3478"}, udpAddrStrings(addrs))

	addrs, err = resolveSTUNServers(context.Background(), resolver, []string{"stun.example.com"}, AddrFamilyIPv6)
	require.NoError(t, err)
	assert.Equal(t, []string{"[2001:db8::1]:3478"}, udpAddrStrings(addrs))
}

func TestParseSTUNBindingResponsePrefersXORMappedAddress(t *testing.T) {
	var txID [stun.TransactionIDSize]byte
	copy(txID[:], []byte("abcdefghijkl"))
	want := netip.MustParseAddrPort("[2001:db8::20]:5555")
	packet := buildSTUNBindingResponse(t, txID, netip.MustParseAddrPort("192.0.2.10:4444"), want)

	msg, got, err := parseSTUNBindingResponse(packet)
	require.NoError(t, err)
	assert.Equal(t, txID, msg.TransactionID)
	assert.Equal(t, want, got)
}

type fakeSTUNResolver map[string][]net.IPAddr

func (r fakeSTUNResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := r[host]
	if !ok {
		return nil, errors.New("host not found")
	}
	return append([]net.IPAddr(nil), ips...), nil
}

type fakeSTUNServer struct {
	conn      net.PacketConn
	responses []netip.AddrPort
}

func newFakeSTUNServer(t *testing.T, network, address string, responses []netip.AddrPort) *fakeSTUNServer {
	t.Helper()
	conn, err := net.ListenPacket(network, address)
	require.NoError(t, err)
	s := &fakeSTUNServer{conn: conn, responses: responses}
	go s.serve()
	return s
}

func (s *fakeSTUNServer) Addr() net.Addr {
	return s.conn.LocalAddr()
}

func (s *fakeSTUNServer) Close() error {
	return s.conn.Close()
}

func (s *fakeSTUNServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, addr, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := stun.New()
		if err := stun.Decode(buf[:n], msg); err != nil || msg.Type != stun.BindingRequest {
			continue
		}
		for _, response := range s.responses {
			_, _ = s.conn.WriteTo(buildSTUNBindingResponse(nil, msg.TransactionID, netip.AddrPort{}, response), addr)
		}
	}
}

func buildSTUNBindingResponse(t require.TestingT, txID [stun.TransactionIDSize]byte, mapped, xorMapped netip.AddrPort) []byte {
	setters := []stun.Setter{
		stun.BindingSuccess,
		stun.NewTransactionIDSetter(txID),
	}
	if mapped.IsValid() {
		setters = append(setters, &stun.MappedAddress{
			IP:   netIPFromAddr(mapped.Addr()),
			Port: int(mapped.Port()),
		})
	}
	if xorMapped.IsValid() {
		setters = append(setters, &stun.XORMappedAddress{
			IP:   netIPFromAddr(xorMapped.Addr()),
			Port: int(xorMapped.Port()),
		})
	}
	msg, err := stun.Build(setters...)
	if t != nil {
		require.NoError(t, err)
	} else if err != nil {
		return nil
	}
	return msg.Raw
}

func netIPFromAddr(addr netip.Addr) net.IP {
	if addr.Is4() {
		ip := addr.As4()
		return net.IPv4(ip[0], ip[1], ip[2], ip[3])
	}
	ip := addr.As16()
	return net.IP(append([]byte(nil), ip[:]...))
}

func udpAddrStrings(addrs []*net.UDPAddr) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.String())
	}
	return out
}

type stunResolverFunc func(context.Context, string) ([]net.IPAddr, error)

func (f stunResolverFunc) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return f(ctx, host)
}

func TestResolveSTUNServersSnapshotsAddresses(t *testing.T) {
	ip := net.IP{192, 0, 2, 0}
	resolver := stunResolverFunc(func(ctx context.Context, host string) ([]net.IPAddr, error) {
		ip[3]++
		return []net.IPAddr{{IP: ip}, {IP: net.IP{1}}}, nil
	})
	addrs, err := resolveSTUNServers(t.Context(), resolver, []string{"one.test", "two.test"}, AddrFamilyAny)
	require.NoError(t, err)
	require.Len(t, addrs, 2)
	ip[3]++
	require.Equal(t, byte(1), addrs[0].IP.To4()[3])
	require.Equal(t, byte(2), addrs[1].IP.To4()[3])
}

func TestResolveSTUNServersTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		resolver := stunResolverFunc(func(ctx context.Context, host string) ([]net.IPAddr, error) {
			calls++
			return nil, context.DeadlineExceeded
		})
		_, err := resolveSTUNServers(t.Context(), resolver, []string{"example.test"}, AddrFamilyAny)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 2, calls)
		_, err = resolveSTUNServers(t.Context(), resolver, []string{"example.test:65536"}, AddrFamilyAny)
		require.ErrorIs(t, err, ErrInvalidSTUNConfig)
		require.Equal(t, 2, calls)
	})
}

type discoveryConn struct {
	nonUDPPacketConn
	requests  chan *stun.Message
	interrupt chan struct{}
	deadline  time.Time
}

func (c *discoveryConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	msg := stun.New()
	if err := stun.Decode(b, msg); err != nil {
		return 0, err
	}
	c.requests <- msg
	return len(b), nil
}

func (c *discoveryConn) SetReadDeadline(d time.Time) error {
	c.deadline = d
	if !d.IsZero() && !d.After(time.Now()) {
		close(c.interrupt)
	}
	return nil
}

func (c *discoveryConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.interrupt
	return 0, nil, context.DeadlineExceeded
}

func testDiscoveryConfig() STUNConfig {
	return STUNConfig{
		Servers:  []string{"example.test"},
		Resolver: fakeSTUNResolver{"example.test": {{IP: net.IPv4(192, 0, 2, 1)}}},
	}
}

func TestDiscoverDropsCanceledLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	config := testDiscoveryConfig()
	config.Resolver = stunResolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
		cancel()
		return []net.IPAddr{{IP: net.IPv4(192, 0, 2, 1)}}, nil
	})
	conn := &discoveryConn{requests: make(chan *stun.Message, 1)}
	_, err := Discover(ctx, conn, config)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, conn.requests)
}

func TestDiscoverInterruptsReadAndResetsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		conn := &discoveryConn{requests: make(chan *stun.Message, 1), interrupt: make(chan struct{})}
		result := make(chan error, 1)
		go func() {
			_, err := Discover(ctx, conn, testDiscoveryConfig())
			result <- err
		}()
		synctest.Wait()
		require.Len(t, conn.requests, 1)
		cancel()
		synctest.Wait()
		require.Len(t, result, 1)
		require.ErrorIs(t, <-result, context.Canceled)
		require.True(t, conn.deadline.IsZero())
	})
}

func TestDiscoverConcurrentDemux(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		socket := &discoveryConn{requests: make(chan *stun.Message)}
		conn, err := NewPunchPacketConn(socket, 1)
		require.NoError(t, err)
		start := func() (*stun.Message, <-chan uint16) {
			result := make(chan uint16, 1)
			go func() {
				addrs, err := DiscoverWithDemux(t.Context(), conn, testDiscoveryConfig())
				if err != nil || len(addrs) != 1 {
					result <- 0
					return
				}
				result <- addrs[0].Port()
			}()
			req := <-socket.requests
			synctest.Wait()
			return req, result
		}
		first, a := start()
		second, b := start()
		addr := netip.IPv6Loopback()
		conn.emitSTUN(STUNPacketEvent{Message: second, Addr: netip.AddrPortFrom(addr, 2222)})
		synctest.Wait()
		conn.emitSTUN(STUNPacketEvent{Message: first, Addr: netip.AddrPortFrom(addr, 1111)})
		require.Equal(t, uint16(1111), <-a)
		require.Equal(t, uint16(2222), <-b)
		require.Empty(t, conn.pending)

		_, pending := start()
		require.NoError(t, conn.Close())
		synctest.Wait()
		require.Len(t, pending, 1)
		require.Empty(t, conn.pending)
	})
}

func TestDiscoverCloseDuringLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, err := NewPunchPacketConn(nonUDPPacketConn{}, 1)
		require.NoError(t, err)
		config := testDiscoveryConfig()
		calls := 0
		config.Resolver = stunResolverFunc(func(ctx context.Context, _ string) ([]net.IPAddr, error) {
			calls++
			<-ctx.Done()
			return nil, ctx.Err()
		})
		result := make(chan error, 1)
		go func() {
			_, err := DiscoverWithDemux(t.Context(), conn, config)
			result <- err
		}()
		synctest.Wait()
		require.NoError(t, conn.Close())
		synctest.Wait()
		require.Len(t, result, 1)
		require.ErrorIs(t, <-result, net.ErrClosed)
		_, err = DiscoverWithDemux(t.Context(), conn, config)
		require.ErrorIs(t, err, net.ErrClosed)
		require.Equal(t, 1, calls)
	})
}
