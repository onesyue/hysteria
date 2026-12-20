package realm

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-nat"
	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
)

var fixturePeer = netip.AddrPortFrom(netip.IPv4Unspecified().Next(), 1234)

type packetScript struct {
	nonUDPPacketConn
	packets     [][]byte
	readErr     error
	badLength   int
	deadlineErr error
	writes      []error
	reads       int
	closed      atomic.Int32
}

func (c *packetScript) SetReadDeadline(time.Time) error { return c.deadlineErr }
func (c *packetScript) ReadFrom(p []byte) (int, net.Addr, error) {
	c.reads++
	if c.badLength != 0 {
		return c.badLength, nil, c.readErr
	}
	if len(c.packets) == 0 {
		if c.readErr != nil {
			return 0, nil, c.readErr
		}
		return 0, nil, io.EOF
	}
	packet := c.packets[0]
	c.packets = c.packets[1:]
	return copy(p, packet), udpAddrFromAddrPort(fixturePeer), nil
}

func (c *packetScript) WriteTo(p []byte, _ net.Addr) (int, error) {
	if len(c.writes) > 0 {
		err := c.writes[0]
		c.writes = c.writes[1:]
		return 0, err
	}
	return len(p), nil
}
func (c *packetScript) Close() error { c.closed.Add(1); return io.ErrClosedPipe }

func fixtureSTUN() STUNConfig {
	return STUNConfig{Servers: []string{"test.invalid"}, Resolver: fakeSTUNResolver{"test.invalid": {{IP: net.IPv4zero}}}}
}

func TestRealmDeadlineFailure(t *testing.T) {
	c := &packetScript{deadlineErr: io.ErrClosedPipe}
	_, err := Punch(t.Context(), c, nil, []netip.AddrPort{fixturePeer}, testPunchMetadata(), PunchConfig{})
	require.ErrorIs(t, err, io.ErrClosedPipe)
	_, err = Discover(t.Context(), c, fixtureSTUN())
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Zero(t, c.reads)
}

func TestRealmPacketReadBounds(t *testing.T) {
	for _, n := range []int{-1, 65536} {
		c := &packetScript{badLength: n}
		w, err := NewPunchPacketConn(c, 1)
		require.NoError(t, err)
		got, _, err := w.ReadFrom(make([]byte, 1))
		require.Zero(t, got)
		require.ErrorIs(t, err, io.ErrShortBuffer)
		_, err = Punch(t.Context(), c, nil, []netip.AddrPort{fixturePeer}, testPunchMetadata(), PunchConfig{})
		require.ErrorIs(t, err, io.ErrShortBuffer)
		_, err = Discover(t.Context(), c, fixtureSTUN())
		require.ErrorIs(t, err, io.ErrShortBuffer)
		c.readErr = io.ErrClosedPipe
		_, _, err = w.ReadFrom(nil)
		require.ErrorIs(t, err, io.ErrClosedPipe)
	}
}

func TestPunchRejectsTruncatedPrefix(t *testing.T) {
	meta := testPunchMetadata()
	hello, err := EncodePunchPacket(PunchPacketHello, meta)
	require.NoError(t, err)
	ack, err := EncodePunchPacket(PunchPacketAck, meta)
	require.NoError(t, err)
	long := make([]byte, punchMaxWireLen+1)
	copy(long, hello)
	full := make([]byte, punchMaxWireLen)
	copy(full, ack)
	c := &packetScript{packets: [][]byte{long, full}}
	result, err := Punch(t.Context(), c, nil, []netip.AddrPort{fixturePeer}, meta, PunchConfig{})
	require.NoError(t, err)
	require.Equal(t, PunchPacketAck, result.Packet.Type)
	require.Equal(t, MaxPunchPadding, result.Packet.PaddingLength)
	c.packets = [][]byte{long, full, []byte("ok")}
	w, err := NewPunchPacketConn(c, 1)
	require.NoError(t, err)
	require.NoError(t, w.AddPunchAttempt("test", meta))
	n, _, err := w.ReadFrom(make([]byte, punchMaxWireLen))
	require.NoError(t, err)
	require.Equal(t, punchMaxWireLen, n)
	require.Empty(t, w.Events())
	n, _, err = w.ReadFrom(make([]byte, 1))
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Len(t, w.Events(), 1)
}

func TestSTUNSendFailures(t *testing.T) {
	a := udpAddrFromAddrPort(fixturePeer)
	for _, tc := range []struct{ write, want error }{{nil, io.ErrShortWrite}, {io.ErrClosedPipe, io.ErrClosedPipe}} {
		c := &packetScript{writes: []error{tc.write}}
		_, err := sendSTUNRequests(c, []*net.UDPAddr{a})
		require.ErrorIs(t, err, ErrInvalidSTUNConfig)
		require.ErrorIs(t, err, tc.want)
		c.writes = []error{tc.write}
		tx, err := sendSTUNRequests(c, []*net.UDPAddr{a, a})
		require.NoError(t, err)
		require.Len(t, tx, 1)
	}
}

func TestRealmDiagnostics(t *testing.T) {
	c := &packetScript{}
	w, err := NewPunchPacketConn(c, 1)
	require.NoError(t, err)
	_, _, err = w.ReadFrom(nil)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, DiagnosticSnapshot{}, Diagnostics())
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	meta := testPunchMetadata()
	require.NoError(t, w.AddPunchAttempt("test", meta))
	packet, err := EncodePunchPacket(PunchPacketAck, meta)
	require.NoError(t, err)
	response := buildSTUNBindingResponse(t, stun.NewTransactionID(), netip.AddrPort{}, fixturePeer)
	c.packets = [][]byte{packet, packet, response, response, []byte("ok")}
	_, _, err = w.ReadFrom(make([]byte, 1500))
	require.NoError(t, err)
	_, _, err = w.ReadFrom(nil)
	require.ErrorIs(t, err, io.EOF)
	c.writes = []error{nil}
	sendPunchPacket(c, fixturePeer, meta, PunchPacketHello)
	sendPunchPacket(c, fixturePeer, meta, PunchPacketHello)
	c.writes = []error{io.ErrClosedPipe}
	a := udpAddrFromAddrPort(fixturePeer)
	_, err = sendSTUNRequests(c, []*net.UDPAddr{a, a})
	require.NoError(t, err)
	require.Equal(t, DiagnosticSnapshot{PunchQueued: 1, PunchDropped: 1, STUNQueued: 1, STUNDropped: 1, Forwarded: 1, ReadErrors: 1, PunchSent: 1, PunchSendErrors: 1, STUNSent: 1, STUNSendErrors: 1}, Diagnostics())
}

type testBody struct {
	io.Reader
	*packetScript
}

func TestRealmCloseOnce(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c := &packetScript{}
		var closer io.Closer
		if stream {
			closer = newEventStream(&http.Response{Body: testBody{packetScript: c}})
		} else {
			w, err := NewPunchPacketConn(c, 1)
			require.NoError(t, err)
			closer = w
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if !errors.Is(closer.Close(), io.ErrClosedPipe) {
					t.Error("关闭错误丢失")
				}
			})
		}
		wg.Wait()
		require.Equal(t, int32(1), c.closed.Load())
	}
}

type testGateway struct {
	nat.NAT
	port            int
	deletes         atomic.Int32
	started, resume chan struct{}
}

func (g *testGateway) AddPortMapping(context.Context, string, int, string, time.Duration) (int, error) {
	if g.started != nil {
		close(g.started)
		<-g.resume
	}
	return g.port, nil
}

func (*testGateway) GetExternalAddress() (net.IP, error) { return fixturePeer.Addr().AsSlice(), nil }

func (g *testGateway) DeletePortMapping(context.Context, string, int) error {
	g.deletes.Add(1)
	return io.ErrClosedPipe
}

func TestPortMapperBoundsAndClose(t *testing.T) {
	g := &testGateway{}
	m := &PortMapper{gateway: g, config: PortMapConfig{Timeout: time.Second}}
	for _, port := range []int{-1, 0, 65536} {
		g.port = port
		_, err := m.Renew(t.Context())
		require.Error(t, err)
		require.False(t, m.ExternalAddr().IsValid())
	}
	g.port = 65535
	changed, err := m.Renew(t.Context())
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, uint16(65535), m.ExternalAddr().Port())
	require.ErrorIs(t, m.Close(), io.ErrClosedPipe)
	require.ErrorIs(t, m.Close(), io.ErrClosedPipe)
	require.Equal(t, int32(1), g.deletes.Load())
	_, err = m.Renew(t.Context())
	require.ErrorIs(t, err, net.ErrClosed)
}

func TestPortMapperCloseWaitsForRenewal(t *testing.T) {
	g := &testGateway{port: 1, started: make(chan struct{}), resume: make(chan struct{})}
	m := &PortMapper{gateway: g, config: PortMapConfig{Timeout: time.Second}}
	renewed := make(chan error, 1)
	go func() { _, err := m.Renew(t.Context()); renewed <- err }()
	<-g.started
	if m.opMu.TryLock() {
		m.opMu.Unlock()
		close(g.resume)
		t.Fatal("续订期间未锁定网关操作")
	}
	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	close(g.resume)
	require.NoError(t, <-renewed)
	require.ErrorIs(t, <-closed, io.ErrClosedPipe)
	require.Equal(t, int32(1), g.deletes.Load())
}

type discoveryConn struct {
	nonUDPPacketConn
	requests chan *stun.Message
}

func (c *discoveryConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	msg := stun.New()
	if err := stun.Decode(b, msg); err != nil {
		return 0, err
	}
	c.requests <- msg
	return len(b), nil
}

func TestDiscoverSerializesSharedQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &discoveryConn{requests: make(chan *stun.Message, 2)}
		w, err := NewPunchPacketConn(c, 2)
		require.NoError(t, err)
		run := func(ctx context.Context) <-chan error {
			result := make(chan error, 1)
			go func() {
				_, err := DiscoverWithDemux(ctx, w, fixtureSTUN())
				result <- err
			}()
			return result
		}
		canceled, stop := context.WithCancel(t.Context())
		stop()
		require.ErrorIs(t, <-run(canceled), context.Canceled)
		require.Empty(t, c.requests)
		first := run(t.Context())
		synctest.Wait()
		require.Len(t, c.requests, 1)
		second := run(t.Context())
		ctx, cancel := context.WithCancel(t.Context())
		waiter := run(ctx)
		synctest.Wait()
		require.Len(t, c.requests, 1)
		cancel()
		require.ErrorIs(t, <-waiter, context.Canceled)
		w.emitSTUN(STUNPacketEvent{Message: <-c.requests, Addr: fixturePeer})
		require.NoError(t, <-first)
		synctest.Wait()
		require.Len(t, c.requests, 1)
		require.NoError(t, w.Close())
		require.ErrorIs(t, <-second, net.ErrClosed)
		_, err = DiscoverWithDemux(t.Context(), w, fixtureSTUN())
		require.ErrorIs(t, err, net.ErrClosed)
		require.Len(t, c.requests, 1)
	})
}

func TestServerPuncherStopsOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, err := NewPunchPacketConn(&packetScript{}, 1)
		require.NoError(t, err)
		p, err := NewServerPuncher(context.Background(), w)
		require.NoError(t, err)
		result := make(chan error, 1)
		go func() {
			_, err := p.Respond(t.Context(), "test", nil, []netip.AddrPort{fixturePeer}, testPunchMetadata(), PunchConfig{})
			result <- err
		}()
		synctest.Wait()
		require.ErrorIs(t, w.Close(), io.ErrClosedPipe)
		synctest.Wait()
		require.Len(t, result, 1)
		require.ErrorIs(t, <-result, net.ErrClosed)
	})
}

func TestNilUDPAddress(t *testing.T) {
	var addr *net.UDPAddr
	_, ok := addrToAddrPort(addr)
	require.False(t, ok)
	require.Equal(t, AddrFamilyAny, localAddrFamily(addr))
}

func TestSTUNErrorDoesNotExposeCauseText(t *testing.T) {
	cause := errors.New("底层连接的详细信息")
	c := &packetScript{writes: []error{cause}}
	_, err := sendSTUNRequests(c, []*net.UDPAddr{udpAddrFromAddrPort(fixturePeer)})
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, ErrInvalidSTUNConfig)
	require.NotContains(t, err.Error(), cause.Error())
}
