package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

// recordingUDP is a connected-session socket that does not implement
// syscall.Conn, so receiveLoop stays on the portable ReadFrom path.
type recordingUDP struct {
	mu     sync.Mutex
	writes []udpWrite
	once   sync.Once
	closed chan struct{}
}

type udpWrite struct {
	addr string
	data []byte
}

func newRecordingUDP() *recordingUDP {
	return &recordingUDP{closed: make(chan struct{})}
}

func (c *recordingUDP) ReadFrom([]byte) (int, string, error) {
	<-c.closed
	return 0, "", net.ErrClosed
}

func (c *recordingUDP) WriteTo(b []byte, addr string) (int, error) {
	cp := make([]byte, len(b))
	copy(cp, b)
	c.mu.Lock()
	c.writes = append(c.writes, udpWrite{addr: addr, data: cp})
	c.mu.Unlock()
	return len(b), nil
}

func (c *recordingUDP) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *recordingUDP) snapshot() []udpWrite {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]udpWrite, len(c.writes))
	copy(out, c.writes)
	return out
}

// sessionOutbound is the yue-node UDP dial extension. Plain UDP fails the test
// if the server stops using UDPAuthenticated.
type sessionOutbound struct {
	mu      sync.Mutex
	byAddr  map[string]*recordingUDP
	all     []*recordingUDP
	dials   atomic.Int32
	checks  atomic.Int32
	reject  map[string]error
	started chan struct{}
	release <-chan struct{}
}

func (o *sessionOutbound) TCP(*RequestInfo, string) (net.Conn, error) {
	return nil, errors.New("unexpected tcp")
}

func (o *sessionOutbound) UDP(*RequestInfo, string) (UDPConn, error) {
	return nil, errors.New("UDP called; want UDPAuthenticated")
}

func (o *sessionOutbound) UDPAuthenticated(_, addr string) (UDPConn, error) {
	if o.started != nil {
		close(o.started)
		<-o.release
	}
	c := newRecordingUDP()
	o.dials.Add(1)
	o.mu.Lock()
	if o.byAddr == nil {
		o.byAddr = make(map[string]*recordingUDP)
	}
	o.byAddr[addr] = c
	o.all = append(o.all, c)
	o.mu.Unlock()
	return c, nil
}

func (o *sessionOutbound) CheckUDP(_ *RequestInfo, addr string) error {
	o.checks.Add(1)
	if err := o.reject[addr]; err != nil {
		return err
	}
	return nil
}

func (o *sessionOutbound) conn(addr string) *recordingUDP {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.byAddr[addr]
}

func (o *sessionOutbound) conns() []*recordingUDP {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]*recordingUDP, len(o.all))
	copy(out, o.all)
	return out
}

var _ AuthenticatedUDPOutbound = (*sessionOutbound)(nil)

func udpTo(id uint32, addr, payload string) *protocol.UDPMessage {
	msg := udpMsg(id)
	msg.Addr = addr
	msg.Data = []byte(payload)
	return msg
}

func newSpoofManager(ob *sessionOutbound, quicConn udpQUICConn) (*udpSessionManager, *udpIOImpl, *directionalTrafficLogger) {
	logger := &directionalTrafficLogger{}
	udpIO := &udpIOImpl{
		Conn:          quicConn,
		AuthID:        "user",
		TrafficLogger: logger,
		Outbound:      ob,
		Context:       context.Background(),
		RequestInfo:   &RequestInfo{AuthID: "user"},
	}
	sm := newUDPSessionManager(udpIO, &idleTestEvents{}, time.Minute, 4)
	udpIO.CanAdmitSession = sm.canAdmit
	return sm, udpIO, logger
}

func finishSessions(sm *udpSessionManager) {
	sm.cleanup(false)
	sm.workers.Wait()
}

// Two client-chosen session ids on one QUIC connection do not share a socket.
func TestUDPSessionIDsDoNotCrossWrite(t *testing.T) {
	ob := &sessionOutbound{}
	sm, _, _ := newSpoofManager(ob, &fakeUDPConn{})
	defer finishSessions(sm)

	sm.feed(udpTo(1, "one.example:53", "alpha"))
	sm.feed(udpTo(2, "two.example:53", "bravo"))

	one := ob.conn("one.example:53").snapshot()
	two := ob.conn("two.example:53").snapshot()
	require.Equal(t, []udpWrite{{addr: "one.example:53", data: []byte("alpha")}}, one)
	require.Equal(t, []udpWrite{{addr: "two.example:53", data: []byte("bravo")}}, two)
	require.Equal(t, int32(2), ob.dials.Load())
	require.Equal(t, 2, sm.Count())
}

// CheckUDP rejection of a new address drops that packet only. The session, its
// socket, and any other session stay up, and the id is not dialled again.
func TestUDPCheckRejectKeepsSessionAndOtherID(t *testing.T) {
	const (
		allowed = "allowed.example:53"
		blocked = "blocked.example:53"
		other   = "other.example:53"
	)
	ob := &sessionOutbound{reject: map[string]error{blocked: errors.New("acl")}}
	sm, _, _ := newSpoofManager(ob, &fakeUDPConn{})
	defer finishSessions(sm)

	sm.feed(udpTo(1, allowed, "keep"))
	sm.feed(udpTo(2, other, "side"))
	sm.feed(udpTo(1, blocked, "nope"))
	sm.feed(udpTo(1, blocked, "nope-again"))
	sm.feed(udpTo(1, allowed, "still"))

	require.Equal(t, int32(2), ob.dials.Load())
	require.Equal(t, int32(1), ob.checks.Load())
	require.Equal(t, 2, sm.Count())
	require.Equal(t, []udpWrite{
		{addr: allowed, data: []byte("keep")},
		{addr: allowed, data: []byte("still")},
	}, ob.conn(allowed).snapshot())
	require.Equal(t, []udpWrite{{addr: other, data: []byte("side")}}, ob.conn(other).snapshot())
	require.Nil(t, ob.conn(blocked))
}

// While a closing dial still owns the map slot, a datagram for that id is not
// billed, does not move lastAddr, and is not written to the socket.
func TestClosedSessionIDDropsDatagramWithoutBilling(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }

	ob := &sessionOutbound{started: make(chan struct{}), release: release}
	rejected := udpTo(7, "held.example:53", "bill-me")
	quicConn := &scriptedDatagramConn{datagrams: [][]byte{serializeUDP(*rejected)}}
	sm, udpIO, logger := newSpoofManager(ob, quicConn)
	t.Cleanup(func() { finishSessions(sm) })

	fed := make(chan struct{})
	go func() {
		defer close(fed)
		sm.feed(udpTo(7, "held.example:53", "first"))
	}()
	defer func() {
		unblock()
		<-fed
	}()
	select {
	case <-ob.started:
	case <-time.After(2 * time.Second):
		t.Fatal("dial did not start")
	}

	sm.mutex.Lock()
	entry := sm.m[7]
	sm.mutex.Unlock()
	require.NotNil(t, entry)
	entry.CloseWithErr(net.ErrClosed)
	require.True(t, entry.closed.Load())
	require.False(t, sm.canAdmit(7))

	late := udpTo(7, "held.example:53", "late")
	sm.feed(late)

	_, err := udpIO.ReceiveMessage()
	require.ErrorIs(t, err, io.EOF)
	require.Zero(t, logger.calls)
	require.Zero(t, logger.tx)
	require.Zero(t, logger.rx)
	require.Empty(t, udpIO.lastAddr)
	require.False(t, quicConn.closed)

	unblock()
	select {
	case <-fed:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked dial did not finish")
	}
	require.Equal(t, int32(1), ob.dials.Load())
	require.Empty(t, ob.conn("held.example:53").snapshot())
	require.Zero(t, sm.Count())
}

// After the id is removed, reuse dials a new socket and leaves the retired one.
func TestReusedSessionIDDoesNotWriteRetiredSocket(t *testing.T) {
	ob := &sessionOutbound{}
	sm, _, _ := newSpoofManager(ob, &fakeUDPConn{})
	defer finishSessions(sm)

	sm.feed(udpTo(4, "old.example:53", "old"))
	retired := ob.conn("old.example:53")
	require.Len(t, retired.snapshot(), 1)

	sm.mutex.Lock()
	entry := sm.m[4]
	sm.mutex.Unlock()
	entry.CloseWithErr(net.ErrClosed)
	require.Zero(t, sm.Count())
	require.True(t, sm.canAdmit(4))

	sm.feed(udpTo(4, "new.example:53", "new"))
	require.Equal(t, []udpWrite{{addr: "old.example:53", data: []byte("old")}}, retired.snapshot())
	require.Equal(t, []udpWrite{{addr: "new.example:53", data: []byte("new")}}, ob.conn("new.example:53").snapshot())
	require.Equal(t, int32(2), ob.dials.Load())
	require.Equal(t, 1, sm.Count())
}

// A manager that has finished shutdown drops an unknown id before dialling.
func TestClosedManagerDropsUnknownSession(t *testing.T) {
	ob := &sessionOutbound{}
	sm, _, _ := newSpoofManager(ob, &fakeUDPConn{})
	sm.feed(udpTo(1, "live.example:53", "x"))
	finishSessions(sm)

	require.False(t, sm.canAdmit(99))
	sm.feed(udpTo(99, "unknown.example:53", "spoof"))
	require.Equal(t, int32(1), ob.dials.Load())
	require.Zero(t, sm.Count())
	require.Nil(t, ob.conn("unknown.example:53"))
	require.Len(t, ob.conn("live.example:53").snapshot(), 1)
}
