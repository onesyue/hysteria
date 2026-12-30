package server

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/utils"
)

// perIDTrafficLogger records tx/rx per auth id. LogTraffic is safe for the
// concurrent TCP copies and per-session UDP receive loops that share it.
type perIDTrafficLogger struct {
	mu   sync.Mutex
	byID map[string]*idTotals
}

type idTotals struct {
	tx atomic.Uint64
	rx atomic.Uint64
}

func (l *perIDTrafficLogger) bucket(id string) *idTotals {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byID == nil {
		l.byID = make(map[string]*idTotals)
	}
	b := l.byID[id]
	if b == nil {
		b = &idTotals{}
		l.byID[id] = b
	}
	return b
}

func (l *perIDTrafficLogger) LogTraffic(id string, tx, rx uint64) bool {
	b := l.bucket(id)
	if tx > 0 {
		b.tx.Add(tx)
	}
	if rx > 0 {
		b.rx.Add(rx)
	}
	return true
}

func (l *perIDTrafficLogger) LogOnlineState(string, bool)        {}
func (l *perIDTrafficLogger) TraceStream(HyStream, *StreamStats) {}
func (l *perIDTrafficLogger) UntraceStream(HyStream)             {}
func (l *perIDTrafficLogger) WantsStreamStats() bool             { return false }

func (l *perIDTrafficLogger) totals(id string) (tx, rx uint64) {
	l.mu.Lock()
	b := l.byID[id]
	l.mu.Unlock()
	if b == nil {
		return 0, 0
	}
	return b.tx.Load(), b.rx.Load()
}

func (l *perIDTrafficLogger) ids() map[string]struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]struct{}, len(l.byID))
	for id := range l.byID {
		out[id] = struct{}{}
	}
	return out
}

// oneShotUDP returns one payload, then blocks until release. It has no
// SyscallConn method, so the session uses receiveLoopFallback.
type oneShotUDP struct {
	payload []byte
	addr    string
	sent    atomic.Bool
	release <-chan struct{}
}

func (c *oneShotUDP) ReadFrom(b []byte) (int, string, error) {
	if c.sent.CompareAndSwap(false, true) {
		n := copy(b, c.payload)
		return n, c.addr, nil
	}
	<-c.release
	return 0, "", net.ErrClosed
}

func (c *oneShotUDP) WriteTo(b []byte, _ string) (int, error) { return len(b), nil }
func (c *oneShotUDP) Close() error                            { return nil }

func runExactCopy(id string, up, down []byte, logger TrafficLogger) error {
	serverSide, serverPeer := net.Pipe()
	remoteSide, remotePeer := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		_, _ = serverPeer.Write(up)
		_, _ = io.ReadFull(serverPeer, make([]byte, len(down)))
		_ = serverPeer.Close()
	}()
	go func() {
		_, _ = io.ReadFull(remotePeer, make([]byte, len(up)))
		_, _ = remotePeer.Write(down)
		_ = remotePeer.Close()
	}()
	go func() {
		err := copyTwoWayEx(context.Background(), id, serverSide, remoteSide, logger, nil)
		_ = serverSide.Close()
		_ = remoteSide.Close()
		errCh <- err
	}()
	return <-errCh
}

// Concurrent downstream UDP sessions that share an auth id, plus TCP copies
// under other ids, bill each id's own byte totals and nothing of another id's.
func TestConcurrentSessionsBillPerAuthID(t *testing.T) {
	logger := &perIDTrafficLogger{}
	release := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(release) }) }
	t.Cleanup(stop)

	shared := "udp-shared"
	other := "udp-other"
	sharedPayloads := [][]byte{
		[]byte("a"),
		[]byte("bravo-session-payload"),
		make([]byte, 300),
	}
	otherPayload := []byte("other-7")
	var wantShared uint64
	for _, p := range sharedPayloads {
		wantShared += uint64(len(p))
	}

	var udpWG sync.WaitGroup
	startUDP := func(id string, session uint32, payload []byte) {
		t.Helper()
		udpWG.Add(1)
		shot := &oneShotUDP{payload: payload, addr: "198.51.100.10:9", release: release}
		entry := &udpSessionEntry{
			ID:       session,
			IO:       &udpIOImpl{Conn: &fakeUDPConn{}, AuthID: id, TrafficLogger: logger},
			conn:     shot,
			Last:     utils.NewAtomicTime(time.Now()),
			ExitFunc: func(error, bool) {},
		}
		go func() {
			defer udpWG.Done()
			entry.receiveLoop()
		}()
	}
	for i, payload := range sharedPayloads {
		startUDP(shared, uint32(i+1), payload)
	}
	startUDP(other, 9, otherPayload)

	tcp := []struct {
		id   string
		up   int
		down int
	}{
		{id: "tcp-a", up: 1, down: 17},
		{id: "tcp-b", up: 200, down: 3},
		{id: "tcp-c", up: 1350, down: 64},
	}
	errCh := make(chan error, len(tcp))
	for _, tc := range tcp {
		go func() {
			errCh <- runExactCopy(tc.id, make([]byte, tc.up), make([]byte, tc.down), logger)
		}()
	}
	for range tcp {
		require.NoError(t, <-errCh)
	}

	require.Eventually(t, func() bool {
		_, sharedRx := logger.totals(shared)
		_, otherRx := logger.totals(other)
		return sharedRx == wantShared && otherRx == uint64(len(otherPayload))
	}, 2*time.Second, 5*time.Millisecond)
	stop()
	udpWG.Wait()

	sharedTx, sharedRx := logger.totals(shared)
	otherTx, otherRx := logger.totals(other)
	require.Zero(t, sharedTx)
	require.Equal(t, wantShared, sharedRx)
	require.Zero(t, otherTx)
	require.Equal(t, uint64(len(otherPayload)), otherRx)
	for _, tc := range tcp {
		tx, rx := logger.totals(tc.id)
		require.Equal(t, uint64(tc.up), tx, tc.id)
		require.Equal(t, uint64(tc.down), rx, tc.id)
	}
	got := logger.ids()
	require.Len(t, got, 2+len(tcp))
}
