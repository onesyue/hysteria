package proxymux

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const testLocalAddress = "127.0.0.1:0"

type managerSnapshot struct {
	ActiveListeners int // Distinct base listeners with at least one open protocol.
	HTTP            int
	SOCKS           int
}

// snapshot samples each mux under its own lock. Close takes effect before
// mainLoop clears the corresponding pointer, so count only open registrations.
func (m *muxManager) snapshot() managerSnapshot {
	m.lock.Lock()
	defer m.lock.Unlock()

	var s managerSnapshot
	for _, ml := range m.listeners {
		ml.lock.Lock()
		http := ml.httpListener.isOpen()
		socks := ml.socksListener.isOpen()
		ml.lock.Unlock()

		if http || socks {
			s.ActiveListeners++
		}
		if http {
			s.HTTP++
		}
		if socks {
			s.SOCKS++
		}
	}
	return s
}

func (l *subListener) isOpen() bool {
	if l == nil {
		return false
	}
	select {
	case <-l.closeChan:
		return false
	default:
		return true
	}
}

func TestManagerSnapshot(t *testing.T) {
	// Keep closed registrations in the map to exercise pending cleanup
	// deterministically, without racing the background loop.
	shared := &muxListener{httpListener: newSubListener(nil, nil), socksListener: newSubListener(nil, nil)}
	other := &muxListener{socksListener: newSubListener(nil, nil)}
	m := &muxManager{listeners: map[string]*muxListener{"shared": shared, "other": other, "idle": {}}}

	before := m.snapshot()
	require.NoError(t, shared.socksListener.Close())
	require.Equal(t, managerSnapshot{ActiveListeners: 2, HTTP: 1, SOCKS: 1}, m.snapshot())
	require.NoError(t, shared.httpListener.Close())
	require.Equal(t, managerSnapshot{ActiveListeners: 1, SOCKS: 1}, m.snapshot())
	require.NoError(t, other.socksListener.Close())
	require.Equal(t, managerSnapshot{}, m.snapshot())
	require.Equal(t, managerSnapshot{ActiveListeners: 2, HTTP: 1, SOCKS: 2}, before)
}

func TestListenSOCKS(t *testing.T) {
	address := testLocalAddress

	sl, err := ListenSOCKS(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, sl)

	hl, err := ListenHTTP(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, hl)

	_, err = ListenSOCKS(address)
	require.ErrorIs(t, err, ErrProtocolInUse)
	require.NoError(t, sl.Close())

	sl, err = ListenSOCKS(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, sl)

	require.NoError(t, sl.Close())
	require.NoError(t, hl.Close())
	requireMuxReleased(t, address)
}

func TestListenHTTP(t *testing.T) {
	address := testLocalAddress

	hl, err := ListenHTTP(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, hl)

	sl, err := ListenSOCKS(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, sl)

	_, err = ListenHTTP(address)
	require.ErrorIs(t, err, ErrProtocolInUse)
	require.NoError(t, hl.Close())

	hl, err = ListenHTTP(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, hl)

	require.NoError(t, hl.Close())
	require.NoError(t, sl.Close())
	requireMuxReleased(t, address)
}

func TestRelease(t *testing.T) {
	address := testLocalAddress

	hl, err := ListenHTTP(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, hl)
	sl, err := ListenSOCKS(address)
	require.NoError(t, err)
	closeListenerOnCleanup(t, sl)

	require.True(t, globalMuxManager.testAddressExists(address))
	require.Equal(t, managerSnapshot{ActiveListeners: 1, HTTP: 1, SOCKS: 1}, globalMuxManager.snapshot())
	boundAddress := hl.Addr().String()
	probe, err := net.Listen("tcp", boundAddress)
	if err == nil {
		require.NoError(t, probe.Close())
	}
	require.Error(t, err)

	require.NoError(t, hl.Close())
	require.NoError(t, sl.Close())

	requireMuxReleased(t, address)
	require.Equal(t, managerSnapshot{}, globalMuxManager.snapshot())
	lis, err := net.Listen("tcp", boundAddress)
	require.NoError(t, err)
	closeListenerOnCleanup(t, lis)
}

func closeListenerOnCleanup(t *testing.T, listener net.Listener) {
	t.Helper()
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
}

func requireMuxReleased(t *testing.T, address string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return !globalMuxManager.testAddressExists(address)
	}, 5*time.Second, 5*time.Millisecond)
}

func (m *muxManager) testAddressExists(address string) bool {
	m.lock.Lock()
	defer m.lock.Unlock()

	_, ok := m.listeners[address]
	return ok
}
