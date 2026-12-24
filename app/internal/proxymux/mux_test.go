package proxymux

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

//go:generate mockery

type pipeListener struct {
	net.Listener
	in   chan net.Conn
	stop chan struct{}
	fail chan struct{}
}

var errStopped = errors.New("listener stopped")

func (p *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.in:
		return c, nil
	case <-p.fail:
		return nil, errStopped
	case <-p.stop:
		return nil, errStopped
	}
}

func (p *pipeListener) Close() error {
	close(p.stop)
	return nil
}

func testMux() (*pipeListener, *muxListener) {
	base := &pipeListener{in: make(chan net.Conn), stop: make(chan struct{}), fail: make(chan struct{})}
	return base, newMuxListener(base, func() {})
}

func TestMuxRouting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, mux := testMux()
		hl, err := mux.ListenHTTP()
		require.NoError(t, err)
		sl, err := mux.ListenSOCKS()
		require.NoError(t, err)
		defer hl.Close()
		defer sl.Close()
		require.Nil(t, mux.diagnostics)
		require.Equal(t, Snapshot{}, EnableDiagnostics(base).Snapshot())
		d := EnableDiagnostics(hl)
		require.Same(t, d, EnableDiagnostics(sl))
		check := func(target net.Listener, data []byte) {
			left, right := net.Pipe()
			defer right.Close()
			base.in <- left
			go func() { _, _ = right.Write(data) }()
			conn, err := target.Accept()
			require.NoError(t, err)
			if target == hl {
				require.Equal(t, uint64(1), d.Snapshot().HTTP)
			} else {
				require.Equal(t, uint64(1), d.Snapshot().SOCKS)
			}
			defer conn.Close()
			n, err := conn.Read(nil)
			require.NoError(t, err)
			require.Zero(t, n)
			buf := make([]byte, len(data))
			_, err = io.ReadFull(conn, buf)
			require.NoError(t, err)
			require.Equal(t, data, buf)
		}
		check(hl, []byte("CONNECT"))
		check(sl, []byte{5, 2, 0, 1})
		first := d.Snapshot()
		require.Equal(t, Snapshot{HTTP: 1, SOCKS: 1}, first)

		require.NoError(t, sl.Close())
		_, err = sl.Accept()
		require.ErrorIs(t, err, net.ErrClosed)
		for _, b := range [][]byte{nil, {5}} {
			left, right := net.Pipe()
			base.in <- left
			if b != nil {
				_, err = right.Write(b)
				require.NoError(t, err)
				_, err = right.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.EOF)
			}
			_ = right.Close()
		}
		synctest.Wait()
		require.Equal(t, Snapshot{HTTP: 1, SOCKS: 1, Unavailable: 1, ReadErrors: 1}, d.Snapshot())
		require.Equal(t, Snapshot{HTTP: 1, SOCKS: 1}, first)
		require.NoError(t, hl.Close())
		<-base.stop
	})
}

func TestMuxShutdown(t *testing.T) {
	for _, tc := range []struct {
		name                string
		firstByte, upstream bool
	}{
		{"silent", false, false},
		{"pending delivery", true, false},
		{"accept error", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base, mux := testMux()
				synctest.Wait() // no registration when Accept first blocks
				l, err := mux.ListenHTTP()
				require.NoError(t, err)
				d := EnableDiagnostics(l)
				left, right := net.Pipe()
				defer right.Close()
				base.in <- left
				if tc.firstByte {
					_, err = right.Write([]byte("G"))
					require.NoError(t, err)
				}
				synctest.Wait()
				if tc.upstream {
					close(base.fail)
				} else {
					var wg sync.WaitGroup
					for range 8 {
						wg.Go(func() { _ = l.Close() })
					}
					wg.Wait()
				}
				<-base.stop
				synctest.Wait()
				_, err = right.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.EOF)
				require.Equal(t, Snapshot{Unavailable: 1}, d.Snapshot())
				if tc.upstream {
					_, err = l.Accept()
					require.ErrorIs(t, err, errStopped)
				}
				_, err = l.Accept()
				require.ErrorIs(t, err, net.ErrClosed)
				_, err = mux.ListenHTTP()
				require.ErrorIs(t, err, net.ErrClosed)
			})
		})
	}
}

func TestMuxDeliveredConnectionSurvivesClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, mux := testMux()
		l, err := mux.ListenSOCKS()
		require.NoError(t, err)
		left, right := net.Pipe()
		defer right.Close()
		base.in <- left
		_, err = right.Write([]byte{5})
		require.NoError(t, err)
		conn, err := l.Accept()
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, l.Close())
		<-base.stop
		go func() { _, _ = right.Write([]byte{9}) }()
		results := make(chan byte, 2)
		for range 2 {
			go func() {
				var b [1]byte
				_, _ = io.ReadFull(conn, b[:])
				results <- b[0]
			}()
		}
		got := []byte{<-results, <-results}
		require.ElementsMatch(t, []byte{5, 9}, got)
	})
}

func TestMuxListenerSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, mux := testMux()
		hl, err := mux.ListenHTTP()
		require.NoError(t, err)
		defer func() { _ = hl.Close() }()
		sl, err := mux.ListenSOCKS()
		require.NoError(t, err)
		defer func() { _ = sl.Close() }()

		// A connection already waiting for a byte when diagnostics start
		// must not contribute to any lifecycle or routing counter.
		for i := range 3 {
			left, right := net.Pipe()
			defer func() { _ = right.Close() }()
			base.in <- left
			synctest.Wait()
			if i == 0 {
				require.Zero(t, SnapshotListener(hl))
				EnableDiagnostics(sl)
			}
			if i == 1 {
				_, err = right.Write([]byte{5})
				require.NoError(t, err)
			}
		}
		synctest.Wait()
		first := SnapshotListener(hl)
		require.Equal(t, ListenerSnapshot{Accepted: 2, Pending: 2}, first)
		require.NoError(t, hl.Close())
		close(base.fail)
		<-base.stop
		// A retired protocol must not consume the live protocol's error.
		for range 8 {
			_, err = hl.Accept()
			require.ErrorIs(t, err, net.ErrClosed)
		}
		_, err = sl.Accept()
		require.ErrorIs(t, err, errStopped)
		require.Equal(t, ListenerSnapshot{
			Snapshot: Snapshot{Unavailable: 2}, Accepted: 2, AcceptErrors: 1,
		}, SnapshotListener(sl))
		require.Equal(t, uint64(2), first.Pending)
		require.Zero(t, SnapshotListener(base))
	})
}

func TestMuxConcurrentAcceptClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, mux := testMux()
		sibling, err := mux.ListenSOCKS()
		require.NoError(t, err)
		defer func() { _ = sibling.Close() }()
		d := EnableDiagnostics(sibling)
		for i := range 32 {
			l, err := mux.ListenHTTP()
			require.NoError(t, err)
			left, right := net.Pipe()
			base.in <- left
			_, err = right.Write([]byte("G"))
			require.NoError(t, err)
			synctest.Wait()

			var wg sync.WaitGroup
			wg.Go(func() { _ = l.Close() })
			wg.Go(func() { _ = SnapshotListener(l) })
			conn, err := l.Accept()
			wg.Wait()
			if err == nil {
				// A completed handoff survives the protocol closing.
				go func() { _, _ = right.Write([]byte("E")) }()
				var buf [2]byte
				_, err = io.ReadFull(conn, buf[:])
				require.NoError(t, err)
				require.Equal(t, "GE", string(buf[:]))
				require.NoError(t, conn.Close())
			} else {
				require.ErrorIs(t, err, net.ErrClosed)
				require.Nil(t, conn)
			}
			_, err = right.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			_ = right.Close()
			_, err = l.Accept()
			require.ErrorIs(t, err, net.ErrClosed)
			s := d.Snapshot()
			require.Equal(t, uint64(i+1), s.HTTP+s.Unavailable)
			require.Zero(t, SnapshotListener(sibling).Pending)
		}
	})
}
