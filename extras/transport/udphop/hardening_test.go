package udphop

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func testHopConn(conn net.PacketConn) *udpHopPacketConn {
	u := &udpHopPacketConn{
		Addr: &UDPHopAddr{}, Addrs: []net.Addr{&net.UDPAddr{}},
		currentConn: conn, closeChan: make(chan struct{}),
		recvQueue: make(chan *udpPacket, 1),
		timeouts:  make(chan readTimeout),
		bufPool:   sync.Pool{New: func() any { return make([]byte, udpBufferSize+1) }},
	}
	u.updateReadDeadline(time.Time{})
	return u
}

func TestHopRejectsMissingDestination(t *testing.T) {
	for _, addr := range []*UDPHopAddr{nil, {}} {
		called := false
		_, err := NewUDPHopPacketConn(addr, HopIntervalConfig{}, func() (net.PacketConn, error) {
			called = true
			return nil, io.EOF
		})
		require.Error(t, err)
		require.False(t, called)
	}
}

type blockedWriter struct {
	stubPacketConn
	stop chan struct{}
}

func (c *blockedWriter) WriteTo([]byte, net.Addr) (int, error) {
	<-c.stop
	return 0, net.ErrClosed
}

func (c *blockedWriter) Close() error {
	close(c.stop)
	return nil
}

func TestHopCloseUnblocksWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &blockedWriter{stop: make(chan struct{})}
		u := testHopConn(conn)
		result := make(chan error, 1)
		go func() {
			_, err := u.WriteTo([]byte{1}, nil)
			result <- err
		}()
		synctest.Wait()
		if !u.connMutex.TryLock() {
			close(conn.stop)
			t.Fatal("写阻塞时无法关闭连接")
		}
		u.connMutex.Unlock()
		require.NoError(t, u.Close())
		require.ErrorIs(t, <-result, net.ErrClosed)
		require.NoError(t, u.Close())
	})
}

func TestHopCloseReleasesFullErrorQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &stubPacketConn{readResults: []readResult{{err: io.EOF}}}
		u := testHopConn(conn)
		u.recvQueue <- &udpPacket{}
		done := make(chan struct{})
		go func() {
			u.recvLoop(conn, nil)
			close(done)
		}()
		synctest.Wait()
		require.NoError(t, u.Close())
		synctest.Wait()
		select {
		case <-done:
		default:
			<-u.recvQueue
			t.Fatal("关闭后接收循环仍在等待队列")
		}
		_, _, err := u.ReadFrom(nil)
		require.ErrorIs(t, err, net.ErrClosed)
	})
}

type scriptedConn struct {
	stubPacketConn
	read func([]byte) (int, net.Addr, error)
}

func (c *scriptedConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return c.read(b)
}

func TestHopReadErrorsAndBounds(t *testing.T) {
	for _, tc := range []struct {
		n       int
		err     error
		wantN   int
		wantErr error
	}{
		{-1, nil, 0, io.ErrShortBuffer},
		{udpBufferSize + 2, nil, 0, io.ErrShortBuffer},
		{0, io.ErrUnexpectedEOF, 0, io.ErrUnexpectedEOF},
		{2, io.ErrUnexpectedEOF, 2, io.ErrUnexpectedEOF},
		{0, fmt.Errorf("读取失败: %w", timeoutError{}), 0, nil},
	} {
		conn := &scriptedConn{}
		conn.read = func(b []byte) (int, net.Addr, error) {
			conn.read = func([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
			copy(b, "ok")
			return tc.n, nil, tc.err
		}
		u := testHopConn(conn)
		go u.recvLoop(conn, nil)
		b := make([]byte, 2)
		n, _, err := u.ReadFrom(b)
		if tc.wantErr == nil {
			require.ErrorIs(t, err, tc.err)
		} else {
			require.ErrorIs(t, err, tc.wantErr)
		}
		require.Equal(t, tc.wantN, n)
		if n > 0 {
			require.Equal(t, "ok", string(b))
		}
	}
}

func TestHopCloseDuringListen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := testHopConn(&stubPacketConn{})
		next := &stubPacketConn{}
		resume := make(chan struct{})
		u.ListenUDPFunc = func() (net.PacketConn, error) {
			<-resume
			return next, nil
		}
		go u.hop(time.Second)
		synctest.Wait()
		if !u.connMutex.TryLock() {
			close(resume)
			t.Fatal("新连接建立时关闭被阻塞")
		}
		u.connMutex.Unlock()
		require.NoError(t, u.Close())
		close(resume)
		synctest.Wait()
		require.True(t, next.closed)
	})
}

type shortWriter struct{ stubPacketConn }

func (*shortWriter) WriteTo([]byte, net.Addr) (int, error) { return 0, nil }

func TestHopDiagnostics(t *testing.T) {
	conn := &stubPacketConn{}
	u := testHopConn(conn)
	_, err := u.WriteTo(nil, nil)
	require.NoError(t, err)
	require.Equal(t, DiagnosticSnapshot{}, Diagnostics())
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	conn.readResults = []readResult{{n: 3}, {n: 1}}
	u.recvLoop(conn, nil)
	b := make([]byte, 2)
	n, _, err := u.ReadFrom(b)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, "pa", string(b))
	conn.readResults = []readResult{{err: timeoutError{}}, {err: io.EOF}}
	go u.recvLoop(conn, nil)
	_, _, err = u.ReadFrom(nil)
	require.ErrorIs(t, err, timeoutError{})
	_, _, err = u.ReadFrom(nil)
	require.ErrorIs(t, err, io.EOF)
	_, err = u.WriteTo(nil, nil)
	require.NoError(t, err)
	u.ListenUDPFunc = func() (net.PacketConn, error) { return nil, io.EOF }
	u.hop(time.Second)
	u.ListenUDPFunc = func() (net.PacketConn, error) { return &shortWriter{}, nil }
	u.hop(time.Second)
	_, err = u.WriteTo([]byte{1}, nil)
	require.ErrorIs(t, err, io.ErrShortWrite)
	require.NoError(t, u.Close())
	_, err = u.WriteTo(nil, nil)
	require.ErrorIs(t, err, net.ErrClosed)
	require.Equal(t, DiagnosticSnapshot{Queued: 1, QueueFull: 1, ReadTimeouts: 1, ReadErrors: 1, Written: 1, WriteErrors: 2, Hops: 1, HopErrors: 1}, Diagnostics())
}

func TestHopDatagramLimit(t *testing.T) {
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	lengths := []int{udpBufferSize + 1, udpBufferSize}
	conn := &scriptedConn{read: func(p []byte) (int, net.Addr, error) {
		if len(lengths) == 0 {
			return 0, nil, net.ErrClosed
		}
		n := lengths[0]
		lengths = lengths[1:]
		return min(n, len(p)), nil, nil
	}}
	u := testHopConn(conn)
	u.recvLoop(conn, nil)
	require.Len(t, u.recvQueue, 1)
	n, _, err := u.ReadFrom(make([]byte, udpBufferSize+1))
	require.NoError(t, err)
	require.Equal(t, udpBufferSize, n)
	require.Equal(t, DiagnosticSnapshot{Oversized: 1, Queued: 1}, Diagnostics())
}

func TestHopTimeoutResetAndRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &stubPacketConn{readResults: []readResult{{err: timeoutError{}}, {err: timeoutError{}}, {n: 1}}}
		u := testHopConn(conn)
		require.NoError(t, u.SetReadDeadline(time.Now()))
		go u.recvLoop(conn, nil)
		synctest.Wait()
		require.Empty(t, u.recvQueue)
		_, _, err := u.ReadFrom(nil)
		require.ErrorIs(t, err, timeoutError{})
		synctest.Wait()
		require.NoError(t, u.SetDeadline(time.Time{}))
		synctest.Wait()
		n, _, err := u.ReadFrom(make([]byte, 1))
		require.NoError(t, err)
		require.Equal(t, 1, n)
		u.recvQueue <- &udpPacket{}
		u.currentStop = make(chan struct{})
		conn.readResults = []readResult{{err: io.EOF}}
		done := make(chan struct{})
		go func(stop <-chan struct{}) { u.recvLoop(conn, stop); close(done) }(u.currentStop)
		synctest.Wait()
		u.ListenUDPFunc = func() (net.PacketConn, error) { return &stubPacketConn{}, nil }
		u.hop(time.Second)
		u.hop(time.Second)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("轮换后旧连接仍在等待队列")
		}
		require.NoError(t, u.Close())
	})
}

func TestHopDiscardsTimeoutAfterReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resume := make(chan struct{})
		conn := &scriptedConn{}
		conn.read = func([]byte) (int, net.Addr, error) {
			<-resume
			conn.read = func(p []byte) (int, net.Addr, error) {
				conn.read = func([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
				return copy(p, "a"), nil, nil
			}
			return 0, nil, timeoutError{}
		}
		u := testHopConn(conn)
		require.NoError(t, u.SetReadDeadline(time.Now()))
		go u.recvLoop(conn, nil)
		synctest.Wait()
		require.NoError(t, u.SetReadDeadline(time.Time{}))
		close(resume)
		synctest.Wait()
		n, _, err := u.ReadFrom(make([]byte, 1))
		require.NoError(t, err)
		require.Equal(t, 1, n)
	})
}

type failedSocket struct{ stubPacketConn }

func (*failedSocket) SetReadDeadline(time.Time) error { return io.ErrClosedPipe }
func (c *failedSocket) Close() error                  { _ = c.stubPacketConn.Close(); return io.ErrUnexpectedEOF }

func TestHopSocketFailures(t *testing.T) {
	_, err := NewUDPHopPacketConn(&UDPHopAddr{Ports: []uint16{1}}, HopIntervalConfig{}, func() (net.PacketConn, error) { return nil, nil })
	require.Error(t, err)
	current := &stubPacketConn{}
	u := testHopConn(current)
	prev := &failedSocket{}
	u.prevConn = prev
	require.ErrorIs(t, u.SetReadDeadline(time.Unix(1, 0)), io.ErrClosedPipe)
	require.Len(t, current.setReadDeadlineCalls, 1)
	next := &failedSocket{}
	u.ListenUDPFunc = func() (net.PacketConn, error) { return next, nil }
	u.hop(time.Second)
	require.True(t, next.closed)
	require.False(t, prev.closed)
	require.Same(t, current, u.currentConn)
	require.ErrorIs(t, u.Close(), io.ErrUnexpectedEOF)
	require.True(t, current.closed)
	require.NoError(t, u.Close())
}
