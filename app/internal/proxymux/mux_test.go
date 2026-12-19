package proxymux

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/apernet/hysteria/app/v2/internal/proxymux/internal/mocks"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

//go:generate mockery

func testMockListener(t *testing.T, connChan <-chan net.Conn) net.Listener {
	closedChan := make(chan struct{})
	mockListener := mocks.NewMockListener(t)
	mockListener.EXPECT().Accept().RunAndReturn(func() (net.Conn, error) {
		select {
		case <-closedChan:
			return nil, net.ErrClosed
		case conn, ok := <-connChan:
			if !ok {
				panic("unexpected closed channel (connChan)")
			}
			return conn, nil
		}
	})
	mockListener.EXPECT().Close().RunAndReturn(func() error {
		select {
		case <-closedChan:
		default:
			close(closedChan)
		}
		return nil
	})
	return mockListener
}

func testMockConn(t *testing.T, b []byte) net.Conn {
	buf := bytes.NewReader(b)
	isClosed := false
	mockConn := mocks.NewMockConn(t)
	mockConn.EXPECT().Read(mock.Anything).RunAndReturn(func(b []byte) (int, error) {
		if isClosed {
			return 0, net.ErrClosed
		}
		return buf.Read(b)
	})
	mockConn.EXPECT().Close().RunAndReturn(func() error {
		isClosed = true
		return nil
	})
	return mockConn
}

func TestMuxHTTP(t *testing.T) {
	synctest.Test(t, testMuxHTTP)
}

func testMuxHTTP(t *testing.T) {
	connChan := make(chan net.Conn)
	mockListener := testMockListener(t, connChan)
	mockConn := testMockConn(t, []byte("CONNECT example.com:443 HTTP/1.1\r\n\r\n"))

	mux := newMuxListener(mockListener, func() {})
	hl, err := mux.ListenHTTP()
	if !assert.NoError(t, err) {
		return
	}
	sl, err := mux.ListenSOCKS()
	if !assert.NoError(t, err) {
		return
	}

	connChan <- mockConn

	var socksConn, httpConn net.Conn
	var socksErr, httpErr error

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		socksConn, socksErr = sl.Accept()
		wg.Done()
	}()
	go func() {
		httpConn, httpErr = hl.Accept()
		wg.Done()
	}()

	// Dispatch has finished and the other protocol is blocked in Accept.
	synctest.Wait()
	assert.NotNil(t, httpConn)
	assert.NoError(t, socksErr)

	sl.Close()
	hl.Close()

	wg.Wait()

	assert.Nil(t, socksConn)
	assert.ErrorIs(t, socksErr, net.ErrClosed)
	assert.NotNil(t, httpConn)
	httpConn.Close()
	assert.NoError(t, httpErr)

	// Wait for muxListener released
	<-mux.acceptChan
}

func TestMuxSOCKS(t *testing.T) {
	synctest.Test(t, testMuxSOCKS)
}

func testMuxSOCKS(t *testing.T) {
	connChan := make(chan net.Conn)
	mockListener := testMockListener(t, connChan)
	mockConn := testMockConn(t, []byte{0x05, 0x02, 0x00, 0x01}) // SOCKS5 Connect Request: NOAUTH+GSSAPI

	mux := newMuxListener(mockListener, func() {})
	hl, err := mux.ListenHTTP()
	if !assert.NoError(t, err) {
		return
	}
	sl, err := mux.ListenSOCKS()
	if !assert.NoError(t, err) {
		return
	}

	connChan <- mockConn

	var socksConn, httpConn net.Conn
	var socksErr, httpErr error

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		socksConn, socksErr = sl.Accept()
		wg.Done()
	}()
	go func() {
		httpConn, httpErr = hl.Accept()
		wg.Done()
	}()

	synctest.Wait()
	assert.NotNil(t, socksConn)
	assert.NoError(t, httpErr)

	sl.Close()
	hl.Close()

	wg.Wait()

	assert.NotNil(t, socksConn)
	socksConn.Close()
	assert.NoError(t, socksErr)
	assert.Nil(t, httpConn)
	assert.ErrorIs(t, httpErr, net.ErrClosed)

	// Wait for muxListener released
	<-mux.acceptChan
}

func TestConcurrentProtocolRegistration(t *testing.T) {
	for _, tc := range []struct {
		name         string
		listen, peer func(*muxListener) (net.Listener, error)
	}{
		{"http", (*muxListener).ListenHTTP, (*muxListener).ListenSOCKS},
		{"socks", (*muxListener).ListenSOCKS, (*muxListener).ListenHTTP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &muxManager{listeners: make(map[string]*muxListener)}
			ml, err := m.GetOrCreate(testLocalAddress)
			require.NoError(t, err)
			defer ml.base.Close()

			// Keep the mux live while registration races with Close.
			peer, err := tc.peer(ml)
			require.NoError(t, err)
			defer peer.Close()
			old, err := tc.listen(ml)
			require.NoError(t, err)

			var closeErr error
			var results [8]struct {
				listener net.Listener
				err      error
			}
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range results {
				wg.Go(func() {
					<-start
					// One contender always binds after Close. The others can
					// race either the original registration or its replacement.
					if i == 0 {
						closeErr = old.Close()
					}
					results[i].listener, results[i].err = tc.listen(ml)
				})
			}
			close(start)
			during := m.snapshot()
			wg.Wait()
			require.NoError(t, closeErr)
			require.Equal(t, 1, during.ActiveListeners)

			var winner net.Listener
			for _, r := range results {
				if r.err == nil {
					require.Nil(t, winner, "multiple registrations succeeded")
					require.NotNil(t, r.listener)
					winner = r.listener
					continue
				}
				require.Nil(t, r.listener)
				require.ErrorIs(t, r.err, ErrProtocolInUse)
				var op OpErr
				require.ErrorAs(t, r.err, &op)
				require.Equal(t, tc.name, op.Protocol)
				require.Equal(t, "bind-protocol", op.Op)
				require.Equal(t, peer.Addr(), op.Addr)
			}
			require.NotNil(t, winner)
			defer winner.Close()
			require.NoError(t, old.Close())
			conn, err := old.Accept()
			require.Nil(t, conn)
			require.ErrorIs(t, err, net.ErrClosed)
			require.Equal(t, managerSnapshot{ActiveListeners: 1, HTTP: 1, SOCKS: 1}, m.snapshot())
		})
	}
}
