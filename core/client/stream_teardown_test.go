package client

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/server"
)

type tcpTestOutbound struct {
	server.Outbound
	dial func() (net.Conn, error)
}

func (o tcpTestOutbound) TCP(*server.RequestInfo, string) (net.Conn, error) {
	return o.dial()
}

func streamTestClient(t *testing.T, fast bool, dial func() (net.Conn, error)) *clientImpl {
	t.Helper()
	cfg, err := loopbackServer(t, &server.Config{
		Authenticator: testAuthenticator{},
		Outbound:      tcpTestOutbound{dial: dial},
		// A small fixed window lets tests exercise backpressure on loopback.
		QUICConfig: server.QUICConfig{InitialStreamReceiveWindow: 16384, MaxStreamReceiveWindow: 16384},
	})()
	require.NoError(t, err)
	cfg.FastOpen = fast
	c, _, err := NewClient(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c.(*clientImpl)
}

func TestOpenDuringTeardown(t *testing.T) {
	t.Run("detach before reply", func(t *testing.T) { testPendingOpen(t, false) })
	t.Run("close without reply", func(t *testing.T) { testPendingOpen(t, true) })
}

func testPendingOpen(t *testing.T, closeTransport bool) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	target, peer := net.Pipe()
	defer peer.Close()
	defer target.Close()
	c := streamTestClient(t, false, func() (net.Conn, error) {
		close(entered)
		<-release
		return target, nil
	})
	u, err := c.UDP()
	require.NoError(t, err)
	received := make(chan error, 1)
	go func() {
		_, _, err := u.Receive()
		received <- err
	}()
	opened := make(chan error, 1)
	go func() {
		conn, err := c.TCP("test:80")
		if conn != nil {
			_ = conn.Close()
		}
		opened <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("TCP request did not reach outbound")
	}
	if closeTransport {
		// The TCP open must return without waiting for the outbound.
		require.NoError(t, c.Close())
	} else {
		// Freeze between logical detach and physical Close, then deliver a late reply.
		c.stopSessions(CloseClient)
		unblock()
	}
	select {
	case err := <-received:
		require.ErrorIs(t, err, io.EOF)
	case <-time.After(3 * time.Second):
		t.Fatal("UDP receive blocked after detach")
	}
	_, err = c.UDP()
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	select {
	case err := <-opened:
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
	case <-time.After(3 * time.Second):
		t.Fatal("TCP open blocked during teardown")
	}
}

func TestOpenAfterDetach(t *testing.T) {
	c := streamTestClient(t, true, func() (net.Conn, error) { return nil, errors.New("unexpected dial") })
	c.stopSessions(CloseClient)
	require.NoError(t, c.conn.Context().Err())
	conn, err := c.TCP("test:80")
	if conn != nil {
		_ = conn.Close()
	}
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
}

func TestStreamErrorBeforeContextCancellation(t *testing.T) {
	cfg, err := loopbackConfig(t)()
	require.NoError(t, err)
	client, _, err := NewClient(cfg)
	require.NoError(t, err)
	defer client.Close()
	c := client.(*clientImpl)
	// QUIC notifies streams before canceling the connection context.
	lost := &quic.ApplicationError{Remote: true}
	err = c.streamError(lost)
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	require.ErrorIs(t, err, lost)
	reset := &quic.StreamError{Remote: true}
	require.Same(t, reset, c.streamError(reset))
}

func TestFastOpenPartialResponseDeadline(t *testing.T) {
	var response fastOpenResponse
	// Status, message length and part of the message precede the timeout.
	first := io.MultiReader(bytes.NewReader([]byte{0, 2, 'O'}), iotest.ErrReader(os.ErrDeadlineExceeded))
	require.ErrorIs(t, response.read(first), os.ErrDeadlineExceeded)
	rest := bytes.NewReader([]byte{'K', 1, ' ', 'x'})
	require.NoError(t, response.read(rest))
	require.NoError(t, response.read(rest))
	require.Equal(t, 1, rest.Len(), "must leave application data untouched")
}

func TestFastOpenConcurrentRead(t *testing.T) {
	target, peer := net.Pipe()
	defer target.Close()
	defer peer.Close()
	c := streamTestClient(t, true, func() (net.Conn, error) { return target, nil })
	conn, err := c.TCP("test:80")
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	require.NoError(t, peer.SetWriteDeadline(time.Now().Add(3*time.Second)))
	const payload = "abcdefgh"
	reads := make(chan byte, len(payload))
	var wg sync.WaitGroup
	for range len(payload) {
		wg.Go(func() {
			var buf [1]byte
			if _, err := io.ReadFull(conn, buf[:]); err != nil {
				t.Errorf("read: %v", err)
				return
			}
			reads <- buf[0]
		})
	}
	_, err = peer.Write([]byte(payload))
	require.NoError(t, err)
	wg.Wait()
	close(reads)
	var got []byte
	for b := range reads {
		got = append(got, b)
	}
	require.ElementsMatch(t, []byte(payload), got)
}

func TestFastOpenRetryAndRejection(t *testing.T) {
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	c := streamTestClient(t, true, func() (net.Conn, error) {
		<-release
		return nil, errors.New("refused")
	})
	conn, err := c.TCP("test:80")
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(-time.Second)))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	unblock()
	for range 2 {
		_, err = conn.Read(make([]byte, 1))
		require.Equal(t, coreErrs.DialError{Message: "Failed to connect"}, err)
	}
}

func TestStreamCloseInterruptsWrite(t *testing.T) {
	target, peer := net.Pipe()
	defer peer.Close()
	defer target.Close()
	c := streamTestClient(t, false, func() (net.Conn, error) { return target, nil })
	conn, err := c.TCP("test:80")
	require.NoError(t, err)
	// Read one byte to prove the write has started. The remaining data
	// exceeds the peer's receive window and cannot drain into the pipe.
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 512*1024))
		done <- err
	}()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = io.ReadFull(peer, make([]byte, 1))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("write remained blocked after stream close")
	}
	require.True(t, c.Stats().Connected)
}
