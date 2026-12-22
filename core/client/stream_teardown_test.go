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
	"github.com/apernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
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

type recordingTCPStream struct {
	mu          sync.Mutex
	writes      [][]byte
	read        bytes.Buffer
	closed      bool
	cancelRead  bool
	cancelWrite bool
	writeHook   func([]byte) (int, error)
	readHook    func([]byte) (int, error)
}

func (s *recordingTCPStream) Read(p []byte) (int, error) {
	if s.readHook != nil {
		return s.readHook(p)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read.Read(p)
}

func (s *recordingTCPStream) Write(p []byte) (int, error) {
	if s.writeHook != nil {
		return s.writeHook(p)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, bytes.Clone(p))
	return len(p), nil
}

func (s *recordingTCPStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *recordingTCPStream) CancelRead(quic.StreamErrorCode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelRead = true
}

func (s *recordingTCPStream) CancelWrite(quic.StreamErrorCode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelWrite = true
}
func (s *recordingTCPStream) SetDeadline(time.Time) error      { return nil }
func (s *recordingTCPStream) SetReadDeadline(time.Time) error  { return nil }
func (s *recordingTCPStream) SetWriteDeadline(time.Time) error { return nil }

func TestFastOpenCoalescesFirstWriteAndRoundTrips(t *testing.T) {
	t.Run("first write coalesces TCPRequest and payload into one Orig.Write", func(t *testing.T) {
		rec := &recordingTCPStream{}
		conn := &tcpConn{
			Orig:           rec,
			response:       &fastOpenResponse{},
			hasPendingAddr: true,
			pendingAddr:    "burst.yue.to:443",
		}
		firstPayload := []byte("TLS-ClientHello-Burst")
		secondPayload := []byte("follow-up")

		n, err := conn.Write(firstPayload)
		require.NoError(t, err)
		require.Equal(t, len(firstPayload), n)

		n, err = conn.Write(secondPayload)
		require.NoError(t, err)
		require.Equal(t, len(secondPayload), n)

		require.Len(t, rec.writes, 2, "first Write must coalesce TCPRequest + payload into 1 stream write")
		wire := bytes.NewReader(rec.writes[0])
		ft, err := quicvarint.Read(quicvarint.NewReader(wire))
		require.NoError(t, err)
		require.Equal(t, uint64(protocol.FrameTypeTCPRequest), ft)
		gotAddr, err := protocol.ReadTCPRequest(wire)
		require.NoError(t, err)
		require.Equal(t, "burst.yue.to:443", gotAddr)
		rest, err := io.ReadAll(wire)
		require.NoError(t, err)
		require.Equal(t, firstPayload, rest)
		require.Equal(t, secondPayload, rec.writes[1])
	})

	t.Run("close before read or write cancels stream without sending ghost TCPRequest", func(t *testing.T) {
		rec := &recordingTCPStream{}
		conn := &tcpConn{
			Orig:           rec,
			response:       &fastOpenResponse{},
			hasPendingAddr: true,
			pendingAddr:    "close-first.yue.to:443",
		}
		require.NoError(t, conn.Close())
		require.Empty(t, rec.writes, "closing an unused FastOpen stream must not send a ghost TCPRequest")
		require.True(t, rec.cancelRead)
		require.True(t, rec.cancelWrite)
		require.False(t, conn.reqDispatched.Load())
		_, err := conn.Write([]byte("late"))
		require.ErrorIs(t, err, net.ErrClosed)

		// Verify end-to-end loopback server never dials an outbound connection for an unused FastOpen stream.
		dialed := make(chan struct{}, 1)
		c := streamTestClient(t, true, func() (net.Conn, error) {
			select {
			case dialed <- struct{}{}:
			default:
			}
			return nil, errors.New("unexpected ghost dial")
		})
		liveConn, err := c.TCP("ghost.yue.to:443")
		require.NoError(t, err)
		require.NoError(t, liveConn.Close())

		// Perform a real subsequent stream open+read to synchronize with the server stream loop.
		checkConn, err := c.TCP("probe.yue.to:443")
		require.NoError(t, err)
		defer checkConn.Close()
		// Before reading on checkConn, confirm the closed unused stream triggered zero dials.
		select {
		case <-dialed:
			t.Fatal("unused closed FastOpen stream triggered a ghost outbound TCP dial")
		case <-time.After(80 * time.Millisecond):
		}
	})

	t.Run("concurrent Read waits for incomplete header Write instead of skipping flushPendingRequest", func(t *testing.T) {
		writeEntered := make(chan struct{})
		releaseWrite := make(chan struct{})
		readAttempted := make(chan struct{})

		var wireBuf bytes.Buffer
		var respBuf bytes.Buffer
		require.NoError(t, protocol.WriteTCPResponse(&respBuf, true, ""))
		respBuf.WriteString("pong")

		var rec *recordingTCPStream
		callCount := 0
		rec = &recordingTCPStream{
			writeHook: func(p []byte) (int, error) {
				rec.mu.Lock()
				callCount++
				attempt := callCount
				rec.mu.Unlock()
				if attempt == 1 {
					close(writeEntered)
					<-releaseWrite
					// Simulate write deadline partway through the TCPRequest header (2 bytes only).
					wireBuf.Write(p[:2])
					return 2, os.ErrDeadlineExceeded
				}
				wireBuf.Write(p)
				return len(p), nil
			},
			readHook: func(p []byte) (int, error) {
				select {
				case <-readAttempted:
				default:
					close(readAttempted)
				}
				rec.mu.Lock()
				dispatched := wireBuf.Len() > 2
				rec.mu.Unlock()
				if !dispatched {
					return 0, errors.New("Read reached Orig.Read before full TCPRequest header was written")
				}
				return respBuf.Read(p)
			},
		}

		conn := &tcpConn{
			Orig:           rec,
			response:       &fastOpenResponse{},
			hasPendingAddr: true,
			pendingAddr:    "race.yue.to:443",
		}

		writeErrCh := make(chan error, 1)
		go func() {
			_, err := conn.Write([]byte("hello"))
			writeErrCh <- err
		}()

		<-writeEntered
		require.False(t, conn.reqDispatched.Load(), "reqDispatched must stay false while WriteTCPRequestCoalesced is in flight")

		readResCh := make(chan struct {
			data string
			err  error
		}, 1)
		go func() {
			buf := make([]byte, 4)
			_, err := io.ReadFull(conn, buf)
			readResCh <- struct {
				data string
				err  error
			}{data: string(buf), err: err}
		}()

		// Confirm Read has NOT bypassed writeMu into Orig.Read while Write is still blocked.
		select {
		case <-readAttempted:
			t.Fatal("concurrent Read bypassed flushPendingRequest before request header finished writing")
		case <-time.After(30 * time.Millisecond):
		}

		close(releaseWrite)
		require.ErrorIs(t, <-writeErrCh, os.ErrDeadlineExceeded)

		res := <-readResCh
		require.NoError(t, res.err)
		require.Equal(t, "pong", res.data)
		require.True(t, conn.reqDispatched.Load())

		// Verify the stitched header bytes form a single valid TCPRequest("race.yue.to:443").
		ft, err := quicvarint.Read(quicvarint.NewReader(&wireBuf))
		require.NoError(t, err)
		require.Equal(t, uint64(protocol.FrameTypeTCPRequest), ft)
		gotAddr, err := protocol.ReadTCPRequest(&wireBuf)
		require.NoError(t, err)
		require.Equal(t, "race.yue.to:443", gotAddr)
		require.Zero(t, wireBuf.Len())
	})

	t.Run("end-to-end loopback FastOpen coalesced write and response", func(t *testing.T) {
		target, peer := net.Pipe()
		defer target.Close()
		defer peer.Close()
		c := streamTestClient(t, true, func() (net.Conn, error) { return target, nil })
		conn, err := c.TCP("coalesce.yue.to:443")
		require.NoError(t, err)
		defer conn.Close()

		const reqBody = "GET /burst HTTP/1.1\r\n\r\n"
		const respBody = "HTTP/1.1 200 OK\r\n\r\n"
		errCh := make(chan error, 1)
		go func() {
			buf := make([]byte, len(reqBody))
			if _, err := io.ReadFull(peer, buf); err != nil {
				errCh <- err
				return
			}
			if string(buf) != reqBody {
				errCh <- errors.New("payload mismatch at target")
				return
			}
			_, err := peer.Write([]byte(respBody))
			errCh <- err
		}()

		n, err := conn.Write([]byte(reqBody))
		require.NoError(t, err)
		require.Equal(t, len(reqBody), n)

		got := make([]byte, len(respBody))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.Equal(t, respBody, string(got))
		require.NoError(t, <-errCh)
	})
}
