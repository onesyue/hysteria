package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type observedWriteConn struct {
	net.Conn
	started chan struct{}
}

func (c *observedWriteConn) Write(p []byte) (int, error) {
	close(c.started)
	return c.Conn.Write(p)
}

func TestTCPStreamCancellationUnblocksOutbound(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook RequestHook
	}{
		{"copy", nil},
		{"hook putback", &staticRequestHook{putback: []byte("prefix")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, peer := net.Pipe()
			defer peer.Close()
			outbound := &observedWriteConn{Conn: target, started: make(chan struct{})}
			h := &h3sHandler{config: &Config{
				RequestHook: tc.hook,
				Outbound:    &staticTCPOutbound{conn: outbound},
			}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stream := &memTCPStream{ctx: ctx}
			wire := encodeTCPRequestBody("example.com:443")
			if tc.hook == nil {
				wire = append(wire, "payload"...)
			}
			stream.reset(wire)
			done := make(chan struct{})
			go func() {
				h.handleTCPStream(stream, "test")
				close(done)
			}()
			select {
			case <-outbound.started:
			case <-time.After(2 * time.Second):
				t.Fatal("outbound write did not start")
			}
			cancel()
			select {
			case <-done:
				require.True(t, stream.closed)
			case <-time.After(time.Second):
				_ = peer.Close()
				<-done
				t.Fatal("canceled stream waited for an unresponsive outbound")
			}
		})
	}
}

type failingReplyStream struct{ memTCPStream }

func (*failingReplyStream) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type setupEvents struct {
	EventLogger
	requested bool
	err       error
}

func (e *setupEvents) TCPRequest(net.Addr, string, string)         { e.requested = true }
func (e *setupEvents) TCPError(_ net.Addr, _, _ string, err error) { e.err = err }

func TestTCPStreamStopsOnFailedReply(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook RequestHook
	}{
		{"before hook", &staticRequestHook{}},
		{"after dial", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &setupEvents{}
			target, peer := net.Pipe()
			defer peer.Close()
			defer target.Close()
			h := &h3sHandler{config: &Config{
				RequestHook: tc.hook,
				Outbound:    &staticTCPOutbound{conn: target},
				EventLogger: events,
			}}
			stream := &failingReplyStream{memTCPStream{ctx: t.Context()}}
			stream.reset(encodeTCPRequestBody("example.com:443"))
			h.handleTCPStream(stream, "test")
			require.True(t, stream.closed)
			if tc.hook != nil {
				require.False(t, events.requested, "continued to dial after failed hook response")
			} else {
				require.ErrorIs(t, events.err, io.ErrClosedPipe)
				_, err := peer.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.EOF)
			}
		})
	}
}

type partialPutbackConn struct {
	net.Conn
	err error
}

func (c *partialPutbackConn) Write([]byte) (int, error) { return 1, c.err }

func TestTCPStreamStopsOnIncompletePutback(t *testing.T) {
	for _, tc := range []struct {
		name           string
		writeErr, want error
	}{
		{"short write", nil, io.ErrShortWrite},
		{"write error", io.ErrClosedPipe, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &setupEvents{}
			logger := &traceAuditLogger{}
			target, peer := net.Pipe()
			defer peer.Close()
			defer target.Close()
			h := &h3sHandler{config: &Config{
				RequestHook:   &staticRequestHook{putback: []byte("prefix")},
				Outbound:      &staticTCPOutbound{conn: &partialPutbackConn{target, tc.writeErr}},
				EventLogger:   events,
				TrafficLogger: logger,
			}}
			stream := &memTCPStream{ctx: t.Context()}
			stream.reset(append(encodeTCPRequestBody("example.com:443"), "payload"...))
			h.handleTCPStream(stream, "test")
			require.True(t, stream.closed)
			require.ErrorIs(t, events.err, tc.want)
			require.EqualValues(t, 1, logger.lastStats.Tx.Load())
			require.Zero(t, logger.tx.Load())
		})
	}
}
