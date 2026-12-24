package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type tcpEvents struct {
	EventLogger
	err error
}

func (*tcpEvents) TCPRequest(net.Addr, string, string)           {}
func (e *tcpEvents) TCPError(_ net.Addr, _, _ string, err error) { e.err = err }

type responseStream struct {
	memTCPStream
	response bytes.Buffer
	writeErr error
}

func (s *responseStream) Write(p []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return s.response.Write(p)
}

func TestTCPDialErrorResponse(t *testing.T) {
	const secret = "private-token"
	dialErr := errors.New("upstream refused " + secret)
	for _, tc := range []struct {
		name     string
		outbound *staticTCPOutbound
	}{
		{"dial_error", &staticTCPOutbound{err: dialErr}},
		{"nil_connection", &staticTCPOutbound{}},
		{"typed_nil_connection", &staticTCPOutbound{conn: (*net.TCPConn)(nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &tcpEvents{}
			stream := &responseStream{}
			stream.reset(encodeTCPRequestBody("target:443"))
			h := h3sHandler{config: &Config{Outbound: tc.outbound, EventLogger: events}}
			h.handleTCPStream(context.Background(), stream, secret)
			require.True(t, stream.closed)
			ok, message, err := protocol.ReadTCPResponse(&stream.response)
			require.NoError(t, err)
			require.False(t, ok)
			require.Equal(t, "Failed to connect", message)
			require.Error(t, events.err)
			if tc.outbound.err != nil {
				require.ErrorIs(t, events.err, dialErr)
			}
		})
	}
}

type putbackTarget struct {
	*nopEOFConn
	n   int
	err error
}

func (c *putbackTarget) Write([]byte) (int, error) {
	return c.n, c.err
}

func TestTCPInitialWriteFailure(t *testing.T) {
	writeErr := errors.New("write failed")
	for _, tc := range []struct {
		name     string
		n        int
		writeErr error
		wantErr  error
		wantTx   uint64
	}{
		{"partial", 2, writeErr, writeErr, 2},
		{"short", 1, nil, io.ErrShortWrite, 1},
		{"negative", -1, nil, io.ErrShortWrite, 0},
		{"oversize", 5, nil, io.ErrShortWrite, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := &putbackTarget{newNopEOFConn(1), tc.n, tc.writeErr}
			events := &tcpEvents{}
			logger := &traceAuditLogger{}
			h := h3sHandler{config: &Config{
				Outbound:    &staticTCPOutbound{conn: target},
				RequestHook: &staticRequestHook{putback: []byte("data")},
				EventLogger: events, TrafficLogger: logger,
			}}
			stream := &memTCPStream{ctx: context.Background()}
			stream.reset(append(encodeTCPRequestBody("target:443"), 'x'))
			h.handleTCPStream(context.Background(), stream, "u")
			require.ErrorIs(t, events.err, tc.wantErr)
			require.True(t, stream.closed)
			require.Equal(t, StreamStateClosed, logger.stateAtUntrace)
			require.Equal(t, tc.wantTx, logger.lastStats.Tx.Load())
			require.Zero(t, logger.calls.Load())
			expectTrafficSignal(t, target.ready, "target close")
		})
	}
}

func TestTCPResponseWriteFailure(t *testing.T) {
	target := newNopEOFConn(1)
	events := &tcpEvents{}
	h := h3sHandler{config: &Config{
		Outbound:    &staticTCPOutbound{conn: target},
		EventLogger: events,
	}}
	stream := &responseStream{writeErr: io.ErrClosedPipe}
	stream.reset(append(encodeTCPRequestBody("target:443"), 'x'))
	h.handleTCPStream(context.Background(), stream, "u")
	require.ErrorIs(t, events.err, io.ErrClosedPipe)
	require.True(t, stream.closed)
	require.Zero(t, target.written.Load())
	expectTrafficSignal(t, target.ready, "target close")
}
