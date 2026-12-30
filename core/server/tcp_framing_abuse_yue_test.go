package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

// chunkedTCPStream is the post-frame-type body handleTCPStream reads, delivered
// a few bytes at a time and without io.ByteReader. *utils.QStream does not
// implement io.ByteReader, so a bytes.Reader would take a different varint path
// than production.
type chunkedTCPStream struct {
	id       quic.StreamID
	ctx      context.Context
	r        *budgetChunkReader
	response []byte
	closed   bool
}

func (s *chunkedTCPStream) StreamID() quic.StreamID    { return s.id }
func (s *chunkedTCPStream) Context() context.Context   { return s.ctx }
func (s *chunkedTCPStream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *chunkedTCPStream) Write(p []byte) (int, error) {
	s.response = append(s.response, p...)
	return len(p), nil
}
func (s *chunkedTCPStream) Close() error                     { s.closed = true; return nil }
func (s *chunkedTCPStream) SetReadDeadline(time.Time) error  { return nil }
func (s *chunkedTCPStream) SetWriteDeadline(time.Time) error { return nil }
func (s *chunkedTCPStream) SetDeadline(time.Time) error      { return nil }

// budgetChunkReader returns at most chunk bytes per Read. Once limit bytes
// have been consumed (limit > 0), further reads report overread instead of
// serving the bait tail behind a rejected length prefix.
type budgetChunkReader struct {
	b        []byte
	i        int
	chunk    int
	limit    int
	overread atomic.Bool
}

func (r *budgetChunkReader) Read(p []byte) (int, error) {
	if r.limit > 0 && r.i >= r.limit {
		r.overread.Store(true)
		return 0, io.ErrUnexpectedEOF
	}
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := r.chunk
	if n <= 0 {
		n = 1
	}
	if n > len(p) {
		n = len(p)
	}
	if remain := len(r.b) - r.i; n > remain {
		n = remain
	}
	if r.limit > 0 && r.i+n > r.limit {
		n = r.limit - r.i
	}
	copy(p[:n], r.b[r.i:r.i+n])
	r.i += n
	return n, nil
}

func putVarintWidth(dst []byte, v uint64, width int) []byte {
	switch width {
	case 1:
		return append(dst, byte(v))
	case 2:
		return append(dst, byte(v>>8)|0x40, byte(v))
	case 4:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	case 8:
		return append(dst,
			byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		panic("varint width")
	}
}

func withBait(prefix, bait []byte) (body []byte, limit int) {
	body = make([]byte, len(prefix)+len(bait))
	copy(body, prefix)
	copy(body[len(prefix):], bait)
	return body, len(prefix)
}

type framingOutbound struct {
	dials atomic.Int32
	addr  atomic.Value
}

func (o *framingOutbound) TCP(_ *RequestInfo, addr string) (net.Conn, error) {
	o.dials.Add(1)
	o.addr.Store(addr)
	return nil, errors.New("dial refused")
}

func (o *framingOutbound) UDP(*RequestInfo, string) (UDPConn, error) {
	return nil, errors.New("unexpected udp")
}

func (o *framingOutbound) CheckUDP(*RequestInfo, string) error { return nil }

type framingEvents struct {
	requests atomic.Int32
	errors   atomic.Int32
}

func (e *framingEvents) Connect(net.Addr, string, uint64)            {}
func (e *framingEvents) Disconnect(net.Addr, string, error)          {}
func (e *framingEvents) TCPRequest(net.Addr, string, string)         { e.requests.Add(1) }
func (e *framingEvents) TCPError(net.Addr, string, string, error)    { e.errors.Add(1) }
func (e *framingEvents) UDPRequest(net.Addr, string, uint32, string) {}
func (e *framingEvents) UDPError(net.Addr, string, uint32, error)    {}

func newFramingHandler(ob *framingOutbound, events *framingEvents, logger *meterLogger) *h3sHandler {
	return &h3sHandler{config: &Config{
		Outbound:      ob,
		EventLogger:   events,
		TrafficLogger: logger,
	}}
}

// Malformed TCP request bodies must close the stream before any dial, event,
// traffic account update, or TCP response. The bait tail sits past the legal
// prefix so a reader that honors the oversized length is observable.
func TestHandleTCPStreamRejectsMalformedFrames(t *testing.T) {
	bait := make([]byte, 64)
	for i := range bait {
		bait[i] = 0xa5
	}
	addr := []byte("h:1")
	overAddr := uint64(protocol.MaxAddressLength + 1)
	overPad := uint64(protocol.MaxPaddingLength + 1)

	zero, zeroN := withBait([]byte{0}, bait)
	wide2, wide2N := withBait(putVarintWidth(nil, overAddr, 2), bait)
	wide8, wide8N := withBait(putVarintWidth(nil, overAddr, 8), bait)
	padPrefix := append(putVarintWidth(nil, uint64(len(addr)), 1), addr...)
	padPrefix = putVarintWidth(padPrefix, overPad, 2)
	padded, padN := withBait(padPrefix, bait)
	truncatedAddr := append(putVarintWidth(nil, 50, 2), []byte("short")...)
	truncatedVarint := []byte{0xc0}
	truncatedMax := append(putVarintWidth(nil, protocol.MaxAddressLength, 2), []byte("short")...)

	cases := []struct {
		name  string
		body  []byte
		limit int
	}{
		{name: "zero_address_length", body: zero, limit: zeroN},
		{name: "oversized_address_2byte", body: wide2, limit: wide2N},
		{name: "oversized_address_8byte", body: wide8, limit: wide8N},
		{name: "oversized_padding", body: padded, limit: padN},
		{name: "truncated_address", body: truncatedAddr},
		{name: "truncated_varint", body: truncatedVarint},
		{name: "truncated_max_address", body: truncatedMax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ob := &framingOutbound{}
			events := &framingEvents{}
			logger := &meterLogger{optOut: true}
			stream := &chunkedTCPStream{
				id:  1,
				ctx: context.Background(),
				r:   &budgetChunkReader{b: tc.body, chunk: 1, limit: tc.limit},
			}
			newFramingHandler(ob, events, logger).handleTCPStream(context.Background(), stream, "user")

			require.True(t, stream.closed)
			require.Empty(t, stream.response)
			require.False(t, stream.r.overread.Load(), "reader continued past the rejected length prefix")
			require.Zero(t, ob.dials.Load())
			require.Zero(t, events.requests.Load())
			require.Zero(t, events.errors.Load())
			require.Zero(t, logger.calls.Load())
			require.Zero(t, logger.tx.Load())
			require.Zero(t, logger.rx.Load())
		})
	}
}

// A valid request split into single-byte reads still dials, and the response
// the handler writes stays inside the protocol message cap.
func TestHandleTCPStreamChunkedValidFrameDialsAndResponds(t *testing.T) {
	const target = "example.com:443"
	ob := &framingOutbound{}
	events := &framingEvents{}
	logger := &meterLogger{optOut: true}
	stream := &chunkedTCPStream{
		id:  3,
		ctx: context.Background(),
		r:   &budgetChunkReader{b: encodeTCPRequestBody(target), chunk: 1},
	}
	newFramingHandler(ob, events, logger).handleTCPStream(context.Background(), stream, "user")

	require.True(t, stream.closed)
	require.Equal(t, int32(1), ob.dials.Load())
	require.Equal(t, target, ob.addr.Load())
	require.Equal(t, int32(1), events.requests.Load())
	require.Equal(t, int32(1), events.errors.Load())
	require.Zero(t, logger.calls.Load())

	parsed := &budgetChunkReader{b: stream.response, chunk: 1}
	ok, message, err := protocol.ReadTCPResponse(parsed)
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "Failed to connect", message)
	require.LessOrEqual(t, len(message), protocol.MaxMessageLength)
	require.False(t, parsed.overread.Load())
}

var (
	_ tcpRequestStream = (*chunkedTCPStream)(nil)
	_ io.Reader        = (*budgetChunkReader)(nil)
)
