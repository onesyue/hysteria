package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"
)

type blockedTarget struct {
	net.Conn
	reading, writing, closed chan struct{}
	firstWrite               sync.Once
}

func (c *blockedTarget) Read(b []byte) (int, error) {
	close(c.reading)
	return c.Conn.Read(b)
}

func (c *blockedTarget) Write(b []byte) (int, error) {
	c.firstWrite.Do(func() { close(c.writing) })
	return c.Conn.Write(b)
}

func (c *blockedTarget) Close() error {
	close(c.closed)
	return c.Conn.Close()
}

func (*blockedTarget) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

func TestTCPDisconnectUnblocksTarget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		logger TrafficLogger
		hook   RequestHook
	}{
		{name: "fast"},
		{name: "metered", logger: &meterLogger{}},
		{name: "putback", hook: &staticRequestHook{putback: []byte("first")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				stream := &memTCPStream{ctx: ctx}
				stream.reset(append(encodeTCPRequestBody("example.test:443"), 'x'))
				conn, peer := net.Pipe()
				defer func() { _ = peer.Close() }()
				target := &blockedTarget{Conn: conn, reading: make(chan struct{}), writing: make(chan struct{}), closed: make(chan struct{})}
				h := &h3sHandler{config: &Config{
					Outbound:      &staticTCPOutbound{conn: target},
					TrafficLogger: tc.logger,
					RequestHook:   tc.hook,
					Diagnostics:   &Diagnostics{},
				}}
				done := make(chan struct{})
				go func() {
					h.handleTCPStream(stream, "test")
					close(done)
				}()
				<-target.writing
				if tc.hook == nil {
					<-target.reading
				}
				cancel()
				synctest.Wait()
				select {
				case <-done:
					if !stream.closed {
						t.Error("客户端流未关闭")
					}
					var want DiagnosticsSnapshotWithReasons
					if tc.hook == nil {
						want.StreamCopyCancellations = 1
					}
					require.Equal(t, want, h.config.Diagnostics.SnapshotWithReasons())
				default:
					t.Error("客户端断开后转发仍阻塞")
				}
				select {
				case <-target.closed:
				default:
					t.Error("目标连接未关闭")
				}
			})
		})
	}
}

type failedResponseStream struct {
	*memTCPStream
	writeErr error
}

func (s *failedResponseStream) Write([]byte) (int, error) { return 0, s.writeErr }

type countingOutbound struct {
	staticTCPOutbound
	dials int
}

func (o *countingOutbound) TCP(info *RequestInfo, addr string) (net.Conn, error) {
	o.dials++
	return o.staticTCPOutbound.TCP(info, addr)
}

func TestTCPHookResponseFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		wantDials int
	}{
		{name: "closed", err: io.ErrClosedPipe},
		{name: "reset", err: &quic.StreamError{Remote: true, ErrorCode: 1}},
		{name: "upload_finished", err: &quic.StreamError{Remote: true}, wantDials: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := &failedResponseStream{&memTCPStream{ctx: t.Context()}, tc.err}
			stream.reset(encodeTCPRequestBody("example.test:443"))
			ob := &countingOutbound{staticTCPOutbound: staticTCPOutbound{err: io.ErrClosedPipe}}
			h := &h3sHandler{config: &Config{Outbound: ob, RequestHook: &staticRequestHook{}}}
			h.handleTCPStream(stream, "test")
			if !stream.closed || ob.dials != tc.wantDials {
				t.Error("应区分客户端停止接收响应与整条连接断开")
			}
		})
	}
}

type rejectStreamLogger struct{ sentVerdictLogger }

func (*rejectStreamLogger) LogStreamTraffic(string, uint64, uint64) TrafficVerdict {
	return TrafficReject
}

type failedCopyTarget struct{ *nopEOFConn }

func (*failedCopyTarget) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestStreamCopyDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name   string
		logger TrafficLogger
		target net.Conn
		want   DiagnosticsSnapshotWithReasons
	}{
		{"fast", nil, newNopEOFConn(2), DiagnosticsSnapshotWithReasons{StreamCopyEOFs: 1}},
		{"metered", &meterLogger{optOut: true}, newNopEOFConn(2), DiagnosticsSnapshotWithReasons{StreamCopyEOFs: 1}},
		{"disconnect", &meterLogger{limit: 1}, newNopEOFConn(2), DiagnosticsSnapshotWithReasons{StreamCopyDisconnects: 1}},
		{"reject", &rejectStreamLogger{}, newNopEOFConn(2), DiagnosticsSnapshotWithReasons{StreamCopyRejections: 1}},
		{"write failure", nil, &failedCopyTarget{newNopEOFConn(2)}, DiagnosticsSnapshotWithReasons{StreamCopyErrors: 1}},
		{"typed nil target", nil, (*net.TCPConn)(nil), DiagnosticsSnapshotWithReasons{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &h3sHandler{config: &Config{
				Outbound:      &staticTCPOutbound{conn: tc.target},
				TrafficLogger: tc.logger,
				Diagnostics:   &Diagnostics{},
			}}
			stream := &memTCPStream{ctx: t.Context()}
			stream.reset(append(encodeTCPRequestBody("example.test:443"), 'a', 'b'))
			h.handleTCPStream(stream, "test")
			require.True(t, stream.closed)
			require.Equal(t, tc.want, h.config.Diagnostics.SnapshotWithReasons())
		})
	}
}
