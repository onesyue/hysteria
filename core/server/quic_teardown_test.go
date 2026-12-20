package server

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type blockedTarget struct {
	net.Conn
	writing chan struct{}
	closes  atomic.Int32
}

func (c *blockedTarget) Write(b []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(b)
}

func (c *blockedTarget) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestQUICCancelReleasesBlockedTarget(t *testing.T) {
	for _, mode := range []string{"fast", "logged", "putback", "peer stopped reading"} {
		t.Run(mode, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			target := &blockedTarget{Conn: conn, writing: make(chan struct{})}
			cfg := &Config{Outbound: &staticTCPOutbound{conn: target}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			streamCtx, stopReading := context.WithCancel(ctx)
			defer stopReading()
			stream := &memTCPStream{ctx: streamCtx}
			wire := encodeTCPRequestBody("target:443")
			if mode == "putback" {
				cfg.RequestHook = &staticRequestHook{putback: []byte{1}}
			} else {
				wire = append(wire, 1)
			}
			if mode == "logged" {
				cfg.TrafficLogger = &meterLogger{}
			}
			stream.reset(wire)
			done := make(chan struct{})
			go func() {
				defer close(done)
				(&h3sHandler{config: cfg}).handleTCPStream(ctx, stream, "user")
			}()
			select {
			case <-target.writing:
			case <-time.After(time.Second):
				t.Fatal("handler did not reach target write")
			}
			if mode == "peer stopped reading" {
				stopReading()
				require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
				var payload [1]byte
				n, err := peer.Read(payload[:])
				require.NoError(t, err)
				require.Equal(t, 1, n)
				require.Equal(t, byte(1), payload[0])
			} else {
				cancel()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("target I/O blocked QUIC teardown")
			}
			require.True(t, stream.closed)
			require.Equal(t, int32(1), target.closes.Load())
		})
	}
}

type cancelingDatagramConn struct {
	receiveOnceUDPConn
	cancel context.CancelFunc
}

func (c *cancelingDatagramConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	c.cancel()
	return c.receiveOnceUDPConn.ReceiveDatagram(ctx)
}

func TestQUICCancelDiscardsQueuedDatagram(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	data := make([]byte, 256)
	n := msgOfSize(1).Serialize(data)
	require.Positive(t, n)
	conn := &cancelingDatagramConn{cancel: cancel}
	conn.datagram = data[:n]
	logger := &countingTrafficLogger{allow: true}
	receiver := &udpIOImpl{Context: ctx, Conn: conn, TrafficLogger: logger}
	msg, err := receiver.ReceiveMessage()
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, msg)
	require.Zero(t, logger.calls)
	require.Empty(t, receiver.lastAddr)
}
