package client

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type failingClient struct {
	Client
	err    error
	closes atomic.Int32
}

func (c *failingClient) TCP(string) (net.Conn, error) {
	return nil, wrapIfConnectionClosed(c.err)
}

func (c *failingClient) Close() error {
	c.closes.Add(1)
	return nil
}

func TestReconnectClosesFailedClientOnce(t *testing.T) {
	for _, tc := range []struct {
		name      string
		permanent bool
	}{
		{"concurrent failures", false},
		{"concurrent Close", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := &failingClient{err: net.ErrClosed}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			rc := &reconnectableClientImpl{
				ctx:    ctx,
				cancel: cancel,
				client: old,
				dial: func(context.Context) (Client, *HandshakeInfo, error) {
					return nil, nil, net.ErrClosed
				},
			}
			started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() {
				defer close(done)
				_, _ = rc.clientDo(func(c Client) (any, error) {
					close(started)
					<-resume
					return c.TCP("example.com:443")
				})
			}()
			<-started
			if tc.permanent {
				_ = rc.Close()
			} else {
				_, _ = rc.TCP("example.com:443")
			}
			close(resume)
			<-done
			require.EqualValues(t, 1, old.closes.Load())
			require.NoError(t, rc.Close())
			require.EqualValues(t, 1, old.closes.Load())
		})
	}
}

func TestReconnectKeepsClientOnStreamFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"stream limit pointer", &quic.StreamLimitReachedError{}},
		{"stream limit value", quic.StreamLimitReachedError{}},
		{"reset", &quic.StreamError{}},
		{"no response", io.EOF},
		{"truncated response", io.ErrUnexpectedEOF},
		{"malformed response", coreErrs.ProtocolError{Message: "invalid message length"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &failingClient{err: tc.err}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			rc := &reconnectableClientImpl{ctx: ctx, cancel: cancel, client: c}
			_, err := rc.TCP("example.com:443")
			require.Equal(t, tc.err, err)
			require.Same(t, c, rc.client)
			require.Zero(t, c.closes.Load())
		})
	}
}
