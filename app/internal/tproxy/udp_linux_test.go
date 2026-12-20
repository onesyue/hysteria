package tproxy

import (
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

func TestMissingClient(t *testing.T) {
	for _, r := range []*TCPTProxy{nil, {}} {
		if !errors.Is(r.ListenAndServe(&net.TCPAddr{Port: -1}), errMissingClient) {
			t.Fatal("accepted missing TCP client")
		}
	}
	for _, r := range []*UDPTProxy{nil, {}} {
		if !errors.Is(r.ListenAndServe(&net.UDPAddr{Port: -1}), errMissingClient) {
			t.Fatal("accepted missing UDP client")
		}
	}
}

type deadlineConn struct {
	net.Conn
	ready, stop chan struct{}
	failAt      int
	calls       int
	failure     error
	want        time.Time
}

func (c *deadlineConn) SetReadDeadline(deadline time.Time) error {
	if !deadline.Equal(c.want) {
		return errors.New("unexpected deadline")
	}
	c.calls++
	if c.calls == c.failAt {
		return c.failure
	}
	return nil
}

func (c *deadlineConn) Read([]byte) (int, error) {
	if c.failAt == 2 {
		close(c.ready)
		<-c.stop
	}
	return 0, net.ErrClosed
}

func (*deadlineConn) Write(p []byte) (int, error) { return len(p), nil }

type deadlinePeer struct {
	client.HyUDPConn
	ready, stop chan struct{}
}

func (p *deadlinePeer) Receive() ([]byte, string, error) {
	select {
	case <-p.stop:
	case <-p.ready:
		p.ready = nil
		return []byte{1}, "", nil
	}
	return nil, "", net.ErrClosed
}

func TestForwardingDeadlineError(t *testing.T) {
	for _, tc := range []struct {
		name          string
		failAt        int
		timeout, want time.Duration
	}{
		{"before read", 1, 0, defaultTimeout},
		{"after write", 2, time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stop, ready := make(chan struct{}), make(chan struct{})
				defer close(stop)
				failure := errors.New("deadline")
				local := &deadlineConn{
					stop: stop, ready: ready, failure: failure, failAt: tc.failAt,
					want: time.Now().Add(tc.want),
				}
				peer := &deadlinePeer{ready: ready, stop: stop}
				r := UDPTProxy{Timeout: tc.timeout}
				if !errors.Is(r.forwarding(local, peer, "node.invalid"), failure) {
					t.Fatal("deadline error lost")
				}
			})
		})
	}
}
