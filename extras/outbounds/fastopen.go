package outbounds

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/database64128/tfo-go/v2"
)

type fastOpenDialer struct {
	dialer *tfo.Dialer
}

func newFastOpenDialer(netDialer *net.Dialer) *fastOpenDialer {
	return &fastOpenDialer{
		dialer: &tfo.Dialer{
			Dialer: *netDialer,
		},
	}
}

// Dial returns immediately without actually establishing a connection.
// The connection will be established by the first Write() call.
func (d *fastOpenDialer) Dial(network, address string) (net.Conn, error) {
	return &fastOpenConn{
		dial:    d.dialer.DialContext,
		network: network,
		address: address,
		changed: make(chan struct{}),
	}, nil
}

type fastOpenConn struct {
	dial    func(context.Context, string, string, []byte) (net.Conn, error)
	network string
	address string

	// mu protects the transition from idle to dialing to connected or closed.
	// Never hold it across a dial, read, write or close.
	mu                          sync.Mutex
	conn                        net.Conn
	closed                      bool
	changed                     chan struct{}
	cancel                      context.CancelCauseFunc
	readDeadline, writeDeadline time.Time
	writeTimer                  *time.Timer
}

func (c *fastOpenConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	for c.conn == nil && !c.closed {
		changed, deadline := c.changed, c.readDeadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		c.mu.Unlock()
		if deadline.IsZero() {
			<-changed
		} else {
			timer := time.NewTimer(time.Until(deadline))
			select {
			case <-changed:
				timer.Stop()
			case <-timer.C:
			}
		}
		c.mu.Lock()
	}
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return 0, net.ErrClosed
	}
	return conn.Read(b)
}

func (c *fastOpenConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	for c.cancel != nil && !c.closed {
		changed := c.changed
		c.mu.Unlock()
		<-changed
		c.mu.Lock()
	}
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if conn := c.conn; conn != nil {
		c.mu.Unlock()
		return conn.Write(b)
	}
	if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
		c.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	c.cancel = cancel
	c.resetWriteTimerLocked()
	c.mu.Unlock()

	conn, err := c.dial(ctx, c.network, c.address, b)

	c.mu.Lock()
	// The dial can win the lock before a pending deadline callback.
	c.expireWriteLocked()
	c.cancel = nil
	c.resetWriteTimerLocked()
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	cancel(nil)
	if err != nil {
		if !c.closed {
			c.closed = true
			close(c.changed)
		}
		c.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return 0, err
	}
	if !c.readDeadline.IsZero() {
		_ = conn.SetReadDeadline(c.readDeadline)
	}
	if !c.writeDeadline.IsZero() {
		_ = conn.SetWriteDeadline(c.writeDeadline)
	}
	c.conn = conn
	close(c.changed)
	c.mu.Unlock()
	return len(b), nil
}

// A deadline can be moved or cleared while the initial write is dialing.
func (c *fastOpenConn) resetWriteTimerLocked() {
	if c.writeTimer != nil {
		c.writeTimer.Stop()
		c.writeTimer = nil
	}
	if c.cancel != nil && !c.writeDeadline.IsZero() && !c.expireWriteLocked() {
		c.writeTimer = time.AfterFunc(time.Until(c.writeDeadline), func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.expireWriteLocked()
		})
	}
}

func (c *fastOpenConn) expireWriteLocked() bool {
	if c.cancel == nil || c.writeDeadline.IsZero() || time.Now().Before(c.writeDeadline) {
		return false
	}
	c.cancel(os.ErrDeadlineExceeded)
	return true
}

func (c *fastOpenConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.closed = true
	conn := c.conn
	if conn == nil {
		if c.cancel != nil {
			c.cancel(net.ErrClosed)
		}
		close(c.changed)
	}
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *fastOpenConn) LocalAddr() net.Addr {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.LocalAddr()
	}
	return nil
}

func (c *fastOpenConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()

	if conn != nil {
		return conn.RemoteAddr()
	}

	addr, err := net.ResolveTCPAddr(c.network, c.address)
	if err != nil {
		return nil
	}
	return addr
}

func (c *fastOpenConn) SetDeadline(t time.Time) error {
	return c.setDeadline(t, true, true)
}

func (c *fastOpenConn) SetReadDeadline(t time.Time) error {
	return c.setDeadline(t, true, false)
}

func (c *fastOpenConn) SetWriteDeadline(t time.Time) error {
	return c.setDeadline(t, false, true)
}

func (c *fastOpenConn) setDeadline(t time.Time, read, write bool) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if conn := c.conn; conn != nil {
		c.mu.Unlock()
		switch {
		case read && write:
			return conn.SetDeadline(t)
		case read:
			return conn.SetReadDeadline(t)
		default:
			return conn.SetWriteDeadline(t)
		}
	}
	if read {
		c.readDeadline = t
		close(c.changed)
		c.changed = make(chan struct{})
	}
	if write {
		c.writeDeadline = t
		c.resetWriteTimerLocked()
	}
	c.mu.Unlock()
	return nil
}

var _ net.Conn = (*fastOpenConn)(nil)
