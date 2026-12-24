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
	dialContext func(context.Context, string, string, []byte) (net.Conn, error)
}

func newFastOpenDialer(netDialer *net.Dialer) *fastOpenDialer {
	if netDialer == nil {
		return &fastOpenDialer{}
	}
	d := &tfo.Dialer{Dialer: *netDialer}
	return &fastOpenDialer{dialContext: d.DialContext}
}

// Dial defers establishing the connection until the first Write.
func (d *fastOpenDialer) Dial(network, address string) (net.Conn, error) {
	if d == nil || d.dialContext == nil {
		return nil, errMissingDialer
	}
	c := &fastOpenConn{dialer: d, network: network, address: address}
	c.ready = sync.NewCond(&c.mu)
	return c, nil
}

type fastOpenConn struct {
	dialer  *fastOpenDialer
	network string
	address string

	// Only the first writer dials. Never hold mu across dialing or data I/O:
	// Close and deadline changes must be able to interrupt pending calls.
	mu     sync.Mutex
	ready  *sync.Cond
	conn   net.Conn
	closed bool
	cancel context.CancelCauseFunc

	readDeadline, writeDeadline time.Time
	readTimer, writeTimer       *time.Timer
}

func expired(t time.Time) bool {
	return !t.IsZero() && !time.Now().Before(t)
}

func (c *fastOpenConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	for c.conn == nil && !c.closed {
		if expired(c.readDeadline) {
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		c.ready.Wait()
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
	for c.conn == nil && !c.closed {
		if expired(c.writeDeadline) {
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if c.cancel == nil {
			ctx, cancel := context.WithCancelCause(context.Background())
			c.cancel = cancel
			c.mu.Unlock()
			return c.dialAndWrite(ctx, b)
		}
		c.ready.Wait()
	}
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return 0, net.ErrClosed
	}
	return conn.Write(b)
}

func (c *fastOpenConn) dialAndWrite(ctx context.Context, b []byte) (int, error) {
	conn, err := c.dialer.dialContext(ctx, c.network, c.address, b)
	// A successful dial has already sent the first payload, even if Close
	// or a deadline wins the race to acquire mu below.
	n := 0
	if err == nil {
		n = len(b)
	}

	c.mu.Lock()
	c.stopTimers()
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	c.cancel(nil)
	c.cancel = nil
	if err == nil && !c.readDeadline.IsZero() {
		err = conn.SetReadDeadline(c.readDeadline)
	}
	if err == nil && !c.writeDeadline.IsZero() {
		err = conn.SetWriteDeadline(c.writeDeadline)
	}
	if err != nil {
		c.closed = true
	} else {
		c.conn = conn
	}
	c.ready.Broadcast()
	c.mu.Unlock()
	if err != nil && conn != nil {
		_ = conn.Close()
	}
	return n, err
}

func (c *fastOpenConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.closed = true
	c.stopTimers()
	if c.cancel != nil {
		c.cancel(net.ErrClosed)
	}
	c.ready.Broadcast()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *fastOpenConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.LocalAddr()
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
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.conn != nil {
		switch {
		case read && write:
			return c.conn.SetDeadline(t)
		case read:
			return c.conn.SetReadDeadline(t)
		default:
			return c.conn.SetWriteDeadline(t)
		}
	}
	if read {
		c.readDeadline = t
		c.readTimer = c.resetTimer(c.readTimer, t)
	}
	if write {
		c.writeDeadline = t
		c.writeTimer = c.resetTimer(c.writeTimer, t)
	}
	return nil
}

// A stopped timer may already be firing. Check the current deadline under
// the lock so extending or clearing it cannot cancel a later write.
func (c *fastOpenConn) resetTimer(timer *time.Timer, t time.Time) *time.Timer {
	if timer != nil {
		timer.Stop()
	}
	if t.IsZero() {
		return nil
	}
	return time.AfterFunc(time.Until(t), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.cancel != nil && expired(c.writeDeadline) {
			c.cancel(os.ErrDeadlineExceeded)
		}
		c.ready.Broadcast()
	})
}

func (c *fastOpenConn) stopTimers() {
	if c.readTimer != nil {
		c.readTimer.Stop()
	}
	if c.writeTimer != nil {
		c.writeTimer.Stop()
	}
}

var _ net.Conn = (*fastOpenConn)(nil)
