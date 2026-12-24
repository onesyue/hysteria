package forwarding

import (
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/apernet/hysteria/core/v2/client"
)

// SessionSnapshot counts attempts started since diagnostics were enabled.
// Each is active (including dialing) or in exactly one terminal category.
// Completed denotes a clean relay EOF. IdleTimeouts applies only to UDP.
type SessionSnapshot struct {
	Started, Active, Completed uint64
	DialErrors, RelayErrors    uint64
	IdleTimeouts, Shutdowns    uint64
	DroppedPackets             uint64 // UDP sender stalled with a full queue
}

type sessionDiagnostics struct {
	counters atomic.Pointer[sessionCounters]
}

type sessionCounters struct {
	mu sync.Mutex
	s  SessionSnapshot
}

type sessionEnd uint8

const (
	completed sessionEnd = iota
	dialError
	relayError
	idleTimeout
	shutdown
)

// EnableDiagnostics starts counting new sessions without retaining addresses,
// payloads or errors. It is safe to call repeatedly while serving.
func (d *sessionDiagnostics) EnableDiagnostics() {
	d.counters.CompareAndSwap(nil, &sessionCounters{})
}

// Snapshot returns a consistent copy, or zeroes while disabled.
func (d *sessionDiagnostics) Snapshot() SessionSnapshot {
	c := d.counters.Load()
	if c == nil {
		return SessionSnapshot{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s
}

func (d *sessionDiagnostics) start() *sessionCounters {
	c := d.counters.Load()
	if c != nil {
		c.mu.Lock()
		c.s.Started++
		c.s.Active++
		c.mu.Unlock()
	}
	return c
}

func (c *sessionCounters) finish(end sessionEnd) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.s.Active--
	switch end {
	case completed:
		c.s.Completed++
	case dialError:
		c.s.DialErrors++
	case relayError:
		c.s.RelayErrors++
	case idleTimeout:
		c.s.IdleTimeouts++
	case shutdown:
		c.s.Shutdowns++
	}
}

type TCPTunnel struct {
	HyClient    client.Client
	Remote      string
	EventLogger TCPEventLogger
	sessionDiagnostics
}

type TCPEventLogger interface {
	Connect(addr net.Addr)
	Error(addr net.Addr, err error)
}

func (t *TCPTunnel) Serve(listener net.Listener) error {
	if t == nil || isNil(t.HyClient) {
		return errNilClient
	}
	if isNil(listener) {
		return errNilConn
	}
	if t.Summary().RemotePort == 0 {
		return errInvalidRemote
	}

	var workers sync.WaitGroup
	stop := make(chan struct{})
	defer func() {
		close(stop)
		workers.Wait()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if !isNil(conn) {
				_ = conn.Close()
			}
			return err
		}
		if isNil(conn) {
			return errNilConn
		}
		stats := t.start()
		workers.Go(func() { t.handle(conn, stop, stats) })
	}
}

// Neither client dial accepts cancellation. An unbuffered handoff leaves
// ownership of a late result with the dialer, never the shared client.
func dial[T io.Closer](stop <-chan struct{}, open func() (T, error)) (conn T, err error, stopped bool) {
	type result struct {
		conn T
		err  error
	}
	ch := make(chan result)
	go func() {
		select {
		case <-stop:
			return
		default:
		}
		rc, err := open()
		if err == nil && isNil(rc) {
			err = errNilConn
		}
		select {
		case ch <- result{rc, err}:
		case <-stop:
			if !isNil(rc) {
				_ = rc.Close()
			}
		}
	}()
	select {
	case <-stop:
		return conn, nil, true
	case r := <-ch:
		if r.err != nil && !isNil(r.conn) {
			_ = r.conn.Close()
		}
		return r.conn, r.err, false
	}
}

func (t *TCPTunnel) handle(conn net.Conn, stop <-chan struct{}, stats *sessionCounters) {
	var closeErr error
	if logger := t.EventLogger; !isNil(logger) {
		addr := conn.RemoteAddr()
		logger.Connect(addr)
		defer func() { logger.Error(addr, closeErr) }()
	}
	end := shutdown
	defer func() { stats.finish(end) }()

	c, remote := t.HyClient, t.Remote
	rc, err, stopped := dial(stop, func() (net.Conn, error) { return c.TCP(remote) })
	if stopped || err != nil {
		_ = conn.Close()
		if err != nil {
			end, closeErr = dialError, err
		}
		return
	}

	// Either copy finishing or the listener stopping ends the relay.
	copyErrChan := make(chan error, 2)
	go func() {
		_, copyErr := io.Copy(rc, conn)
		copyErrChan <- copyErr
	}()
	go func() {
		_, copyErr := io.Copy(conn, rc)
		copyErrChan <- copyErr
	}()
	pending := 2
	select {
	case closeErr = <-copyErrChan:
		pending--
		end = completed
		if closeErr != nil {
			end = relayError
		}
	case <-stop:
	}
	_ = rc.Close()
	_ = conn.Close()
	for range pending {
		<-copyErrChan
	}
}
