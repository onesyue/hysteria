package proxymux

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

func newMuxListener(listener net.Listener, deleteFunc func()) *muxListener {
	l := &muxListener{
		base:       listener,
		pending:    make(map[*connWithOneByte]struct{}),
		done:       make(chan struct{}),
		released:   make(chan struct{}),
		deleteFunc: deleteFunc,
	}
	go l.acceptLoop()
	return l
}

type muxListener struct {
	lock      sync.Mutex
	base      net.Listener
	acceptErr error
	failed    bool                          // remains set after the first Accept consumes acceptErr
	pending   map[*connWithOneByte]struct{} // owned by the mux until Accept commits
	done      chan struct{}
	released  chan struct{} // base closed and removed from the manager

	socksListener *subListener
	httpListener  *subListener
	diagnostics   *Diagnostics
	accepted      uint64
	acceptErrors  uint64

	deleteFunc func()
}

// ListenerSnapshot extends the routing counters with base listener activity.
// Pending includes both first-byte reads and deliveries waiting for Accept.
type ListenerSnapshot struct {
	Snapshot
	Accepted, Pending, AcceptErrors uint64
}

// SnapshotListener reports connections accepted since EnableDiagnostics on
// either protocol. Disabled and unrelated listeners return zeroes.
func SnapshotListener(listener net.Listener) ListenerSnapshot {
	sl, ok := listener.(*subListener)
	if !ok || sl == nil {
		return ListenerSnapshot{}
	}
	m := sl.mux
	m.lock.Lock()
	defer m.lock.Unlock()
	s := m.diagnostics.Snapshot()
	return ListenerSnapshot{
		Snapshot:     s,
		Accepted:     m.accepted,
		Pending:      m.accepted - s.HTTP - s.SOCKS - s.ReadErrors - s.Unavailable,
		AcceptErrors: m.acceptErrors,
	}
}

func (l *muxListener) acceptLoop() {
	for {
		conn, err := l.base.Accept()
		l.lock.Lock()
		if l.pending == nil {
			l.lock.Unlock()
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
		if err != nil || conn == nil {
			if err == nil {
				err = net.ErrClosed
			}
			if l.diagnostics != nil {
				l.acceptErrors++
			}
			l.failed = true
			l.acceptErr = err
			l.shutdownLocked()
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
		if l.diagnostics != nil {
			l.accepted++
		}
		c := &connWithOneByte{Conn: conn, diag: l.diagnostics}
		l.pending[c] = struct{}{}
		l.lock.Unlock()
		go l.dispatch(c)
	}
}

// shutdownLocked consumes the lock. Detach pending sockets before closing any
// sockets so a concurrent dispatch cannot transfer ownership to an Accept.
func (l *muxListener) shutdownLocked() {
	pending := l.pending
	l.pending = nil
	if l.diagnostics != nil {
		for c := range pending {
			c.diag.routeUnavailable()
		}
	}
	close(l.done)
	l.lock.Unlock()

	_ = l.base.Close()
	l.deleteFunc()
	close(l.released)
	for c := range pending {
		_ = c.Close()
	}
}

func (l *muxListener) dispatch(c *connWithOneByte) {
	var b [1]byte
	_, err := io.ReadFull(c.Conn, b[:])

	l.lock.Lock()
	if l.pending == nil {
		l.lock.Unlock()
		return // shutdown owns the socket
	}
	if err != nil {
		delete(l.pending, c)
		c.diag.readError()
		l.lock.Unlock()
		_ = c.Close()
		return
	}
	target := l.httpListener
	if b[0] == 5 {
		target = l.socksListener
	}
	l.lock.Unlock()

	if target != nil {
		c.b = b[0]
		select {
		case <-l.done:
			return
		case <-target.closeChan:
		case target.acceptChan <- c:
			return
		}
	}
	l.lock.Lock()
	if l.pending == nil {
		l.lock.Unlock()
		return
	}
	delete(l.pending, c)
	c.diag.routeUnavailable()
	l.lock.Unlock()
	_ = c.Close()
}

func (l *muxListener) ListenHTTP() (net.Listener, error) {
	return l.listen(&l.httpListener, "http")
}

func (l *muxListener) ListenSOCKS() (net.Listener, error) {
	return l.listen(&l.socksListener, "socks")
}

func (l *muxListener) listen(slot **subListener, protocol string) (net.Listener, error) {
	l.lock.Lock()
	defer l.lock.Unlock()

	if l.pending == nil {
		return nil, net.ErrClosed
	}
	if *slot != nil {
		return nil, OpErr{
			Addr:     l.base.Addr(),
			Protocol: protocol,
			Op:       "bind-protocol",
			Err:      ErrProtocolInUse,
		}
	}

	sl := &subListener{
		mux:        l,
		acceptChan: make(chan *connWithOneByte),
		closeChan:  make(chan struct{}),
	}
	*slot = sl
	return sl, nil
}

type subListener struct {
	mux *muxListener
	// Never close the handoff channel. Dispatchers may still be sending.
	acceptChan chan *connWithOneByte
	closeChan  chan struct{}
}

func (l *subListener) Accept() (net.Conn, error) {
	var conn *connWithOneByte
	select {
	case <-l.closeChan:
		return nil, net.ErrClosed
	case <-l.mux.done:
	case conn = <-l.acceptChan:
	}

	// A channel handoff can win select even after Close. Commit ownership
	// under the same lock that detaches a protocol or shuts down the mux.
	m := l.mux
	m.lock.Lock()
	registered := l == m.httpListener || l == m.socksListener
	if m.pending == nil {
		defer m.lock.Unlock()
		if registered && m.acceptErr != nil {
			err := m.acceptErr
			m.acceptErr = nil
			return nil, err
		}
		return nil, net.ErrClosed
	}
	delete(m.pending, conn)
	if !registered {
		conn.diag.routeUnavailable()
		m.lock.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	conn.diag.routed(conn.b)
	conn.diag = nil
	m.lock.Unlock()
	return conn, nil
}

func (l *subListener) Addr() net.Addr {
	return l.mux.base.Addr()
}

func (l *subListener) Close() error {
	m := l.mux
	m.lock.Lock()
	switch l {
	case m.httpListener:
		m.httpListener = nil
	case m.socksListener:
		m.socksListener = nil
	default:
		m.lock.Unlock()
		return nil
	}
	close(l.closeChan)
	if m.pending != nil && m.socksListener == nil && m.httpListener == nil {
		m.shutdownLocked()
	} else {
		m.lock.Unlock()
	}
	return nil
}

// connWithOneByte replays the byte consumed by protocol detection once.
type connWithOneByte struct {
	net.Conn
	b     byte
	bRead atomic.Bool
	diag  *Diagnostics
}

func (c *connWithOneByte) Read(bs []byte) (int, error) {
	if len(bs) == 0 {
		return 0, nil
	}
	if !c.bRead.CompareAndSwap(false, true) {
		return c.Conn.Read(bs)
	}
	bs[0] = c.b
	return 1, nil
}

type OpErr struct {
	Addr     net.Addr
	Protocol string
	Op       string
	Err      error
}

func (m OpErr) Error() string {
	return fmt.Sprintf("mux-listen: %s[%s]: %s: %v", m.Addr, m.Protocol, m.Op, m.Err)
}

func (m OpErr) Unwrap() error {
	return m.Err
}

var ErrProtocolInUse = errors.New("protocol already in use")
