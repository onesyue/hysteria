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
		deleteFunc: deleteFunc,
	}
	go l.acceptLoop()
	return l
}

type muxListener struct {
	lock      sync.Mutex
	base      net.Listener
	acceptErr error
	pending   map[*connWithOneByte]struct{} // only connections waiting for the first byte
	done      chan struct{}

	socksListener *subListener
	httpListener  *subListener
	diagnostics   *Diagnostics

	deleteFunc func()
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
		if err != nil {
			l.acceptErr = err
			l.shutdownLocked()
			return
		}
		c := &connWithOneByte{Conn: conn, diag: l.diagnostics}
		l.pending[c] = struct{}{}
		l.lock.Unlock()
		go l.dispatch(c)
	}
}

// shutdownLocked consumes the lock. Detach pending reads before closing any
// sockets so a concurrent dispatch cannot transfer ownership to an Accept.
func (l *muxListener) shutdownLocked() {
	pending := l.pending
	l.pending = nil
	close(l.done)
	l.lock.Unlock()

	_ = l.base.Close()
	l.deleteFunc()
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
		c.diag.routeUnavailable()
		return // shutdown owns the socket
	}
	delete(l.pending, c)
	target := l.httpListener
	if b[0] == 5 {
		target = l.socksListener
	}
	l.lock.Unlock()

	if err != nil {
		c.diag.readError()
		_ = c.Close()
		return
	}
	if target != nil {
		c.b = b[0]
		select {
		case <-l.done:
		case <-target.closeChan:
		case target.acceptChan <- c:
			return
		}
	}
	c.diag.routeUnavailable()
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
	// A dispatch may still be parked on acceptChan after Close returns.
	select {
	case <-l.closeChan:
		return nil, net.ErrClosed
	default:
	}
	select {
	case <-l.closeChan:
		return nil, net.ErrClosed
	case <-l.mux.done:
		l.mux.lock.Lock()
		defer l.mux.lock.Unlock()
		if err := l.mux.acceptErr; err != nil {
			l.mux.acceptErr = nil
			return nil, err
		}
		return nil, net.ErrClosed
	case conn := <-l.acceptChan:
		conn.diag.routed(conn.b)
		conn.diag = nil
		return conn, nil
	}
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
