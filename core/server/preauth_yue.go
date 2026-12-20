package server

import (
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/apernet/quic-go"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

// An omitted rate still means automatic bandwidth detection. The
// authenticator owns the policy for empty credentials. Never silently use
// the first of two competing values or a saturated rate after overflow.
func parseAuthRequest(header http.Header) (protocol.AuthRequest, bool) {
	var req protocol.AuthRequest
	auth := header.Values(protocol.RequestHeaderAuth)
	rx := header.Values(protocol.CommonHeaderCCRX)
	if len(auth) > 1 || len(rx) > 1 {
		return req, false
	}
	if len(auth) == 1 {
		for i := range len(auth[0]) {
			if b := auth[0][i]; (b < ' ' && b != '\t') || b == 0x7f {
				return req, false
			}
		}
		req.Auth = auth[0]
	}
	if len(rx) == 1 {
		// The congestion controller stores bytes per second in a signed ByteCount.
		rate, err := strconv.ParseUint(rx[0], 10, 63)
		if err != nil {
			return protocol.AuthRequest{}, false
		}
		req.Rx = rate
	}
	return req, true
}

// preAuthReceive enforces QUICConfig.PreAuthReceiveLimit (yue fork): the
// received-but-unread bytes one connection may hold before it authenticates.
//
// It wraps the embedder's receive-memory callbacks instead of replacing them,
// so the process budget keeps its own accounting unchanged; the pre-auth cap
// is checked first and is purely per connection.
type preAuthReceive struct {
	limit       uint64
	conns       sync.Map // *quic.Conn -> *preAuthConn
	diagnostics *Diagnostics
}

type preAuthConn struct {
	authenticated atomic.Bool
	unread        atomic.Uint64
}

func newPreAuthReceive(limit uint64) *preAuthReceive {
	if limit == 0 {
		return nil
	}
	return &preAuthReceive{limit: limit}
}

func (p *preAuthReceive) state(conn *quic.Conn) *preAuthConn {
	if v, ok := p.conns.Load(conn); ok {
		return v.(*preAuthConn)
	}
	v, _ := p.conns.LoadOrStore(conn, new(preAuthConn))
	return v.(*preAuthConn)
}

// allow charges delta against the connection's pre-auth cap. It returns false
// (and charges nothing) when the cap would be exceeded.
func (p *preAuthReceive) allow(conn *quic.Conn, delta uint64) bool {
	if p == nil || conn == nil || delta == 0 {
		return true
	}
	st := p.state(conn)
	if st.authenticated.Load() {
		return true
	}
	for {
		used := st.unread.Load()
		if used >= p.limit || delta > p.limit-used {
			if d := p.diagnostics; d != nil {
				d.preAuthReceiveRefusals.Add(1)
			}
			return false
		}
		if st.unread.CompareAndSwap(used, used+delta) {
			return true
		}
	}
}

// release returns a charge made by allow that the embedder's own callback
// then refused, and bytes the application consumed.
func (p *preAuthReceive) release(conn *quic.Conn, delta uint64) {
	if p == nil || conn == nil || delta == 0 {
		return
	}
	v, ok := p.conns.Load(conn)
	if !ok {
		return
	}
	st := v.(*preAuthConn)
	for {
		used := st.unread.Load()
		next := uint64(0)
		if delta < used {
			next = used - delta
		}
		if st.unread.CompareAndSwap(used, next) {
			return
		}
	}
}

func (p *preAuthReceive) markAuthenticated(conn *quic.Conn) {
	if p == nil || conn == nil {
		return
	}
	// The auth request itself passed through allow. If the close notification
	// already removed its entry, a late result must not recreate it.
	if v, ok := p.conns.Load(conn); ok {
		v.(*preAuthConn).authenticated.Store(true)
	}
}

func (p *preAuthReceive) forget(conn *quic.Conn) {
	if p == nil || conn == nil {
		return
	}
	p.conns.Delete(conn)
}

func (p *preAuthReceive) tracked(conn *quic.Conn) bool {
	if p == nil {
		return false
	}
	_, ok := p.conns.Load(conn)
	return ok
}

// wrapQUICConfig installs the pre-auth cap in front of the embedder's
// receive-memory callbacks. With a nil receiver nothing changes.
func (p *preAuthReceive) wrapQUICConfig(qc *quic.Config) {
	if p == nil || qc == nil {
		return
	}
	nextAllow := qc.AllowConnectionReceive
	nextRelease := qc.ReleaseConnectionReceive
	nextClosed := qc.NotifyConnectionClosed
	qc.AllowConnectionReceive = func(conn *quic.Conn, delta uint64) bool {
		if !p.allow(conn, delta) {
			return false
		}
		if nextAllow != nil && !nextAllow(conn, delta) {
			p.release(conn, delta)
			return false
		}
		return true
	}
	qc.ReleaseConnectionReceive = func(conn *quic.Conn, delta uint64) {
		p.release(conn, delta)
		if nextRelease != nil {
			nextRelease(conn, delta)
		}
	}
	qc.NotifyConnectionClosed = func(conn *quic.Conn) {
		p.forget(conn)
		if nextClosed != nil {
			nextClosed(conn)
		}
	}
}
