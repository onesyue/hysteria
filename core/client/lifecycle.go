package client

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/apernet/quic-go"
)

// Lifecycle collects aggregate diagnostics across clients that opt in with
// Config.Lifecycle. Share one pointer across reconnects to retain the totals.
// The zero value is ready for use. Do not copy it after first use.
type Lifecycle struct {
	mu       sync.Mutex
	snapshot LifecycleSnapshot
}

// LifecycleSnapshot contains no addresses, credentials or error strings.
// Active counts cover authenticated sessions and the TCP and UDP handles
// returned to callers, until handle or session close. Other counts are totals.
type LifecycleSnapshot struct {
	ActiveSessions, ActiveTCP, ActiveUDP                      int64
	SocketFailures, HandshakeFailures, AuthRejections         uint64
	LocalCloses, RemoteCloses, TimeoutCloses, TransportCloses uint64
}

// Snapshot returns a consistent, detached copy. A nil collector returns zero.
func (l *Lifecycle) Snapshot() LifecycleSnapshot {
	if l == nil {
		return LifecycleSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.snapshot
}

// The same lock protects per-session and aggregate counts. A connection can
// disappear before callers release their handles, including during reconnect.
type sessionLifecycle struct {
	owner    *Lifecycle
	tcp, udp int64
	closed   bool
}

func (l *Lifecycle) start(ctx context.Context) *sessionLifecycle {
	if l == nil {
		return nil
	}
	s := &sessionLifecycle{owner: l}
	l.mu.Lock()
	l.snapshot.ActiveSessions++
	l.mu.Unlock()
	context.AfterFunc(ctx, func() { s.close(context.Cause(ctx)) })
	return s
}

func (s *sessionLifecycle) add(tcp, udp int64) {
	if s == nil {
		return
	}
	l := s.owner
	l.mu.Lock()
	defer l.mu.Unlock()
	if !s.closed {
		s.tcp += tcp
		s.udp += udp
		l.snapshot.ActiveTCP += tcp
		l.snapshot.ActiveUDP += udp
	}
}

func (s *sessionLifecycle) close(cause error) {
	if s == nil {
		return
	}
	l := s.owner
	l.mu.Lock()
	defer l.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	v := &l.snapshot
	v.ActiveSessions--
	v.ActiveTCP -= s.tcp
	v.ActiveUDP -= s.udp
	var app *quic.ApplicationError
	var timeout net.Error
	switch {
	case errors.As(cause, &app):
		if app.Remote {
			v.RemoteCloses++
		} else {
			v.LocalCloses++
		}
	case errors.As(cause, &timeout) && timeout.Timeout():
		v.TimeoutCloses++
	default:
		v.TransportCloses++
	}
}
