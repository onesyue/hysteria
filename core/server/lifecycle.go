package server

import (
	"errors"
	"net"
	"sync"

	"github.com/apernet/quic-go"
)

// Lifecycle collects aggregate diagnostics for servers using Config.Lifecycle.
// The zero value is ready for use. Do not copy it after first use.
type Lifecycle struct {
	mu       sync.Mutex
	snapshot LifecycleSnapshot
}

// LifecycleSnapshot counts accepted connections through handler cleanup,
// including those awaiting authentication. ActiveTCP includes setup and
// ActiveUDP includes incomplete fragments reserved against the session cap.
// Failures and close reasons are cumulative. No peer data is retained.
type LifecycleSnapshot struct {
	ActiveSessions, AuthenticatedSessions, ActiveTCP, ActiveUDP                   int64
	HandshakeFailures, AuthRejections, RegistrationRejections, AuthTimeouts       uint64
	LocalCloses, RemoteCloses, TimeoutCloses, TransportCloses, TrafficLimitCloses uint64
	UDPIdleCloses, UDPErrors, TCPErrors                                           uint64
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

func (l *Lifecycle) update(f func(*LifecycleSnapshot)) {
	if l != nil {
		l.mu.Lock()
		f(&l.snapshot)
		l.mu.Unlock()
	}
}

func (l *Lifecycle) tcpError() {
	l.update(func(v *LifecycleSnapshot) { v.TCPErrors++ })
}

// QUIC handshakes that fail before Accept never reach the HTTP/3 handler.
// Chain the existing close hook, including pre-auth receive accounting.
func (l *Lifecycle) observeHandshakes(cfg *quic.Config) {
	if l == nil {
		return
	}
	notify := cfg.NotifyConnectionClosed
	cfg.NotifyConnectionClosed = func(conn *quic.Conn) {
		if !conn.ConnectionState().TLS.HandshakeComplete {
			l.update(func(v *LifecycleSnapshot) { v.HandshakeFailures++ })
		}
		if notify != nil {
			notify(conn)
		}
	}
}

func (l *Lifecycle) closeSession(authenticated bool, cause error) {
	l.update(func(v *LifecycleSnapshot) {
		v.ActiveSessions--
		if authenticated {
			v.AuthenticatedSessions--
		}
		var app *quic.ApplicationError
		var timeout net.Error
		switch {
		case errors.As(cause, &app):
			switch {
			case app.Remote:
				v.RemoteCloses++
			case app.ErrorCode == closeErrCodeTrafficLimitReached:
				v.TrafficLimitCloses++
			default:
				v.LocalCloses++
			}
		case errors.As(cause, &timeout) && timeout.Timeout():
			v.TimeoutCloses++
		default:
			v.TransportCloses++
		}
	})
}
