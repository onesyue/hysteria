package auth

import (
	"net"
	"sync/atomic"

	"github.com/apernet/hysteria/core/v2/server"
)

// Diagnostics counts decisions from authenticators passed to Wrap. Its zero
// value is ready for use. Share a pointer to aggregate multiple backends.
type Diagnostics struct {
	accepted atomic.Uint64
	rejected atomic.Uint64
}

// Snapshot contains counts only. Rejected includes backend failures that
// the server.Authenticator interface reports as a negative decision.
type Snapshot struct {
	Accepted uint64
	Rejected uint64
}

// Snapshot reads each counter atomically without resetting it.
func (d *Diagnostics) Snapshot() Snapshot {
	return Snapshot{Accepted: d.accepted.Load(), Rejected: d.rejected.Load()}
}

// Wrap returns an authenticator that counts completed decisions. The collector
// never receives a credential, client address, or authenticated ID.
func (d *Diagnostics) Wrap(a server.Authenticator) server.Authenticator {
	if d == nil {
		return a
	}
	return &observedAuthenticator{auth: a, diagnostics: d}
}

type observedAuthenticator struct {
	auth        server.Authenticator
	diagnostics *Diagnostics
}

func (a *observedAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	if a.auth != nil {
		ok, id = a.auth.Authenticate(addr, auth, tx)
	}
	if ok {
		a.diagnostics.accepted.Add(1)
	} else {
		a.diagnostics.rejected.Add(1)
	}
	return ok, id
}
