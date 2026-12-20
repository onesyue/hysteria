package proxymux

import (
	"net"
	"sync/atomic"
)

// Diagnostics counts the first-byte decisions for a shared listener.
// No connection identifiers or error values are retained.
type Diagnostics struct {
	http, socks, readErrors, unavailable atomic.Uint64
}

// Snapshot is a detached view of completed routing attempts.
type Snapshot struct {
	HTTP, SOCKS, ReadErrors, Unavailable uint64
}

// EnableDiagnostics starts counting new connections on both protocols.
// Repeated calls on the same mux return the same handle. Other listeners
// return nil. Reading a nil handle yields an empty snapshot.
func EnableDiagnostics(listener net.Listener) *Diagnostics {
	sl, ok := listener.(*subListener)
	if !ok || sl == nil {
		return nil
	}
	m := sl.mux
	m.lock.Lock()
	defer m.lock.Unlock()
	if m.diagnostics == nil {
		m.diagnostics = &Diagnostics{}
	}
	return m.diagnostics
}

func (d *Diagnostics) Snapshot() Snapshot {
	if d == nil {
		return Snapshot{}
	}
	return Snapshot{
		HTTP:        d.http.Load(),
		SOCKS:       d.socks.Load(),
		ReadErrors:  d.readErrors.Load(),
		Unavailable: d.unavailable.Load(),
	}
}

func (d *Diagnostics) routed(b byte) {
	if d != nil {
		if b == 5 {
			d.socks.Add(1)
		} else {
			d.http.Add(1)
		}
	}
}

func (d *Diagnostics) readError() {
	if d != nil {
		d.readErrors.Add(1)
	}
}

func (d *Diagnostics) routeUnavailable() {
	if d != nil {
		d.unavailable.Add(1)
	}
}
