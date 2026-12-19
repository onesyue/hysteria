package masq

import "sync/atomic"

// Diagnostics counts dispatch decisions made by MasqTCPServer. Its zero value
// is ready for use. Multiple servers can share the same pointer.
type Diagnostics struct {
	handled, redirected, connectRejected, invalid atomic.Uint64
}

// Snapshot counts each request once. Handled means passed to the handler,
// regardless of the response status. Invalid includes missing server inputs.
type Snapshot struct {
	Handled         uint64
	Redirected      uint64
	ConnectRejected uint64
	Invalid         uint64
}

// Snapshot reads each counter atomically without resetting it.
func (d *Diagnostics) Snapshot() Snapshot {
	return Snapshot{
		Handled:         d.handled.Load(),
		Redirected:      d.redirected.Load(),
		ConnectRejected: d.connectRejected.Load(),
		Invalid:         d.invalid.Load(),
	}
}
