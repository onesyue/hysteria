package congestion

import (
	"sync"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// State describes the latest decision of a send gate on the current path.
type State uint8

const (
	Unknown State = iota // no decision observed yet
	Ready
	Limited
)

// Snapshot records the latest pacing and window checks independently.
// It contains no packet, peer, timestamp or exact traffic volume.
type Snapshot struct {
	Pacing State
	Window State
}

// Diagnostics belongs to one connection. Only the send loop accesses the
// controller. Readers get copies of already observed decisions.
type Diagnostics struct {
	mu      sync.Mutex
	current *Snapshot
}

// Snapshot returns unknown states until the corresponding checks run.
func (d *Diagnostics) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.current == nil {
		return Snapshot{}
	}
	return *d.current
}

// Preserve extended congestion events and the sender's exact gate semantics.
type observedSender struct {
	congestion.CongestionControlEx
	diagnostics *Diagnostics
	state       *Snapshot
}

func (d *Diagnostics) wrap(sender congestion.CongestionControlEx) congestion.CongestionControlEx {
	if d == nil {
		return sender
	}
	// Old callbacks after a migration can only update the old snapshot.
	state := new(Snapshot)
	d.mu.Lock()
	d.current = state
	d.mu.Unlock()
	return &observedSender{sender, d, state}
}

func (s *observedSender) observe(gate *State, allowed bool) bool {
	s.diagnostics.mu.Lock()
	if allowed {
		*gate = Ready
	} else {
		*gate = Limited
	}
	s.diagnostics.mu.Unlock()
	return allowed
}

func (s *observedSender) HasPacingBudget(now monotime.Time) bool {
	return s.observe(&s.state.Pacing, s.CongestionControlEx.HasPacingBudget(now))
}

func (s *observedSender) CanSend(inFlight congestion.ByteCount) bool {
	return s.observe(&s.state.Window, s.CongestionControlEx.CanSend(inFlight))
}
