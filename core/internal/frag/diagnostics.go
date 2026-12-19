package frag

import "sync/atomic"

var diagnostics atomic.Pointer[Diagnostics]

// SetDiagnostics enables process-wide fragmentation counters. Passing nil
// disables collection (the default). In-flight calls may finish recording
// to the previous collector.
func SetDiagnostics(d *Diagnostics) {
	diagnostics.Store(d)
}

// Diagnostics counts only fragmentation and reassembly events. Unfragmented
// messages do not contribute. The zero value is ready for use.
type Diagnostics struct {
	created      atomic.Uint64
	unsplittable atomic.Uint64
	accepted     atomic.Uint64
	completed    atomic.Uint64
	dropped      atomic.Uint64
	evicted      atomic.Uint64
}

type DiagnosticSnapshot struct {
	FragmentsCreated      uint64 // output fragments, independent of delivery
	FragmentationDrops    uint64 // packets that could not be split
	FragmentsAccepted     uint64 // unique input fragments, including the final one
	ReassembliesCompleted uint64
	FragmentsDropped      uint64 // malformed, duplicate or overflowing input
	ReassembliesEvicted   uint64 // incomplete packets discarded
}

// Snapshot reads each counter independently without resetting it.
func (d *Diagnostics) Snapshot() DiagnosticSnapshot {
	return DiagnosticSnapshot{
		FragmentsCreated:      d.created.Load(),
		FragmentationDrops:    d.unsplittable.Load(),
		FragmentsAccepted:     d.accepted.Load(),
		ReassembliesCompleted: d.completed.Load(),
		FragmentsDropped:      d.dropped.Load(),
		ReassembliesEvicted:   d.evicted.Load(),
	}
}
