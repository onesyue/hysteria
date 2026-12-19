package pmtud

import (
	"math"
	"sync"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"
)

// Snapshot counts explicit probe events and transport-confirmed MTU updates.
// Updates are not inferred from sends minus losses: probes may be in flight.
type Snapshot struct {
	ProbesSent, ProbesLost  uint64
	Updates, InvalidUpdates uint64
	LastMTU                 uint16
	Done                    bool
}

// Diagnostics is an optional, per-connection QUIC trace. Return a fresh
// instance from the QUIC tracer factory, or forward events to RecordEvent
// from an existing recorder. No event, header or path identifier is retained.
type Diagnostics struct {
	mu    sync.Mutex
	stats Snapshot
}

var _ qlogwriter.Trace = (*Diagnostics)(nil)

type recorder struct{ *Diagnostics }

func (d *Diagnostics) AddProducer() qlogwriter.Recorder { return recorder{d} }
func (recorder) Close() error                           { return nil }

// RecordEvent ignores non-probe traffic, including unrelated losses.
func (d *Diagnostics) RecordEvent(event qlogwriter.Event) {
	switch e := event.(type) {
	case qlog.PacketSent:
		if e.IsMTUProbePacket {
			d.sent()
		}
	case *qlog.PacketSent:
		if e != nil && e.IsMTUProbePacket {
			d.sent()
		}
	case qlog.PacketLost:
		if e.IsMTUProbePacket {
			d.lost()
		}
	case *qlog.PacketLost:
		if e != nil && e.IsMTUProbePacket {
			d.lost()
		}
	case qlog.MTUUpdated:
		d.updated(e)
	case *qlog.MTUUpdated:
		if e != nil {
			d.updated(*e)
		}
	}
}

func (d *Diagnostics) sent() {
	d.mu.Lock()
	d.stats.ProbesSent++
	d.mu.Unlock()
}

func (d *Diagnostics) lost() {
	d.mu.Lock()
	d.stats.ProbesLost++
	d.mu.Unlock()
}

func (d *Diagnostics) updated(e qlog.MTUUpdated) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e.Value < congestion.MinInitialPacketSize || e.Value > math.MaxUint16 {
		d.stats.InvalidUpdates++
		return
	}
	d.stats.Updates++
	d.stats.LastMTU = uint16(e.Value)
	d.stats.Done = e.Done
}

// Snapshot returns a consistent, read-only copy across all producers.
func (d *Diagnostics) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stats
}
