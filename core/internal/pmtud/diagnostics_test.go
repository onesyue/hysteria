package pmtud

import (
	"math"
	"sync"
	"testing"

	"github.com/apernet/quic-go/qlog"
)

func TestProbeSnapshot(t *testing.T) {
	var d Diagnostics
	r := d.AddProducer()
	r.RecordEvent(nil)
	r.RecordEvent((*qlog.MTUUpdated)(nil))
	r.RecordEvent(qlog.PacketSent{})
	r.RecordEvent(&qlog.PacketLost{})
	r.RecordEvent(qlog.PacketReceived{})
	if d.Snapshot() != (Snapshot{}) {
		t.Fatal("unrelated events changed probe counters")
	}
	r.RecordEvent(&qlog.PacketSent{IsMTUProbePacket: true})
	r.RecordEvent(qlog.PacketLost{IsMTUProbePacket: true})
	r.RecordEvent(qlog.PacketSent{IsMTUProbePacket: true})
	r.RecordEvent(qlog.MTUUpdated{Value: 1300})
	before := d.Snapshot()
	r.RecordEvent(&qlog.MTUUpdated{Value: 1400, Done: true})
	for _, size := range []int{-1, 0, 1199, math.MaxUint16 + 1} {
		r.RecordEvent(qlog.MTUUpdated{Value: size})
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if before != (Snapshot{ProbesSent: 2, ProbesLost: 1, Updates: 1, LastMTU: 1300}) ||
		d.Snapshot() != (Snapshot{ProbesSent: 2, ProbesLost: 1, Updates: 2, LastMTU: 1400, Done: true, InvalidUpdates: 4}) {
		t.Fatal("unexpected probe outcomes or invalid update overwrote confirmed size")
	}
}

func TestConcurrentProbeRecorders(t *testing.T) {
	var d Diagnostics
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			r := d.AddProducer()
			defer r.Close()
			for range 100 {
				r.RecordEvent(&qlog.PacketLost{IsMTUProbePacket: true})
				_ = d.Snapshot()
			}
		})
	}
	wg.Wait()
	if d.Snapshot() != (Snapshot{ProbesLost: 400}) {
		t.Fatal("lost observations across producers")
	}
}
