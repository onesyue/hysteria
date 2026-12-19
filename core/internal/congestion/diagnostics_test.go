package congestion

import (
	"sync"
	"testing"

	"github.com/apernet/hysteria/core/v2/internal/congestion/bbr"
	"github.com/apernet/hysteria/core/v2/internal/congestion/brutal"
	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

type fixedClock struct{}

func (fixedClock) Now() monotime.Time { return 1 }

func TestSendDecisionSnapshot(t *testing.T) {
	var d Diagnostics
	b := bbr.NewBbrSender(fixedClock{}, 1200, bbr.ProfileStandard)
	if (*Diagnostics)(nil).wrap(b) != b || d.Snapshot() != (Snapshot{}) {
		t.Fatal("diagnostics were not opt-in")
	}
	first := d.wrap(b)
	if !first.HasPacingBudget(1) || first.CanSend(first.GetCongestionWindow()) {
		t.Fatal("changed BBR send decisions")
	}
	before := d.Snapshot()
	first.OnPacketSent(1, 0, 1, 1<<20, false)
	if first.HasPacingBudget(1) || !first.CanSend(0) || d.Snapshot() != (Snapshot{Pacing: Limited, Window: Ready}) {
		t.Fatal("missing updated pacing or window decision")
	}
	if before != (Snapshot{Pacing: Ready, Window: Limited}) {
		t.Fatal("unexpected previous decisions")
	}
	next := d.wrap(brutal.NewBrutalSender(1000, false))
	first.CanSend(0)
	if d.Snapshot() != (Snapshot{}) {
		t.Fatal("migration retained stale state")
	}
	if !next.CanSend(next.GetCongestionWindow()) || d.Snapshot() != (Snapshot{Window: Ready}) {
		t.Fatal("changed Brutal inclusive window boundary")
	}
	// Loss compensation is updated only via the extended event interface.
	next.OnCongestionEventEx(0, 1, nil, make([]congestion.LostPacketInfo, 50))
	next.OnPacketSent(1, 0, 1, 1<<20, false)
	if next.TimeUntilSend(0) != 1+monotime.Time(congestion.InitialPacketSize)*1_000_000_000/1250 {
		t.Fatal("extended congestion events not forwarded")
	}
}

func TestConcurrentDecisionSnapshot(t *testing.T) {
	var d Diagnostics
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			s := d.wrap(brutal.NewBrutalSender(1000, true))
			s.CanSend(0)
			s.HasPacingBudget(1)
		}
	})
	for range 100 {
		if s := d.Snapshot(); s.Pacing == Ready && s.Window != Ready {
			t.Fatal("inconsistent send observations")
		}
	}
	wg.Wait()
	if d.Snapshot() != (Snapshot{Pacing: Ready, Window: Ready}) {
		t.Fatal("missing last decisions")
	}
}
