package frag

import (
	"sync"
	"testing"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestFragmentDiagnostics(t *testing.T) {
	if diagnostics.Load() != nil {
		t.Fatal("diagnostics enabled by default")
	}
	var stats Diagnostics
	SetDiagnostics(&stats)
	t.Cleanup(func() { SetDiagnostics(nil) })
	m := protocol.UDPMessage{Addr: "a", FragCount: 1, Data: []byte("abc")}
	var d Defragger
	if len(FragUDPMessage(&m, m.Size())) != 1 || d.Feed(&m) != &m || stats.Snapshot() != (DiagnosticSnapshot{}) {
		t.Fatal("unfragmented message affected diagnostics")
	}
	if FragUDPMessage(&m, m.HeaderSize()) != nil {
		t.Fatal("accepted zero payload budget")
	}
	parts := FragUDPMessage(&m, m.HeaderSize()+2)
	if len(parts) != 2 {
		t.Fatal("expected two fragments")
	}
	stale := parts[0]
	stale.PacketID++
	bad := parts[0]
	bad.FragID = bad.FragCount
	for _, part := range []*protocol.UDPMessage{&stale, &parts[1], &parts[1], &bad} {
		if d.Feed(part) != nil {
			t.Fatal("premature completion")
		}
	}
	if got := d.Feed(&parts[0]); got == nil || string(got.Data) != "abc" {
		t.Fatal("assembly failed")
	}
	want := DiagnosticSnapshot{
		FragmentsCreated: 2, FragmentationDrops: 1,
		FragmentsAccepted: 3, ReassembliesCompleted: 1,
		FragmentsDropped: 2, ReassembliesEvicted: 1,
	}
	if got := stats.Snapshot(); got != want {
		t.Fatalf("fragment counts = %+v, want %+v", got, want)
	}
	SetDiagnostics(nil)
	FragUDPMessage(&m, m.HeaderSize())
	d.Feed(&bad)
	if stats.Snapshot() != want {
		t.Fatal("disabled collector changed")
	}
}

func TestFragmentDiagnosticsConcurrent(t *testing.T) {
	var a, b Diagnostics
	SetDiagnostics(&a)
	t.Cleanup(func() { SetDiagnostics(nil) })
	var wg sync.WaitGroup
	m := protocol.UDPMessage{Addr: "a", Data: []byte("ab")}
	for _, next := range []*Diagnostics{&a, &b} {
		wg.Go(func() {
			var d Defragger
			for range 100 {
				SetDiagnostics(next)
				parts := FragUDPMessage(&m, m.HeaderSize()+1)
				for i := range parts {
					d.Feed(&parts[i])
				}
				_ = next.Snapshot()
			}
		})
	}
	wg.Wait()
	x, y := a.Snapshot(), b.Snapshot()
	if x.FragmentsCreated+y.FragmentsCreated != 400 || x.FragmentsAccepted+y.FragmentsAccepted != 400 ||
		x.ReassembliesCompleted+y.ReassembliesCompleted != 200 {
		t.Fatal("concurrent collector changes lost or duplicated events")
	}
}
