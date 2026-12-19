package frag

import (
	"bytes"
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestFragUDPMessageBudget(t *testing.T) {
	m := protocol.UDPMessage{Addr: "a", Data: []byte("abcd")}
	header := m.HeaderSize()
	for _, budget := range []int{math.MinInt, -1, 0, header - 1, header} {
		if FragUDPMessage(&m, budget) != nil {
			t.Fatalf("accepted budget %d", budget)
		}
	}
	if got := FragUDPMessage(&m, m.Size()); len(got) != 1 {
		t.Fatal("exact fit was fragmented")
	}
	parts := FragUDPMessage(&m, header+2)
	if len(parts) != 2 {
		t.Fatal("expected two fragments")
	}
	parts[0].Data = append(parts[0].Data, 'x')
	if string(parts[1].Data) != "cd" {
		t.Fatal("append overwrote the next fragment")
	}
}

func TestDefraggerOwnsPendingData(t *testing.T) {
	var d Defragger
	m := protocol.UDPMessage{FragCount: 2, Data: []byte("a")}
	if d.Feed(&m) != nil {
		t.Fatal("premature completion")
	}
	m.FragID = 1
	m.Data[0] = 'b'
	got := d.Feed(&m)
	if got == nil || string(got.Data) != "ab" || got.FragID != 0 || got.FragCount != 1 {
		t.Fatal("reused input corrupted the packet")
	}
	if m.FragID != 1 || m.FragCount != 2 || string(m.Data) != "b" {
		t.Fatal("Feed modified the caller's message")
	}
}

func TestDefraggerReleasesCompletedPacket(t *testing.T) {
	var d Defragger
	for range 2 {
		first := protocol.UDPMessage{FragCount: 2, Data: []byte("a")}
		last := protocol.UDPMessage{FragCount: 2, FragID: 1, Data: []byte("b")}
		if d.Feed(&first) != nil || d.Feed(&last) == nil {
			t.Fatal("packet ID could not be reused")
		}
		if d.pending.frags != nil {
			t.Fatal("completed packet still retained")
		}
	}
}

func TestDefraggerSizeOverflow(t *testing.T) {
	var d Defragger
	m := protocol.UDPMessage{FragCount: 2, Data: []byte("a")}
	d.Feed(&m)
	// Exercise the addition boundary without allocating a huge buffer.
	d.pending.size = math.MaxInt
	m.FragID = 1
	if d.Feed(&m) != nil || d.pending.frags != nil {
		t.Fatal("overflowing assembly was not discarded")
	}
}

func TestDefraggerRejectsMalformedAndMixedFragments(t *testing.T) {
	var d Defragger
	if d.Feed(&protocol.UDPMessage{Data: []byte("x")}) != nil {
		t.Fatal("accepted zero fragment count")
	}
	// The protocol ignores the fragment ID on unfragmented packets.
	single := &protocol.UDPMessage{FragCount: 1, FragID: 9}
	if d.Feed(single) != single {
		t.Fatal("unfragmented message did not pass through")
	}
	for _, tt := range []struct {
		name string
		last protocol.UDPMessage
	}{
		{"session", protocol.UDPMessage{SessionID: 2, Addr: "a"}},
		{"address", protocol.UDPMessage{SessionID: 1, Addr: "b"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var d Defragger
			first := protocol.UDPMessage{SessionID: 1, Addr: "a", FragCount: 2, Data: []byte("a")}
			last := tt.last
			last.FragCount, last.FragID, last.Data = 2, 1, []byte("b")
			if d.Feed(&first) != nil || d.Feed(&last) != nil {
				t.Fatal("combined unrelated fragments")
			}
		})
	}
}

func TestDefraggerConcurrentFeed(t *testing.T) {
	data := make([]byte, math.MaxUint8)
	for i := range data {
		data[i] = byte(i)
	}
	m := protocol.UDPMessage{Addr: "a", Data: data}
	parts := FragUDPMessage(&m, m.HeaderSize()+1)
	var d Defragger
	var wg sync.WaitGroup
	var completed atomic.Int32
	for i := range parts {
		wg.Go(func() {
			if got := d.Feed(&parts[i]); got != nil {
				completed.Add(1)
				if !bytes.Equal(got.Data, data) {
					t.Error("out-of-order assembly corrupted data")
				}
			}
		})
	}
	wg.Wait()
	if completed.Load() != 1 {
		t.Fatal("expected exactly one completed packet")
	}
}
