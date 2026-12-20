package frag

import (
	"bytes"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func fragment(id uint8, data string) *protocol.UDPMessage {
	return &protocol.UDPMessage{SessionID: 1, PacketID: 7, FragID: id, FragCount: 2, Addr: "test", Data: []byte(data)}
}

func TestFragUDPMessageInvalidSize(t *testing.T) {
	m := fragment(0, "ab")
	for _, size := range []int{math.MinInt, -1, 0, m.HeaderSize() - 1, m.HeaderSize()} {
		if FragUDPMessage(m, size) != nil {
			t.Fatalf("accepted a datagram size of %d", size)
		}
	}
	if FragUDPMessage(nil, 1) != nil || len(FragUDPMessage(m, m.HeaderSize()+1)) != 2 {
		t.Fatal("unexpected fragmentation result at size boundary")
	}
}

func TestDefraggerSnapshotAndOwnership(t *testing.T) {
	d := NewDefraggerWithDiagnostics(0, nil)
	last := fragment(1, "b")
	if d.Feed(last) != nil {
		t.Fatal("first fragment completed packet")
	}
	if d.Feed(last) != nil || d.Feed(fragment(2, "x")) != nil {
		t.Fatal("unexpected completion")
	}
	last.Data[0] = 'x'
	last.FragID = 0
	badSession, badAddr := fragment(0, "a"), fragment(0, "a")
	badSession.SessionID++
	badAddr.Addr = "other"
	for _, bad := range []*protocol.UDPMessage{nil, {}, fragment(0, ""), badSession, badAddr} {
		if d.Feed(bad) != nil {
			t.Fatal("accepted malformed or unrelated fragment")
		}
	}
	before := d.Snapshot()
	first := fragment(0, "a")
	got := d.Feed(first)
	if got == nil || string(got.Data) != "ab" || got.FragCount != 1 || got.FragID != 0 || string(first.Data) != "a" {
		t.Fatal("reassembly borrowed or modified input")
	}
	if d.packet.parts != nil || d.packet.addr != "" || d.Feed(first) != nil || d.Feed(fragment(1, "b")) != nil {
		t.Fatal("retained or replayed completed packet")
	}
	if before != (Snapshot{Invalid: 6, Duplicate: 1}) || d.Snapshot() != (Snapshot{Invalid: 6, Duplicate: 3, Completed: 1}) {
		t.Fatal("unexpected snapshot counts")
	}
}

func TestDefraggerSizeBound(t *testing.T) {
	d := NewDefraggerWithDiagnostics(0, nil)
	m := fragment(1, "")
	m.Data = make([]byte, math.MaxUint16+1)
	d.Feed(m)
	if d.packet.parts != nil {
		t.Fatal("retained oversized first fragment")
	}
	m.Data = m.Data[:math.MaxUint16-1]
	d.Feed(m)
	if d.Feed(fragment(0, "ab")) != nil || d.packet.parts != nil || d.Snapshot().Oversize != 2 {
		t.Fatal("did not discard oversized assembly")
	}
	d.Feed(m)
	got := d.Feed(fragment(0, "a"))
	if got == nil || len(got.Data) != math.MaxUint16 || got.Data[0] != 'a' {
		t.Fatal("failed to reassemble at the boundary")
	}
}

func TestDefraggerExpiration(t *testing.T) {
	now := time.Unix(0, 0)
	var d *Defragger
	d = NewDefraggerWithDiagnostics(time.Second, func() time.Time {
		_ = d.Snapshot() // A clock callback must run outside the state lock.
		return now
	})
	a, b := fragment(0, "a"), fragment(1, "b")
	d.Feed(a)
	now = now.Add(time.Second - 1)
	d.Feed(a)
	now = now.Add(1)
	if d.Snapshot() != (Snapshot{Duplicate: 1}) || d.Feed(b) != nil {
		t.Fatal("snapshot changed state or duplicate extended the deadline")
	}
	next := fragment(0, "c")
	next.PacketID++
	d.Feed(next)
	if d.Snapshot() != (Snapshot{Timeouts: 1, Duplicate: 1, Replaced: 1}) {
		t.Fatal("expected one timeout and one replacement")
	}
	next.FragID = 1
	now = now.Add(time.Second - 1)
	if d.Feed(next) == nil {
		t.Fatal("expired early")
	}
	var plain Defragger
	plain.Feed(a)
	if plain.Feed(b) == nil || plain.Snapshot() != (Snapshot{}) {
		t.Fatal("unexpected default diagnostics")
	}
}

func TestDefraggerConcurrentFeed(t *testing.T) {
	d := NewDefraggerWithDiagnostics(0, nil)
	m := fragment(0, "")
	m.Data = bytes.Repeat([]byte{'a'}, math.MaxUint8)
	frags := FragUDPMessage(m, m.HeaderSize()+1)
	var wg sync.WaitGroup
	for i := range frags {
		wg.Go(func() {
			got := d.Feed(&frags[i])
			if got != nil && !bytes.Equal(got.Data, m.Data) {
				t.Error("corrupt reassembly")
			}
			_ = d.Snapshot()
		})
	}
	wg.Wait()
	if d.Snapshot() != (Snapshot{Completed: 1}) {
		t.Fatal("expected exactly one completion")
	}
}

func TestDefraggerRejectsImpossiblePackets(t *testing.T) {
	d := NewDefraggerWithDiagnostics(0, nil)
	first := fragment(0, "a")
	d.Feed(first)

	// Conflicting metadata and a new packet that cannot possibly fit must
	// leave the original packet available for completion.
	conflict := fragment(1, "b")
	conflict.FragCount = 3
	impossible := fragment(1, "")
	impossible.PacketID++
	impossible.Data = make([]byte, math.MaxUint16)
	d.Feed(conflict)
	d.Feed(impossible)
	if got := d.Feed(fragment(1, "b")); got == nil || string(got.Data) != "ab" {
		t.Fatal("invalid fragment displaced a valid packet")
	}

	// Even an empty final fragment could not make this a valid packet:
	// the wire decoder requires at least one byte per fragment.
	large := fragment(0, "")
	large.PacketID++
	large.FragCount = 3
	large.Data = make([]byte, math.MaxUint16-2)
	d.Feed(large)
	large.FragID, large.Data = 1, []byte("ab")
	if d.Feed(large) != nil || d.packet.parts != nil {
		t.Fatal("retained a packet with no space for the missing fragment")
	}
	if got := d.Snapshot(); got != (Snapshot{Invalid: 1, Oversize: 2, Completed: 1}) {
		t.Fatalf("unexpected diagnostic counts: %+v", got)
	}
}

func TestDefraggerSinglePacketBounds(t *testing.T) {
	d := NewDefraggerWithDiagnostics(0, nil)
	m := fragment(math.MaxUint8, "x")
	m.FragCount = 1
	// PROTOCOL.md makes both IDs irrelevant for an unfragmented packet.
	if d.Feed(m) != m {
		t.Fatal("rejected a single packet with a nonzero fragment ID")
	}
	m.Data = nil
	if d.Feed(m) != nil {
		t.Fatal("accepted an empty payload")
	}
	m.Data = make([]byte, math.MaxUint16+1)
	if d.Feed(m) != nil || FragUDPMessage(m, 1200) != nil {
		t.Fatal("accepted a payload larger than the reassembly limit")
	}
	if got := d.Snapshot(); got != (Snapshot{Invalid: 1, Oversize: 1}) {
		t.Fatalf("unexpected diagnostic counts: %+v", got)
	}
}
