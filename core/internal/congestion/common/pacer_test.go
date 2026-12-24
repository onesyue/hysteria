package common

import (
	"math"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestPacerInvalidInputs(t *testing.T) {
	var rate congestion.ByteCount = 1000
	p := NewPacer(func() congestion.ByteCount { return rate })
	for _, invalid := range []congestion.ByteCount{-1, 0, math.MaxInt64} {
		p.SetMaxDatagramSize(invalid)
	}
	if p.maxDatagramSize != congestion.InitialPacketSize {
		t.Fatal("invalid datagram size applied")
	}
	p.SentPacket(0, p.Budget(0))
	p.SentPacket(1, -1)
	if p.Budget(0) != 0 {
		t.Fatal("invalid send or zero timestamp credited the bucket")
	}
	for _, rate = range []congestion.ByteCount{0, -1} {
		if p.Budget(1000) != 0 || p.TimeUntilSend() != math.MaxInt64 {
			t.Fatal("invalid rate allowed a send")
		}
	}
}

func TestPacerRefill(t *testing.T) {
	var rate congestion.ByteCount = 3
	p := NewPacer(func() congestion.ByteCount { return rate })
	p.SetMaxDatagramSize(1)
	const start = monotime.Time(time.Second)
	p.SentPacket(start, maxBurstPackets)
	p.SentPacket(start-1, 1)
	due := p.TimeUntilSend()
	if due != start+333333334 || p.Budget(start-1) != 0 || p.Budget(due-1) != 0 || p.Budget(due) != 1 {
		t.Fatal("unexpected refill boundary")
	}
	rate = math.MaxInt64
	const burst = math.MaxInt64 / 250 // four milliseconds of bandwidth
	if p.Budget(start+1) != math.MaxInt64/1_000_000_000 || p.Budget(math.MaxInt64) != burst {
		t.Fatal("burst or refill wrapped")
	}
	p.SentPacket(math.MaxInt64-1, burst)
	if p.TimeUntilSend() != math.MaxInt64 {
		t.Fatal("deadline wrapped")
	}
}

func TestPacerFirstDatagramAfterResize(t *testing.T) {
	p := NewPacer(func() congestion.ByteCount { return 1000 })
	p.SetMaxDatagramSize(math.MaxUint16)
	if p.Budget(1) < math.MaxUint16 || p.TimeUntilSend() != 0 {
		t.Fatal("first packet delayed despite a full bucket")
	}
}

func TestPacerDeadlineAtTimeZero(t *testing.T) {
	p := NewPacer(func() congestion.ByteCount { return 1200 })
	p.SetMaxDatagramSize(1200)
	start := -monotime.Time(time.Second)
	p.SentPacket(start, p.Budget(start))
	if due := p.TimeUntilSend(); due != 1 || p.Budget(due) < 1200 {
		t.Fatalf("deadline at the immediate-send sentinel: %v", due)
	}
}
