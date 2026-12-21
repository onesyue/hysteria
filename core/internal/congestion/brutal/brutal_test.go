package brutal

import (
	"math"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// feedAckRate drives a single sampling slot with the given number of acked and
// lost packets and returns the resulting ackRate.
func feedAckRate(disableLossCompensation bool, ackCount, lossCount int) float64 {
	b := NewBrutalSender(1000000, disableLossCompensation)
	acked := make([]congestion.AckedPacketInfo, ackCount)
	lost := make([]congestion.LostPacketInfo, lossCount)
	// eventTime lands in a fixed slot; a single event carries enough samples.
	b.OnCongestionEventEx(0, monotime.Time(5*time.Second), acked, lost)
	return b.ackRate
}

func TestBrutalLossCompensation(t *testing.T) {
	tests := []struct {
		name      string
		ack, loss int
		want      float64 // expected ackRate when compensation is ENABLED
	}{
		{"no loss", 100, 0, 1.0},
		{"20% loss", 80, 20, 0.8},
		{"50% loss clamps to floor", 50, 50, minAckRate}, // 0.5 clamped up to 0.8
		{"few samples stays 1", 10, 5, 1.0},              // below minSampleCount
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Compensation enabled (default behavior): ackRate reacts to loss.
			if got := feedAckRate(false, tt.ack, tt.loss); got != tt.want {
				t.Errorf("compensation on: ackRate = %v, want %v", got, tt.want)
			}
			// Compensation disabled: ackRate must stay pinned at 1 regardless.
			if got := feedAckRate(true, tt.ack, tt.loss); got != 1.0 {
				t.Errorf("compensation off: ackRate = %v, want 1.0", got)
			}
		})
	}
}

type fixedRTT struct {
	congestion.RTTStatsProvider
	rtt time.Duration
}

func (s fixedRTT) SmoothedRTT() time.Duration { return s.rtt }

func TestBrutalWindowBounds(t *testing.T) {
	b := NewBrutalSender(1000000, false)
	if b.GetCongestionWindow() != 10240 {
		t.Fatal("missing RTT did not use startup window")
	}
	b.SetMaxDatagramSize(1400)
	b.SetMaxDatagramSize(-1)
	b.SetMaxDatagramSize(0)
	b.SetMaxDatagramSize(math.MaxInt64)
	for _, tc := range []struct {
		name string
		rtt  time.Duration
		want congestion.ByteCount
	}{
		{"negative", -1, 10240},
		{"zero", 0, 10240},
		{"short", time.Nanosecond, 1400},
		{"normal", time.Millisecond * 20, 40000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.SetRTTStatsProvider(fixedRTT{rtt: tc.rtt})
			if b.GetCongestionWindow() != tc.want {
				t.Fatal("incorrect congestion window")
			}
		})
	}
	b = NewBrutalSender(math.MaxUint64, false)
	b.SetRTTStatsProvider(fixedRTT{rtt: time.Second})
	b.OnCongestionEventEx(0, -monotime.Time(time.Second), nil, make([]congestion.LostPacketInfo, 50))
	if b.GetCongestionWindow() != math.MaxInt64 || !b.HasPacingBudget(1) || b.ackRate != minAckRate {
		t.Fatal("compensated rate or window overflowed")
	}
}

func TestBrutalLossWindow(t *testing.T) {
	b := NewBrutalSender(1000, false)
	const second = monotime.Time(time.Second)
	lost := make([]congestion.LostPacketInfo, minSampleCount)
	acked := make([]congestion.AckedPacketInfo, minSampleCount)
	b.OnCongestionEventEx(0, 10*second, nil, lost)
	b.OnCongestionEventEx(0, 5*second, acked, nil)
	if b.ackRate != minAckRate {
		t.Fatalf("expired event replaced the newest slot: %v", b.ackRate)
	}
	b.OnCongestionEventEx(0, 15*second, acked, nil)
	b.OnCongestionEventEx(0, 11*second, nil, lost)
	if b.ackRate != minAckRate {
		t.Fatalf("late sample in the current window was lost: %v", b.ackRate)
	}
	b.OnCongestionEventEx(0, 16*second, nil, nil)
	if b.ackRate != 1 {
		t.Fatalf("loss survived beyond the five sampling slots: %v", b.ackRate)
	}
}

func TestBrutalLossAcrossTimeZero(t *testing.T) {
	b := NewBrutalSender(1000, false)
	b.OnCongestionEventEx(0, -1, nil, make([]congestion.LostPacketInfo, minSampleCount))
	b.OnCongestionEventEx(0, 4*monotime.Time(time.Second), nil, nil)
	if b.ackRate != 1 {
		t.Fatalf("sample immediately before second zero did not expire: %v", b.ackRate)
	}
}

func TestBrutalCounterOverflow(t *testing.T) {
	b := NewBrutalSender(1000, false)
	b.pktInfoSlots[0] = pktInfo{LossCount: math.MaxUint64}
	b.OnCongestionEventEx(0, 0, nil, make([]congestion.LostPacketInfo, 1))
	if b.ackRate != minAckRate {
		t.Fatalf("loss counter wrapped: %v", b.ackRate)
	}
	b.pktInfoSlots[1] = pktInfo{Timestamp: 1, AckCount: math.MaxUint64}
	b.OnCongestionEventEx(0, monotime.Time(time.Second), nil, nil)
	if b.ackRate != minAckRate {
		t.Fatalf("combined sample count wrapped: %v", b.ackRate)
	}
}

func TestBrutalExtremeRTT(t *testing.T) {
	b := NewBrutalSender(math.MaxUint64, false)
	b.SetMaxDatagramSize(math.MaxUint16)
	b.OnCongestionEventEx(0, 0, nil, make([]congestion.LostPacketInfo, minSampleCount))
	for _, tc := range []struct {
		rtt  time.Duration
		want congestion.ByteCount
	}{
		{math.MinInt64, math.MaxUint16},
		{0, math.MaxUint16},
		{time.Nanosecond, math.MaxInt64 / 500_000_000},
		{250 * time.Millisecond, math.MaxInt64 / 2},
		{time.Duration(math.MaxInt64), math.MaxInt64},
	} {
		b.SetRTTStatsProvider(fixedRTT{rtt: tc.rtt})
		if got := b.GetCongestionWindow(); got != tc.want {
			t.Errorf("RTT %v: window = %d, want %d", tc.rtt, got, tc.want)
		}
	}
}

func TestBrutalPacingUnderTotalLoss(t *testing.T) {
	for _, tc := range []struct {
		disabled bool
		delay    time.Duration
		window   congestion.ByteCount
	}{
		{false, 800 * time.Millisecond, 3000},
		{true, time.Second, 2400},
	} {
		b := NewBrutalSender(1200, tc.disabled)
		b.SetMaxDatagramSize(1200)
		b.SetRTTStatsProvider(fixedRTT{rtt: time.Second})
		b.OnCongestionEventEx(0, 0, nil, make([]congestion.LostPacketInfo, minSampleCount))
		b.OnPacketSent(0, 0, 1, b.pacer.Budget(0), true)
		due := b.TimeUntilSend(0)
		if due != monotime.Time(tc.delay) || b.HasPacingBudget(due-1) || !b.HasPacingBudget(due) {
			t.Errorf("disabled=%v: incorrect pacing boundary at %v", tc.disabled, due)
		}
		if got := b.GetCongestionWindow(); got != tc.window {
			t.Errorf("disabled=%v: window = %d, want %d", tc.disabled, got, tc.window)
		}
	}
}
