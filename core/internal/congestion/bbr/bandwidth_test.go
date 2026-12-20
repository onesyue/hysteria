package bbr

import (
	"math"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestBandwidthArithmetic(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bytes congestion.ByteCount
		delta time.Duration
		want  Bandwidth
	}{
		{"zero duration", 1, 0, 0},
		{"negative duration", 1, -1, 0},
		{"negative bytes", -1, time.Second, 0},
		{"whole bytes", 5, 2 * time.Second, 16},
		{"wide intermediate", 20_000_000_000, time.Second, 160_000_000_000},
		{"wide result", math.MaxInt64, 1, infBandwidth},
		{"wide bits", math.MaxInt64, time.Second, infBandwidth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := BandwidthFromDelta(tc.bytes, tc.delta); got != tc.want {
				t.Fatalf("rate = %d, want %d", got, tc.want)
			}
		})
	}
	const rate = 10_000_000_000
	if bdpFromRttAndBandwidth(time.Second, rate) != 1_250_000_000 ||
		bytesFromBandwidthAndTimeDelta(rate, -1) != 0 ||
		bytesFromBandwidthAndTimeDelta(infBandwidth, math.MaxInt64) != math.MaxInt64 ||
		Bandwidth(rate).withGain(-1) != 0 || Bandwidth(rate).withGain(math.NaN()) != 0 ||
		infBandwidth.withGain(2) != infBandwidth {
		t.Fatal("invalid bandwidth product")
	}
	if timeDeltaFromBytesAndBandwidth(1, 0) != 0 ||
		timeDeltaFromBytesAndBandwidth(1_250_000_000, rate) != time.Second ||
		timeDeltaFromBytesAndBandwidth(math.MaxInt64, 1) != math.MaxInt64 {
		t.Fatal("invalid duration")
	}
}

type testClock struct{}

func (testClock) Now() monotime.Time { return 1 }

type minRTTProvider struct {
	congestion.RTTStatsProvider
	rtt time.Duration
}

func (p minRTTProvider) MinRTT() time.Duration { return p.rtt }

func TestBBRInvalidMTUAndRTT(t *testing.T) {
	for _, invalid := range []congestion.ByteCount{0, -1, math.MaxInt64} {
		b := NewBbrSender(testClock{}, invalid, ProfileConservative)
		b.SetMaxDatagramSize(invalid)
		if b.GetCongestionWindow() != initialCongestionWindowPackets*congestion.MinInitialPacketSize {
			t.Fatal("invalid initial size or update changed the fallback window")
		}
		b.SetMaxDatagramSize(1400)
		if b.GetCongestionWindow() != 1400*initialCongestionWindowPackets {
			t.Fatal("invalid size prevented rescaling")
		}
	}
	b := NewBbrSender(testClock{}, 1200, ProfileConservative)
	initial := b.PacingRate()
	if initial == 0 || b.getMinRtt() != 100*time.Millisecond {
		t.Fatal("missing startup estimate")
	}
	for _, rtt := range []time.Duration{-1, 0, time.Millisecond * 100} {
		b.SetRTTStatsProvider(minRTTProvider{rtt: rtt})
		if b.PacingRate() != initial {
			t.Fatal("invalid fallback pacing rate")
		}
	}
	b.SetRTTStatsProvider(minRTTProvider{})
	b.maxBandwidth.Update(8000, 1)
	b.pacingRate = initial
	b.hasNoAppLimitedSample = true
	b.calculatePacingRate(1)
	if b.pacingRate != Bandwidth(8000).withGain(b.pacingGain) {
		t.Fatal("invalid overshoot correction without a measured RTT")
	}
	b.maxBandwidth.Update(infBandwidth, 2)
	b.minRtt = math.MaxInt64
	b.isAtFullBandwidth = true
	b.calculateCongestionWindow(1, 0)
	if b.GetCongestionWindow() != b.initialCongestionWindow+1 {
		t.Fatal("extreme bandwidth-delay estimate shrank the window")
	}
}

func TestBBREventBounds(t *testing.T) {
	b := NewBbrSender(testClock{}, 1200, ProfileStandard)
	b.OnCongestionEventEx(0, 1, nil, nil)
	b.OnPacketSent(10, 0, 1, 100, true)
	b.OnPacketSent(20, 100, 2, 100, true)
	b.OnCongestionEventEx(50, 15, []congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 100}}, nil)
	if b.bytesInFlight != 0 || b.minRtt != 0 {
		t.Fatal("accepted a negative flight size or negative RTT")
	}
	b.OnCongestionEventEx(1, 30, nil, []congestion.LostPacketInfo{{PacketNumber: 1, BytesLost: 100}})
	if b.bytesInFlight != 0 {
		t.Fatal("loss underflowed flight size")
	}
}
