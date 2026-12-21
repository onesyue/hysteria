package bbr

import (
	"testing"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

func TestBBRDiagnostics(t *testing.T) {
	var d Diagnostics
	b := NewBbrSenderWithDiagnostics(testClock{}, 1200, ProfileStandard, &d)
	b.enterStartupMode(1)
	b.OnCongestionEventEx(0, 1, nil, nil)
	require.Equal(t, Snapshot{}, d.Snapshot())

	b.OnPacketSent(1, 0, 0, 100, true)
	b.OnPacketSent(2, 100, 1, 100, false)
	b.OnPacketSent(3, 100, 2, 100, true)
	b.OnPacketSent(4, 200, 4, 100, true)
	b.OnCongestionEventEx(300, 10, []congestion.AckedPacketInfo{
		{PacketNumber: 0, BytesAcked: 100}, {PacketNumber: 4, BytesAcked: 100},
	}, []congestion.LostPacketInfo{{PacketNumber: 2, BytesLost: 100}})
	want := Snapshot{
		AckEvents: 1, LossEvents: 1, AckedPackets: 2, LostPackets: 1,
		MaxQueueEntries: 3, MaxQueueSlots: 5,
	}
	require.Equal(t, want, d.Snapshot())

	// Enter and exit PROBE_RTT while still in startup.
	b.maybeEnterOrExitProbeRtt(11, false, true)
	b.maybeEnterOrExitProbeRtt(11+monotime.Time(probeRttTime), true, false)
	// A single event can pass through DRAIN and enter PROBE_BW.
	b.isAtFullBandwidth = true
	b.maybeExitStartupOrDrain(12 + monotime.Time(probeRttTime))
	want.ToProbeRTT, want.ToStartup, want.ToDrain, want.ToProbeBW = 1, 1, 1, 1
	require.Equal(t, want, d.Snapshot())
}

func TestBBRConcurrentSnapshot(t *testing.T) {
	var d Diagnostics
	b := NewBbrSenderWithDiagnostics(testClock{}, 1200, ProfileStandard, &d)
	const count = 500
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range count {
			pn := congestion.PacketNumber(i)
			now := monotime.Time(2*i + 1)
			b.OnPacketSent(now, 0, pn, 100, true)
			b.OnCongestionEventEx(100, now+1, nil, []congestion.LostPacketInfo{{PacketNumber: pn, BytesLost: 100}})
		}
	}()
	for range count {
		s := d.Snapshot()
		if s.LossEvents != s.LostPackets || s.MaxQueueEntries != s.MaxQueueSlots {
			t.Errorf("inconsistent snapshot %+v", s)
			break
		}
	}
	<-done
	require.Equal(t, Snapshot{LossEvents: count, LostPackets: count, MaxQueueEntries: 1, MaxQueueSlots: 1}, d.Snapshot())
}

func TestBBRDiagnosticsDisabledAllocations(t *testing.T) {
	b := NewBbrSender(testClock{}, 1200, ProfileStandard)
	require.Nil(t, b.sampler.diagnostics)
	var pn congestion.PacketNumber
	// AllocsPerRun warms up the lazy packet ring before measuring.
	allocs := testing.AllocsPerRun(1000, func() {
		pn++
		now := monotime.Time(pn * 2)
		b.OnPacketSent(now, 0, pn, 100, true)
		b.OnCongestionEventEx(100, now+1, []congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 100}}, nil)
	})
	require.Zero(t, allocs)
	require.Equal(t, Snapshot{}, b.sampler.diagnostics.Snapshot())
}

func TestSetMaxDatagramSizeRescalesPacketSizedWindows(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)
	const initialCongestionWindowPackets = congestion.ByteCount(20)
	const maxCongestionWindowPackets = congestion.ByteCount(80)

	b := newBbrSender(
		DefaultClock{},
		oldMaxDatagramSize,
		initialCongestionWindowPackets*oldMaxDatagramSize,
		maxCongestionWindowPackets*oldMaxDatagramSize,
		ProfileStandard,
	)
	b.congestionWindow = b.initialCongestionWindow

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.initialCongestionWindow)
	require.Equal(t, maxCongestionWindowPackets*newMaxDatagramSize, b.maxCongestionWindow)
	require.Equal(t, minCongestionWindowPackets*newMaxDatagramSize, b.minCongestionWindow)
	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.congestionWindow)
}

func TestSetMaxDatagramSizeClampsCongestionWindow(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)

	b := NewBbrSender(DefaultClock{}, oldMaxDatagramSize, ProfileStandard)
	b.congestionWindow = b.minCongestionWindow + oldMaxDatagramSize
	b.recoveryWindow = b.minCongestionWindow + oldMaxDatagramSize

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, b.minCongestionWindow, b.congestionWindow)
	require.Equal(t, b.minCongestionWindow, b.recoveryWindow)
}

func TestNewBbrSenderAppliesProfiles(t *testing.T) {
	testCases := []struct {
		name                                string
		profile                             Profile
		highGain                            float64
		highCwndGain                        float64
		congestionWindowGainConstant        float64
		numStartupRtts                      int64
		drainToTarget                       bool
		detectOvershooting                  bool
		bytesLostMultiplier                 uint8
		enableAckAggregationDuringStartup   bool
		expireAckAggregationInStartup       bool
		enableOverestimateAvoidance         bool
		reduceExtraAckedOnBandwidthIncrease bool
	}{
		{
			name:                              "standard",
			profile:                           ProfileStandard,
			highGain:                          defaultHighGain,
			highCwndGain:                      derivedHighCWNDGain,
			congestionWindowGainConstant:      2.0,
			numStartupRtts:                    roundTripsWithoutGrowthBeforeExitingStartup,
			bytesLostMultiplier:               2,
			enableAckAggregationDuringStartup: true,
			expireAckAggregationInStartup:     true,
		},
		{
			name:                                "conservative",
			profile:                             ProfileConservative,
			highGain:                            2.25,
			highCwndGain:                        1.75,
			congestionWindowGainConstant:        1.75,
			numStartupRtts:                      2,
			drainToTarget:                       true,
			detectOvershooting:                  true,
			bytesLostMultiplier:                 1,
			enableOverestimateAvoidance:         true,
			reduceExtraAckedOnBandwidthIncrease: true,
		},
		{
			name:                              "aggressive",
			profile:                           ProfileAggressive,
			highGain:                          3.0,
			highCwndGain:                      2.25,
			congestionWindowGainConstant:      2.5,
			numStartupRtts:                    4,
			bytesLostMultiplier:               2,
			enableAckAggregationDuringStartup: true,
			expireAckAggregationInStartup:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBbrSender(DefaultClock{}, congestion.InitialPacketSize, tc.profile)
			require.Equal(t, congestion.ByteCount(64)*congestion.InitialPacketSize, b.initialCongestionWindow)
			require.Equal(t, tc.profile, b.profile)
			require.Equal(t, tc.highGain, b.highGain)
			require.Equal(t, tc.highCwndGain, b.highCwndGain)
			require.Equal(t, tc.congestionWindowGainConstant, b.congestionWindowGainConstant)
			require.Equal(t, tc.numStartupRtts, b.numStartupRtts)
			require.Equal(t, tc.drainToTarget, b.drainToTarget)
			require.Equal(t, tc.detectOvershooting, b.detectOvershooting)
			require.Equal(t, tc.bytesLostMultiplier, b.bytesLostMultiplierWhileDetectingOvershooting)
			require.Equal(t, tc.enableAckAggregationDuringStartup, b.enableAckAggregationDuringStartup)
			require.Equal(t, tc.expireAckAggregationInStartup, b.expireAckAggregationInStartup)
			require.Equal(t, tc.enableOverestimateAvoidance, b.sampler.IsOverestimateAvoidanceEnabled())
			require.Equal(t, tc.reduceExtraAckedOnBandwidthIncrease, b.sampler.maxAckHeightTracker.reduceExtraAckedOnBandwidthIncrease)
			require.Equal(t, b.highGain, b.pacingGain)
			require.Equal(t, b.highCwndGain, b.congestionWindowGain)
		})
	}
}

func TestParseProfile(t *testing.T) {
	profile, err := ParseProfile("")
	require.NoError(t, err)
	require.Equal(t, ProfileStandard, profile)

	profile, err = ParseProfile("Aggressive")
	require.NoError(t, err)
	require.Equal(t, ProfileAggressive, profile)

	_, err = ParseProfile("turbo")
	require.EqualError(t, err, `unsupported BBR profile "turbo"`)
}
