package bbr

import (
	"math"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

func TestSamplerInvalidRTT(t *testing.T) {
	for _, tc := range []struct {
		name string
		ack  monotime.Time
	}{
		{"negative RTT with positive ACK interval", 15},
		{"zero RTT", 20},
		{"backwards across integer boundary", math.MinInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBbrSender(testClock{}, 1200, ProfileStandard)
			b.OnPacketSent(10, 0, 1, 100, true)
			b.OnPacketSent(20, 100, 2, 100, true)
			b.OnCongestionEventEx(200, tc.ack, []congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 100}}, nil)
			require.Zero(t, b.minRtt)
			require.Zero(t, b.bandwidthEstimate())
			require.Equal(t, congestion.ByteCount(100), b.sampler.TotalBytesAcked())
			require.Equal(t, monotime.Time(10), b.sampler.lastAckedPacketAckTime)
			require.Zero(t, b.sampler.NumAckAggregationEpochs())
		})
	}
}

func TestBBRQueuedAckBeforeLaterSend(t *testing.T) {
	b := NewBbrSender(testClock{}, 1200, ProfileStandard)
	b.OnPacketSent(10, 0, 1, 100, true)
	b.OnPacketSent(30, 100, 2, 100, true)
	// QUIC timestamps packets at receipt. Processing an already queued ACK
	// after another send must not invalidate the earlier packet's sample.
	b.OnCongestionEventEx(200, 20, []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 100}}, nil)
	require.Equal(t, 10*time.Nanosecond, b.minRtt)
	require.Equal(t, monotime.Time(20), b.minRttTimestamp)
	require.Equal(t, BandwidthFromDelta(100, 10*time.Nanosecond), b.bandwidthEstimate())
}

func TestSamplerClockRegressionAndRecovery(t *testing.T) {
	s := newBandwidthSampler(roundTripCount(bandwidthWindowSize))
	s.EnableOverestimateAvoidance()
	ack := func(now monotime.Time, pn congestion.PacketNumber) congestionEventSample {
		return s.OnCongestionEvent(now, []congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 100}}, nil, 0, infBandwidth, 1)
	}
	s.OnPacketSent(10, 0, 100, 0, true)
	s.OnPacketSent(11, 1, 100, 100, true)
	require.Positive(t, ack(30, 0).sampleMaxBandwidth)
	// Positive packet RTT, but earlier than the last observed ACK.
	stale := ack(25, 1)
	require.Equal(t, infRTT, stale.sampleRtt)
	require.Zero(t, stale.sampleMaxBandwidth)
	require.Zero(t, stale.extraAcked)
	s.OnPacketSent(20, 2, 100, 0, true)
	require.Zero(t, ack(40, 2).sampleMaxBandwidth)
	require.Equal(t, monotime.Time(30), s.lastAckedPacketAckTime)
	require.Equal(t, monotime.Time(30), s.recentAckPoints.MostRecentPoint().ackTime)
	require.Equal(t, congestion.ByteCount(300), s.TotalBytesAcked())
	require.Equal(t, uint64(1), s.NumAckAggregationEpochs())

	s.OnPacketSent(50, 3, 100, 0, true)
	recovered := ack(70, 3)
	require.Equal(t, 20*time.Nanosecond, recovered.sampleRtt)
	require.Equal(t, BandwidthFromDelta(100, 20*time.Nanosecond), recovered.sampleMaxBandwidth)
	require.Zero(t, recovered.extraAcked)
}

func TestBBRZeroBandwidthDoesNotAgeEstimate(t *testing.T) {
	b := NewBbrSender(testClock{}, 1200, ProfileStandard)
	b.maxBandwidth.Update(8000, 1)
	b.roundTripCount = roundTripCount(bandwidthWindowSize) + 1
	b.bandwidthAtLastRound = 8000
	b.OnPacketSent(1, 0, 1, 1, true)
	// One byte in two seconds rounds to zero whole bytes per second.
	b.OnCongestionEventEx(1, 1+monotime.Time(2*time.Second), []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1}}, nil)
	require.Equal(t, Bandwidth(8000), b.bandwidthEstimate())
	require.Zero(t, b.roundsWithoutBandwidthGain)
	require.Zero(t, b.sampler.NumAckAggregationEpochs())
	require.Equal(t, 2*time.Second, b.minRtt)

	b.OnPacketSent(2, 0, 2, -1, true)
	b.sampler.OnPacketLost(2, -1)
	require.Equal(t, congestion.ByteCount(1), b.sampler.TotalBytesSent())
	require.Zero(t, b.sampler.TotalBytesLost())
}

func TestBBRClockBounds(t *testing.T) {
	b := NewBbrSender(testClock{}, 1200, ProfileStandard)
	const start = monotime.Time(math.MaxInt64 - 10)
	b.maybeUpdateMinRtt(start, time.Second)
	for _, bad := range []time.Duration{-1, 0, infRTT} {
		require.False(t, b.maybeUpdateMinRtt(start+1, bad))
	}
	require.False(t, b.maybeUpdateMinRtt(start-1, time.Millisecond))
	require.False(t, b.maybeUpdateMinRtt(start+1, 2*time.Second))
	require.Equal(t, time.Second, b.minRtt)
	require.Equal(t, start, b.minRttTimestamp)
	b.enterProbeBandwidthMode(start)
	b.pacingGain = 1
	b.updateGainCyclePhase(start+1, 0, false)
	require.Equal(t, start, b.lastCycleStart)
	b.pacingGain = 0.75
	b.updateGainCyclePhase(start-1, 0, false)
	require.Equal(t, start, b.lastCycleStart)
	b.maybeEnterOrExitProbeRtt(start, false, true)
	require.Equal(t, monotime.Time(math.MaxInt64), b.exitProbeRttAt)
	b.maybeEnterOrExitProbeRtt(math.MinInt64, true, false)
	require.Equal(t, bbrMode(bbrModeProbeRtt), b.mode)
}
