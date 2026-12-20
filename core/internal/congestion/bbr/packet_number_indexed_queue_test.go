package bbr

import (
	"math"
	"testing"

	"github.com/apernet/quic-go/congestion"
	"github.com/stretchr/testify/require"
)

func TestPacketNumberQueueWrapAndReuse(t *testing.T) {
	var q packetNumberIndexedQueue[int]
	checkEmpty := func() {
		t.Helper()
		require.True(t, q.IsEmpty())
		require.Zero(t, q.EntrySlotsUsed())
		require.Equal(t, congestion.PacketNumber(invalidPacketNumber), q.FirstPacket())
		require.Equal(t, congestion.PacketNumber(invalidPacketNumber), q.LastPacket())
		require.Nil(t, q.GetEntry(0))
		require.False(t, q.Remove(0, nil))
	}
	checkEmpty()
	for i := range initialRingSize {
		require.True(t, q.Emplace(congestion.PacketNumber(i), &i))
	}
	q.RemoveUpTo(4)
	// Wrap the tail, leave holes and grow with a non-zero head.
	for _, i := range []int{9, 11, 12} {
		require.True(t, q.Emplace(congestion.PacketNumber(i), &i))
	}
	require.Equal(t, 9, q.EntrySlotsUsed())
	require.Equal(t, 7, q.NumberOfPresentEntries())
	for _, i := range []int{4, 5, 6, 7, 9, 11, 12} {
		require.Equal(t, i, *q.GetEntry(congestion.PacketNumber(i)))
	}
	require.Nil(t, q.GetEntry(8))
	require.Nil(t, q.GetEntry(10))
	require.True(t, q.Remove(12, func(v int) { require.Equal(t, 12, v) }))
	require.False(t, q.Remove(12, nil))
	q.RemoveUpTo(10)
	require.Equal(t, congestion.PacketNumber(11), q.FirstPacket())
	require.Equal(t, 1, q.NumberOfPresentEntries())
	require.True(t, q.Remove(11, nil))
	checkEmpty()
	q.RemoveUpTo(math.MaxInt64)
	checkEmpty()
	v := 42
	require.True(t, q.Emplace(0, &v))
	require.Equal(t, v, *q.GetEntry(0))
}

func TestPacketNumberQueueLimits(t *testing.T) {
	q := newPacketNumberIndexedQueue[int](1)
	v := 1
	require.False(t, q.Emplace(-2, &v))
	require.False(t, q.Emplace(0, nil))
	require.True(t, q.Emplace(1, &v))
	for _, n := range []congestion.PacketNumber{math.MinInt64, -1, 0, 1 + maxPacketQueueSlots, 1<<32 + 1, math.MaxInt64} {
		require.False(t, q.Emplace(n, &v))
		require.Nil(t, q.GetEntry(n))
		require.False(t, q.Remove(n, nil))
	}
	require.False(t, q.Emplace(1, &v))
	require.Equal(t, 1, q.EntrySlotsUsed())
	require.Equal(t, v, *q.GetEntry(1))
	q.RemoveUpTo(math.MaxInt64)
	require.True(t, q.Emplace(math.MaxInt64-1, &v))
	require.True(t, q.Emplace(math.MaxInt64, &v))
	require.Equal(t, congestion.PacketNumber(math.MaxInt64), q.LastPacket())
	q.RemoveUpTo(math.MaxInt64)
	require.Equal(t, v, *q.GetEntry(math.MaxInt64))
	require.True(t, q.Remove(math.MaxInt64, nil))
	require.True(t, q.IsEmpty())
	require.Zero(t, q.EntrySlotsUsed())
	require.True(t, q.Emplace(0, &v))
	require.Equal(t, v, *q.GetEntry(0))
}

func TestBBRLossAtMaxPacketNumber(t *testing.T) {
	b := NewBbrSender(testClock{}, 1200, ProfileStandard)
	b.OnPacketSent(10, 0, math.MaxInt64, 100, true)
	b.OnCongestionEventEx(100, 20, nil, []congestion.LostPacketInfo{{PacketNumber: math.MaxInt64, BytesLost: 100}})
	require.True(t, b.sampler.connectionStateMap.IsEmpty())
}
