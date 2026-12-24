package brutal

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/congestion/common"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	pktInfoSlotCount           = 5 // slot index is based on seconds, so this is basically how many seconds we sample
	minSampleCount             = 50
	minAckRate                 = 0.8
	congestionWindowMultiplier = 2

	debugEnv           = "HYSTERIA_BRUTAL_DEBUG"
	debugPrintInterval = 2
)

var _ congestion.CongestionControl = &BrutalSender{}

type BrutalSender struct {
	rttStats        congestion.RTTStatsProvider
	bps             congestion.ByteCount
	maxDatagramSize congestion.ByteCount
	pacer           *common.Pacer

	pktInfoSlots    [pktInfoSlotCount]pktInfo
	latestTimestamp int64
	ackRate         float64

	disableLossCompensation bool

	debug                 bool
	lastAckPrintTimestamp int64
}

type pktInfo struct {
	Timestamp int64
	AckCount  uint64
	LossCount uint64
}

func NewBrutalSender(bps uint64, disableLossCompensation bool) *BrutalSender {
	debug, _ := strconv.ParseBool(os.Getenv(debugEnv))
	bs := &BrutalSender{
		bps:                     congestion.ByteCount(min(bps, math.MaxInt64)),
		maxDatagramSize:         congestion.InitialPacketSize,
		latestTimestamp:         math.MinInt64,
		ackRate:                 1,
		disableLossCompensation: disableLossCompensation,
		debug:                   debug,
	}
	bs.pacer = common.NewPacer(bs.pacingRate)
	return bs
}

func (b *BrutalSender) pacingRate() congestion.ByteCount {
	if b.ackRate == 1 {
		return b.bps
	}
	return common.ByteCount(float64(b.bps) / b.ackRate)
}

func (b *BrutalSender) SetRTTStatsProvider(rttStats congestion.RTTStatsProvider) {
	b.rttStats = rttStats
}

func (b *BrutalSender) TimeUntilSend(bytesInFlight congestion.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend()
}

func (b *BrutalSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *BrutalSender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight <= b.GetCongestionWindow()
}

func (b *BrutalSender) smoothedRTT() time.Duration {
	if b.rttStats == nil {
		return 0
	}
	return b.rttStats.SmoothedRTT()
}

func (b *BrutalSender) GetCongestionWindow() congestion.ByteCount {
	rtt := b.smoothedRTT()
	if rtt <= 0 {
		return max(10240, b.maxDatagramSize)
	}
	// Use the same bounded rate as the pacer. Twice a positive Duration
	// fits in uint64 even when it no longer fits in a signed Duration.
	cwnd := common.MulDiv(uint64(b.pacingRate()), uint64(rtt)*congestionWindowMultiplier, uint64(time.Second))
	return max(b.maxDatagramSize, congestion.ByteCount(min(cwnd, math.MaxInt64)))
}

func (b *BrutalSender) OnPacketSent(sentTime monotime.Time, bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool,
) {
	b.pacer.SentPacket(sentTime, bytes)
}

func (b *BrutalSender) OnPacketAcked(number congestion.PacketNumber, ackedBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount, eventTime monotime.Time,
) {
	// Stub
}

func (b *BrutalSender) OnCongestionEvent(number congestion.PacketNumber, lostBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount,
) {
	// Stub
}

func (b *BrutalSender) OnCongestionEventEx(priorInFlight congestion.ByteCount, eventTime monotime.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
	if b.disableLossCompensation {
		return
	}
	// Floor to whole seconds on both sides of the monotonic clock's origin.
	elapsed := time.Duration(eventTime)
	second := int64(elapsed / time.Second)
	if elapsed%time.Second < 0 {
		second--
	}
	// Late events may contribute to an active slot, but must never rewind
	// the window or replace a newer sample at the same ring index.
	b.latestTimestamp = max(b.latestTimestamp, second)
	if second <= b.latestTimestamp-pktInfoSlotCount {
		return
	}
	slot := second % pktInfoSlotCount
	if slot < 0 {
		slot += pktInfoSlotCount
	}
	info := &b.pktInfoSlots[slot]
	if info.Timestamp != second {
		*info = pktInfo{Timestamp: second}
	}
	info.AckCount += min(uint64(len(ackedPackets)), math.MaxUint64-info.AckCount)
	info.LossCount += min(uint64(len(lostPackets)), math.MaxUint64-info.LossCount)
	b.updateAckRate(b.latestTimestamp)
}

func (b *BrutalSender) SetMaxDatagramSize(size congestion.ByteCount) {
	if !common.ValidDatagramSize(size) {
		return
	}
	b.maxDatagramSize = size
	b.pacer.SetMaxDatagramSize(size)
	if b.debug {
		b.debugPrint("SetMaxDatagramSize: %d", size)
	}
}

func (b *BrutalSender) updateAckRate(currentTimestamp int64) {
	minTimestamp := currentTimestamp - pktInfoSlotCount
	// Convert before summing: even two valid counters can overflow uint64.
	var ackCount, lossCount float64
	for _, info := range b.pktInfoSlots {
		if info.Timestamp <= minTimestamp || info.Timestamp > currentTimestamp {
			continue
		}
		ackCount += float64(info.AckCount)
		lossCount += float64(info.LossCount)
	}
	total := ackCount + lossCount
	if total < minSampleCount {
		b.ackRate = 1
		if b.canPrintAckRate(currentTimestamp) {
			b.lastAckPrintTimestamp = currentTimestamp
			b.debugPrint("Not enough samples (total=%.0f, ack=%.0f, loss=%.0f, rtt=%d)",
				total, ackCount, lossCount, b.smoothedRTT().Milliseconds())
		}
		return
	}
	rate := ackCount / total
	if rate < minAckRate {
		b.ackRate = minAckRate
		if b.canPrintAckRate(currentTimestamp) {
			b.lastAckPrintTimestamp = currentTimestamp
			b.debugPrint("ACK rate too low: %.2f, clamped to %.2f (total=%.0f, ack=%.0f, loss=%.0f, rtt=%d)",
				rate, minAckRate, total, ackCount, lossCount, b.smoothedRTT().Milliseconds())
		}
		return
	}
	b.ackRate = rate
	if b.canPrintAckRate(currentTimestamp) {
		b.lastAckPrintTimestamp = currentTimestamp
		b.debugPrint("ACK rate: %.2f (total=%.0f, ack=%.0f, loss=%.0f, rtt=%d)",
			rate, total, ackCount, lossCount, b.smoothedRTT().Milliseconds())
	}
}

func (b *BrutalSender) InSlowStart() bool {
	return false
}

func (b *BrutalSender) InRecovery() bool {
	return false
}

func (b *BrutalSender) MaybeExitSlowStart() {}

func (b *BrutalSender) OnRetransmissionTimeout(packetsRetransmitted bool) {}

func (b *BrutalSender) canPrintAckRate(currentTimestamp int64) bool {
	return b.debug && currentTimestamp-b.lastAckPrintTimestamp >= debugPrintInterval
}

func (b *BrutalSender) debugPrint(format string, a ...any) {
	fmt.Printf("[BrutalSender] [%s] %s\n",
		time.Now().Format("15:04:05"),
		fmt.Sprintf(format, a...))
}
