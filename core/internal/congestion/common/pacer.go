package common

import (
	"math"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	maxBurstPackets               = 12
	maxBurstPacingDelayMultiplier = 4
)

// Pacer implements a token bucket pacing algorithm.
type Pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     monotime.Time
	sent             bool
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSize,
		maxDatagramSize:  congestion.InitialPacketSize,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *Pacer) SentPacket(sendTime monotime.Time, size congestion.ByteCount) {
	if size <= 0 {
		return
	}
	if p.sent && sendTime < p.lastSentTime {
		sendTime = p.lastSentTime
	}
	p.budgetAtLastSent = max(0, p.Budget(sendTime)-size)
	p.lastSentTime = sendTime
	p.sent = true
}

func (p *Pacer) Budget(now monotime.Time) congestion.ByteCount {
	rate := p.getBandwidth()
	if rate <= 0 {
		return 0
	}
	const burstDelay = maxBurstPacingDelayMultiplier * congestion.MinPacingDelay
	burst := max(maxBurstPackets*p.maxDatagramSize,
		congestion.ByteCount(MulDiv(uint64(rate), uint64(burstDelay), uint64(time.Second))))
	if !p.sent {
		return burst
	}
	if now <= p.lastSentTime || p.budgetAtLastSent >= burst {
		return min(burst, p.budgetAtLastSent)
	}
	// Limit the refill before adding it, even after a long idle period.
	elapsed := uint64(now) - uint64(p.lastSentTime)
	refill := MulDiv(uint64(rate), elapsed, uint64(time.Second))
	return p.budgetAtLastSent + congestion.ByteCount(min(refill, uint64(burst-p.budgetAtLastSent)))
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value if a packet can be sent immediately.
func (p *Pacer) TimeUntilSend() monotime.Time {
	bw := p.getBandwidth()
	if bw <= 0 {
		// No positive rate means no finite refill deadline.
		return math.MaxInt64
	}
	if !p.sent || p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	// The deficit is at most one UDP datagram. Round up so the entire
	// datagram fits when the timer fires.
	diff := int64(p.maxDatagramSize-p.budgetAtLastSent) * int64(time.Second)
	delay := max(congestion.MinPacingDelay, time.Duration(1+(diff-1)/int64(bw)))
	if p.lastSentTime > math.MaxInt64-monotime.Time(delay) {
		return math.MaxInt64
	}
	deadline := p.lastSentTime.Add(delay)
	if deadline == 0 {
		// Zero signals immediate availability, even when the bucket is empty.
		return 1
	}
	return deadline
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	if ValidDatagramSize(s) {
		p.maxDatagramSize = s
	}
}
