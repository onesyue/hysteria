package bbr

import (
	"math"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/congestion/common"
	"github.com/apernet/quic-go/congestion"
)

const (
	infBandwidth = Bandwidth(math.MaxUint64)
)

// Bandwidth of a connection
type Bandwidth uint64

const (
	// BitsPerSecond is 1 bit per second
	BitsPerSecond Bandwidth = 1
	// BytesPerSecond is 1 byte per second
	BytesPerSecond = 8 * BitsPerSecond
)

// BandwidthFromDelta calculates the bandwidth from a number of bytes and a time delta
func BandwidthFromDelta(bytes congestion.ByteCount, delta time.Duration) Bandwidth {
	if bytes <= 0 || delta <= 0 {
		return 0
	}
	// Preserve the original rounding to whole bytes per second.
	rate := common.MulDiv(uint64(bytes), uint64(time.Second), uint64(delta))
	if rate > uint64(infBandwidth/BytesPerSecond) {
		return infBandwidth
	}
	return Bandwidth(rate) * BytesPerSecond
}

func (b Bandwidth) withGain(gain float64) Bandwidth {
	if b == 0 || gain <= 0 || math.IsNaN(gain) {
		return 0
	}
	scaled := float64(b) * gain
	if scaled >= math.MaxUint64 {
		return infBandwidth
	}
	return Bandwidth(scaled)
}
