package common

import (
	"math"
	"math/bits"

	"github.com/apernet/quic-go/congestion"
)

// MulDiv evaluates x*y/divisor without wrapping the intermediate product.
// The caller supplies a positive divisor. Saturate unrepresentable results.
func MulDiv(x, y, divisor uint64) uint64 {
	hi, lo := bits.Mul64(x, y)
	if hi >= divisor {
		return math.MaxUint64
	}
	if hi == 0 {
		return lo / divisor
	}
	q, _ := bits.Div64(hi, lo, divisor)
	return q
}

// ByteCount bounds a floating-point estimate before converting to signed bytes.
func ByteCount(n float64) congestion.ByteCount {
	if !(n > 0) {
		return 0
	}
	if n >= math.MaxInt64 {
		return math.MaxInt64
	}
	return congestion.ByteCount(n)
}

// ValidDatagramSize checks representability in the UDP length field.
func ValidDatagramSize(n congestion.ByteCount) bool {
	return n > 0 && n <= math.MaxUint16
}
