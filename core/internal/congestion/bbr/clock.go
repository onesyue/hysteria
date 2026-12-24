package bbr

import (
	"math"
	"time"

	"github.com/apernet/quic-go/monotime"
)

// A Clock returns the current time
type Clock interface {
	Now() monotime.Time
}

// DefaultClock implements the Clock interface using the Go stdlib clock.
type DefaultClock struct{}

var _ Clock = DefaultClock{}

// Now gets the current time
func (DefaultClock) Now() monotime.Time {
	return monotime.Now()
}

// Compare elapsed time without wrapping the deadline or treating a clock
// regression as a large positive interval.
func elapsedAfter(now, start monotime.Time, interval time.Duration) bool {
	return now > start && uint64(now)-uint64(start) > uint64(interval)
}

func probeRTTDeadline(now monotime.Time) monotime.Time {
	if now > math.MaxInt64-monotime.Time(probeRttTime) {
		return math.MaxInt64
	}
	return now.Add(probeRttTime)
}
