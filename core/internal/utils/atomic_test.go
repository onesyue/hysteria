package utils

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestAtomicTimeRoundTrip(t *testing.T) {
	if !NewAtomicTime(time.Time{}).Get().IsZero() {
		t.Error("zero time was truncated")
	}
	var a AtomicTime
	if !a.Get().Equal(atomicTimeBase) {
		t.Fatal("uninitialized time changed")
	}
	for _, instant := range []time.Time{
		atomicTimeBase.Add(math.MinInt64), atomicTimeBase.Add(math.MaxInt64),
		time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), atomicTimeBase.Add(-1), atomicTimeBase.Add(1),
	} {
		a.Set(instant)
		if !a.Get().Equal(instant) {
			t.Error("time did not round trip")
		}
	}
}

func TestAtomicTimeConcurrentExtremes(t *testing.T) {
	instants := []time.Time{{}, atomicTimeBase, time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}
	a := NewAtomicTime(instants[0])
	var wg sync.WaitGroup
	for _, instant := range instants {
		wg.Go(func() {
			for range 500 {
				a.Set(instant)
				got := a.Get()
				if !got.IsZero() && !got.Equal(instants[1]) && !got.Equal(instants[2]) {
					t.Error("read a value that was never stored")
					return
				}
			}
		})
	}
	wg.Wait()
}
