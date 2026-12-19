package utils

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

var atomicTimeBase = time.Now()

// AtomicTime stores a time as an offset from atomicTimeBase, so that Set does not allocate.
type AtomicTime struct {
	v atomic.Int64

	// Sub saturates at the duration limits. Reserve MinInt64 to indicate
	// that the full instant (including time.Time{}) is stored under mu.
	mu      sync.Mutex
	extreme time.Time
}

func NewAtomicTime(t time.Time) *AtomicTime {
	a := &AtomicTime{}
	a.Set(t)
	return a
}

func (t *AtomicTime) Set(new time.Time) {
	offset := new.Sub(atomicTimeBase)
	if offset == math.MinInt64 || offset == math.MaxInt64 {
		t.mu.Lock()
		t.extreme = new
		t.v.Store(math.MinInt64)
		t.mu.Unlock()
		return
	}
	t.v.Store(int64(offset))
}

func (t *AtomicTime) Get() time.Time {
	offset := t.v.Load()
	if offset == math.MinInt64 {
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.extreme
	}
	return atomicTimeBase.Add(time.Duration(offset))
}

type Atomic[T any] struct {
	v atomic.Value
}

func (a *Atomic[T]) Load() T {
	value := a.v.Load()
	if value == nil {
		var zero T
		return zero
	}
	return value.(T)
}

func (a *Atomic[T]) Store(value T) {
	a.v.Store(value)
}

func (a *Atomic[T]) Swap(new T) T {
	old := a.v.Swap(new)
	if old == nil {
		var zero T
		return zero
	}
	return old.(T)
}

func (a *Atomic[T]) CompareAndSwap(old, new T) bool {
	return a.v.CompareAndSwap(old, new)
}
