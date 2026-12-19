package forwarding

import "sync/atomic"

// Stats is a per-tunnel snapshot. Bytes count successful writes in each
// direction. Failures count failed dials, failed sessions and oversized drops.
// Fields are sampled independently while forwarding continues.
type Stats struct {
	ActiveSessions int64
	BytesSent      uint64
	BytesReceived  uint64
	Failures       uint64
}

type counters struct {
	active   atomic.Int64
	sent     atomic.Uint64
	received atomic.Uint64
	failures atomic.Uint64
}

// Stats returns this tunnel's counters since construction.
func (c *counters) Stats() Stats {
	return Stats{
		ActiveSessions: c.active.Load(),
		BytesSent:      c.sent.Load(),
		BytesReceived:  c.received.Load(),
		Failures:       c.failures.Load(),
	}
}
