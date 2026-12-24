package sniff

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
)

// Diagnostics counts terminal sniff outcomes. Waiting for more UDP packets
// does not count as a miss. Deadline reset failures are counted separately.
type Diagnostics struct {
	HTTPHits, TLSHits, QUICHits                                   uint64
	HTTPMisses, TLSMisses, QUICMisses                             uint64
	Unknown, Limited, Timeouts, Canceled, ReadErrors, ResetErrors uint64
}

var counts struct {
	httpHits, tlsHits, quicHits                                   atomic.Uint64
	httpMisses, tlsMisses, quicMisses                             atomic.Uint64
	unknown, limited, timeouts, canceled, readErrors, resetErrors atomic.Uint64
}

// Snapshot returns process totals. Each field is read atomically.
func Snapshot() Diagnostics {
	return Diagnostics{
		HTTPHits: counts.httpHits.Load(), TLSHits: counts.tlsHits.Load(), QUICHits: counts.quicHits.Load(),
		HTTPMisses: counts.httpMisses.Load(), TLSMisses: counts.tlsMisses.Load(), QUICMisses: counts.quicMisses.Load(),
		Unknown: counts.unknown.Load(), Limited: counts.limited.Load(), Timeouts: counts.timeouts.Load(),
		Canceled: counts.canceled.Load(), ReadErrors: counts.readErrors.Load(), ResetErrors: counts.resetErrors.Load(),
	}
}

func recordReadError(err error) {
	var timeout net.Error
	switch {
	case errors.Is(err, context.Canceled):
		counts.canceled.Add(1)
	case errors.As(err, &timeout) && timeout.Timeout():
		counts.timeouts.Add(1)
	default:
		counts.readErrors.Add(1)
	}
}

func (r *recorder) recordMiss(miss *atomic.Uint64) {
	switch {
	case r.err != nil && !errors.Is(r.err, io.EOF):
		recordReadError(r.err)
	case len(r.buf) == sniffMaxTCPBytes:
		counts.limited.Add(1)
	default:
		miss.Add(1)
	}
}
