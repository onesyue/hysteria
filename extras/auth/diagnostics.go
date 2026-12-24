package auth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
)

// Diagnostics counts one outcome per authentication attempt across all backends.
// Rejected means a negative decision, distinct from a backend failure.
type Diagnostics struct {
	Accepted, Rejected, Timeouts, Canceled           uint64
	BadStatus, Oversized, InvalidJSON, BackendErrors uint64
}

var counts struct {
	accepted, rejected, timeouts, canceled           atomic.Uint64
	badStatus, oversized, invalidJSON, backendErrors atomic.Uint64
}

// Snapshot returns process totals. Each field is read atomically.
func Snapshot() Diagnostics {
	return Diagnostics{
		Accepted: counts.accepted.Load(), Rejected: counts.rejected.Load(),
		Timeouts: counts.timeouts.Load(), Canceled: counts.canceled.Load(),
		BadStatus: counts.badStatus.Load(), Oversized: counts.oversized.Load(),
		InvalidJSON: counts.invalidJSON.Load(), BackendErrors: counts.backendErrors.Load(),
	}
}

func decision(ok bool, id string) (bool, string) {
	if ok {
		counts.accepted.Add(1)
	} else {
		counts.rejected.Add(1)
	}
	return ok, id
}

func recordFailure(err error) {
	var timeout net.Error
	var oversized *http.MaxBytesError
	switch {
	case errors.Is(err, context.Canceled):
		counts.canceled.Add(1)
	case errors.As(err, &timeout) && timeout.Timeout():
		counts.timeouts.Add(1)
	case errors.As(err, &oversized):
		counts.oversized.Add(1)
	case errors.Is(err, errInvalidStatusCode):
		counts.badStatus.Add(1)
	case errors.Is(err, errInvalidResponse):
		counts.invalidJSON.Add(1)
	default:
		counts.backendErrors.Add(1)
	}
}
