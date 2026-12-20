package trafficlogger

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
)

// Diagnostics counts API events across servers. Kicks counts accepted
// requests, not user IDs. Clearing traffic stats leaves these totals intact.
type Diagnostics struct {
	Unauthorized, NotFound, Kicks, InvalidBodies, Oversized uint64
	Canceled, Timeouts, WriteErrors                         uint64
	MethodNotAllowed, InvalidQueries                        uint64
}

var counts struct {
	unauthorized, notFound, kicks, invalidBodies, oversized atomic.Uint64
	canceled, timeouts, writeErrors                         atomic.Uint64
	methodNotAllowed, invalidQueries                        atomic.Uint64
}

// Snapshot returns process totals. Each field is read atomically.
func Snapshot() Diagnostics {
	return Diagnostics{
		Unauthorized: counts.unauthorized.Load(), NotFound: counts.notFound.Load(), Kicks: counts.kicks.Load(),
		InvalidBodies: counts.invalidBodies.Load(), Oversized: counts.oversized.Load(),
		Canceled: counts.canceled.Load(), Timeouts: counts.timeouts.Load(), WriteErrors: counts.writeErrors.Load(),
		MethodNotAllowed: counts.methodNotAllowed.Load(), InvalidQueries: counts.invalidQueries.Load(),
	}
}

func recordError(err error, fallback *atomic.Uint64) {
	var timeout net.Error
	var oversized *http.MaxBytesError
	switch {
	case errors.Is(err, context.Canceled):
		counts.canceled.Add(1)
	case errors.As(err, &timeout) && timeout.Timeout():
		counts.timeouts.Add(1)
	case errors.As(err, &oversized):
		counts.oversized.Add(1)
	default:
		fallback.Add(1)
	}
}

func writeResponse(w http.ResponseWriter, body []byte) {
	if _, err := w.Write(body); err != nil {
		recordError(err, &counts.writeErrors)
	}
}
