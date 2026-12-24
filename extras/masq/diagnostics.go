package masq

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
)

// Diagnostics counts request routes and, separately, errors returned by
// serving, response writes and hijacks. A request can have multiple I/O errors.
type Diagnostics struct {
	Handled, Redirected, ConnectRejected    uint64
	Timeouts, Canceled, Closed, OtherErrors uint64
}

var counts struct {
	handled, redirected, connectRejected    atomic.Uint64
	timeouts, canceled, closed, otherErrors atomic.Uint64
}

// Snapshot returns process totals. Each field is read atomically.
func Snapshot() Diagnostics {
	return Diagnostics{
		Handled: counts.handled.Load(), Redirected: counts.redirected.Load(), ConnectRejected: counts.connectRejected.Load(),
		Timeouts: counts.timeouts.Load(), Canceled: counts.canceled.Load(),
		Closed: counts.closed.Load(), OtherErrors: counts.otherErrors.Load(),
	}
}

func recordError(err error) {
	var timeout net.Error
	switch {
	case err == nil:
		return
	case errors.Is(err, context.Canceled):
		counts.canceled.Add(1)
	case errors.Is(err, net.ErrClosed), errors.Is(err, http.ErrServerClosed):
		counts.closed.Add(1)
	case errors.As(err, &timeout) && timeout.Timeout():
		counts.timeouts.Add(1)
	default:
		counts.otherErrors.Add(1)
	}
}
