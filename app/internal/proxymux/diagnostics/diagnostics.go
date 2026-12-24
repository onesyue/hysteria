// Package diagnostics provides anonymous counters for local proxy requests.
package diagnostics

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
)

// Accepted counts supported, authenticated requests before upstream setup.
// A supported request can therefore be accepted and also incur a dial error.
// ReplyErrors counts failed writes of positive negotiation, authentication,
// tunnel or association replies. UnsupportedMethods covers authentication
// mechanisms, not HTTP verbs. No extra method restrictions are imposed.
type Snapshot struct {
	Accepted, Malformed, AuthRejected       uint64
	UnsupportedMethods, UnsupportedCommands uint64
	ReplyErrors                             uint64
	DialErrors                              DialErrors
}

// DialErrors classifies each failed upstream attempt exactly once.
type DialErrors struct {
	Canceled, Timeout, DNS, Refused, Other uint64
}

// Recorder is kept private by a server. Enable is idempotent and safe to
// call while serving. There is no history or per-request allocation.
type Recorder struct {
	active atomic.Pointer[counters]
}

type counters struct {
	accepted, malformed, authRejected       atomic.Uint64
	unsupportedMethods, unsupportedCommands atomic.Uint64
	replyErrors                             atomic.Uint64
	canceled, timeout, dns, refused, other  atomic.Uint64
}

func (r *Recorder) Enable() {
	r.active.CompareAndSwap(nil, &counters{})
}

// Snapshot returns independent monotonic counts, all zero when disabled.
func (r *Recorder) Snapshot() Snapshot {
	c := r.active.Load()
	if c == nil {
		return Snapshot{}
	}
	return Snapshot{
		Accepted:            c.accepted.Load(),
		Malformed:           c.malformed.Load(),
		AuthRejected:        c.authRejected.Load(),
		UnsupportedMethods:  c.unsupportedMethods.Load(),
		UnsupportedCommands: c.unsupportedCommands.Load(),
		ReplyErrors:         c.replyErrors.Load(),
		DialErrors: DialErrors{
			Canceled: c.canceled.Load(),
			Timeout:  c.timeout.Load(),
			DNS:      c.dns.Load(),
			Refused:  c.refused.Load(),
			Other:    c.other.Load(),
		},
	}
}

func (r *Recorder) Accepted() {
	if c := r.active.Load(); c != nil {
		c.accepted.Add(1)
	}
}

func (r *Recorder) Malformed() {
	if c := r.active.Load(); c != nil {
		c.malformed.Add(1)
	}
}

func (r *Recorder) AuthRejected() {
	if c := r.active.Load(); c != nil {
		c.authRejected.Add(1)
	}
}

func (r *Recorder) UnsupportedMethod() {
	if c := r.active.Load(); c != nil {
		c.unsupportedMethods.Add(1)
	}
}

func (r *Recorder) UnsupportedCommand() {
	if c := r.active.Load(); c != nil {
		c.unsupportedCommands.Add(1)
	}
}

func (r *Recorder) ReplyError() {
	if c := r.active.Load(); c != nil {
		c.replyErrors.Add(1)
	}
}

// DialError inspects only error types and sentinel values. Timeouts take
// precedence over DNS errors, including wrapped DNS timeouts.
func (r *Recorder) DialError(err error) {
	c := r.active.Load()
	if c == nil || err == nil {
		return
	}
	var timeout net.Error
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		c.canceled.Add(1)
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		c.timeout.Add(1)
	case errors.As(err, &dns):
		c.dns.Add(1)
	case errors.Is(err, syscall.ECONNREFUSED):
		c.refused.Add(1)
	default:
		c.other.Add(1)
	}
}
