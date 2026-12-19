package protocol

import "sync/atomic"

var diagnostics atomic.Pointer[Diagnostics]

// SetDiagnostics enables process-wide frame parse counters. Passing nil
// disables collection (the default). Each call is counted once at return.
func SetDiagnostics(d *Diagnostics) {
	diagnostics.Store(d)
}

// Diagnostics holds only numeric outcomes. A well-formed negative TCP
// response is a successful parse. The zero value is ready for use.
type Diagnostics struct {
	requests  parseCounters
	responses parseCounters
	udp       parseCounters
}

type parseCounters struct {
	parsed atomic.Uint64
	failed atomic.Uint64
}

func (c *parseCounters) record(err error) {
	if err != nil {
		c.failed.Add(1)
	} else {
		c.parsed.Add(1)
	}
}

type DiagnosticSnapshot struct {
	TCPRequestsParsed  uint64
	TCPRequestErrors   uint64
	TCPResponsesParsed uint64
	TCPResponseErrors  uint64
	UDPParsed          uint64
	UDPErrors          uint64
}

// Snapshot reads each counter independently without resetting it.
func (d *Diagnostics) Snapshot() DiagnosticSnapshot {
	return DiagnosticSnapshot{
		TCPRequestsParsed:  d.requests.parsed.Load(),
		TCPRequestErrors:   d.requests.failed.Load(),
		TCPResponsesParsed: d.responses.parsed.Load(),
		TCPResponseErrors:  d.responses.failed.Load(),
		UDPParsed:          d.udp.parsed.Load(),
		UDPErrors:          d.udp.failed.Load(),
	}
}
