package sniff

import (
	"errors"
	"sync"

	"github.com/apernet/hysteria/core/v2/server"
)

var _ server.RequestHook = (*DiagnosticSniffer)(nil)

// DiagnosticSniffer is an opt-in request hook. Configure the embedded Sniffer
// before use. Do not copy a DiagnosticSniffer after first use.
type DiagnosticSniffer struct {
	Sniffer
	mu     sync.Mutex
	counts Diagnostics
}

// Diagnostics counts completed TCP and UDP inspections. Check and UDP calls
// waiting for more packets do not count. A match means a valid domain was
// applied, even when it was identical to the original host.
type Diagnostics struct {
	Matches  uint64
	Misses   uint64
	Timeouts uint64
}

// Snapshot returns a consistent copy of the lifetime counts without resetting them.
func (d *DiagnosticSniffer) Snapshot() Diagnostics {
	if d == nil {
		return Diagnostics{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.counts
}

func (d *DiagnosticSniffer) sniffer() *Sniffer {
	if d == nil {
		return nil
	}
	return &d.Sniffer
}

func (d *DiagnosticSniffer) Check(isUDP bool, reqAddr string) bool {
	return d.sniffer().Check(isUDP, reqAddr)
}

func (d *DiagnosticSniffer) TCP(stream server.HyStream, reqAddr *string) ([]byte, error) {
	return d.sniffer().tcp(stream, reqAddr, d)
}

func (d *DiagnosticSniffer) UDP(packets [][]byte, reqAddr *string) (bool, error) {
	return d.sniffer().udp(packets, reqAddr, d)
}

func (d *DiagnosticSniffer) record(matched bool, err error) {
	if d == nil {
		return
	}
	// A reader can return both a complete header and a timeout in one read.
	var timeout interface{ Timeout() bool }
	timedOut := !matched && err != nil && errors.As(err, &timeout) && timeout.Timeout()
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case matched:
		d.counts.Matches++
	case timedOut:
		d.counts.Timeouts++
	default:
		d.counts.Misses++
	}
}
