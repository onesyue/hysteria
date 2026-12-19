package server

import "sync/atomic"

// Diagnostics collects aggregate counts for the servers configured to use it.
// The zero value is ready for use. Do not copy it after first use.
type Diagnostics struct {
	activeConnections    atomic.Int64
	connectionsOpened    atomic.Uint64
	activeUDPSessions    atomic.Int64
	udpSessionsOpened    atomic.Uint64
	udpReceivedDatagrams atomic.Uint64
	udpReceivedBytes     atomic.Uint64
	udpSentDatagrams     atomic.Uint64
	udpSentBytes         atomic.Uint64
	udpIdleCloses        atomic.Uint64
	udpSessionLimitDrops atomic.Uint64
}

// DiagnosticsSnapshot contains only numeric totals and current session counts.
// UDP counts are per fragment, excluding headers. Sent means accepted by QUIC,
// and received means admitted by the session limit and traffic logger.
type DiagnosticsSnapshot struct {
	ActiveConnections    int64  // Authenticated connections still open.
	ConnectionsOpened    uint64 // Successful handshakes, including reconnects.
	ActiveUDPSessions    int64  // Occupied slots, including incomplete fragments.
	UDPSessionsOpened    uint64
	UDPReceivedDatagrams uint64
	UDPReceivedBytes     uint64
	UDPSentDatagrams     uint64
	UDPSentBytes         uint64
	UDPIdleCloses        uint64
	UDPSessionLimitDrops uint64 // Refused before traffic accounting.
}

// Snapshot returns a detached copy without resetting counters. Fields are
// sampled independently during traffic. A nil receiver returns all zeros.
func (d *Diagnostics) Snapshot() DiagnosticsSnapshot {
	if d == nil {
		return DiagnosticsSnapshot{}
	}
	return DiagnosticsSnapshot{
		ActiveConnections:    d.activeConnections.Load(),
		ConnectionsOpened:    d.connectionsOpened.Load(),
		ActiveUDPSessions:    d.activeUDPSessions.Load(),
		UDPSessionsOpened:    d.udpSessionsOpened.Load(),
		UDPReceivedDatagrams: d.udpReceivedDatagrams.Load(),
		UDPReceivedBytes:     d.udpReceivedBytes.Load(),
		UDPSentDatagrams:     d.udpSentDatagrams.Load(),
		UDPSentBytes:         d.udpSentBytes.Load(),
		UDPIdleCloses:        d.udpIdleCloses.Load(),
		UDPSessionLimitDrops: d.udpSessionLimitDrops.Load(),
	}
}
