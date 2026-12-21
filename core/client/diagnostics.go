package client

import (
	"time"

	"github.com/apernet/hysteria/core/v2/internal/congestion"
)

// ConfigSnapshot describes configuration without credentials, addresses,
// certificates or caller-supplied strings. Effective settings are populated
// only when Valid is true. Bandwidth is in bytes per second.
type ConfigSnapshot struct {
	Valid                        bool
	HasServerAddr                bool
	HasAuth                      bool
	HasServerName                bool
	InsecureSkipVerify           bool
	HasClientCertificateCallback bool
	FastOpen                     bool
	MaxIdleTimeout               time.Duration
	KeepAlivePeriod              time.Duration
	MaxTx                        uint64
	MaxRx                        uint64
	CongestionType               string
	BBRProfile                   string
}

// Snapshot checks a private copy without calling the connection factory or
// any TLS callback. As with NewClient, callers must not mutate c concurrently.
func (c *Config) Snapshot() ConfigSnapshot {
	if c == nil {
		return ConfigSnapshot{}
	}
	s := ConfigSnapshot{
		HasServerAddr:                !isNil(c.ServerAddr),
		HasAuth:                      c.Auth != "",
		HasServerName:                c.TLSConfig.ServerName != "",
		InsecureSkipVerify:           c.TLSConfig.InsecureSkipVerify,
		HasClientCertificateCallback: c.TLSConfig.GetClientCertificate != nil,
		FastOpen:                     c.FastOpen,
	}
	cfg, err := c.validated()
	if err != nil {
		return s
	}
	s.Valid = true
	s.MaxIdleTimeout = cfg.QUICConfig.MaxIdleTimeout
	if !cfg.QUICConfig.DisableChromeParrot {
		// The pinned QUIC profile overrides the local transport parameter.
		s.MaxIdleTimeout = 30 * time.Second
	}
	s.KeepAlivePeriod = cfg.QUICConfig.KeepAlivePeriod
	s.MaxTx = cfg.BandwidthConfig.MaxTx
	s.MaxRx = cfg.BandwidthConfig.MaxRx
	// Only expose normalized enum values. Reno ignores an arbitrary BBR profile.
	s.CongestionType = cfg.CongestionConfig.Type
	if s.CongestionType == congestion.TypeBBR {
		s.BBRProfile = cfg.CongestionConfig.BBRProfile
	}
	return s
}

// StatsProvider is implemented by both client constructors. Stats returns a
// detached snapshot and never initiates a connection, even on a lazy client.
type StatsProvider interface {
	Stats() ClientStats
}

type ClientStats struct {
	Connections int // Successful handshakes, including the first.
	Connected   bool
	Connecting  bool
	Closed      bool // Permanent closure, not a temporary disconnection.
	UDPEnabled  bool
	UDPSessions int // Open sessions on the current connection.
}

// DiagnosticsProvider is an optional extension of StatsProvider. Diagnostics
// returns a detached snapshot without dialing, logging or exposing error text.
type DiagnosticsProvider interface {
	StatsProvider
	Diagnostics() ClientDiagnostics
}

// Snapshot reads client diagnostics without starting a connection. It returns
// false for nil clients and clients without diagnostics. A lazy client that has
// never dialed returns a zero snapshot and true.
func Snapshot(c Client) (ClientDiagnostics, bool) {
	p, ok := c.(DiagnosticsProvider)
	if !ok || isNil(p) {
		return ClientDiagnostics{}, false
	}
	return p.Diagnostics(), true
}

// CloseReason identifies what initiated a close. The zero value means none.
type CloseReason string

const (
	CloseSession   CloseReason = "session"   // HyUDPConn.Close
	CloseClient    CloseReason = "client"    // Client.Close
	CloseTransport CloseReason = "transport" // Lost connection or receive loop exit
)

// UDPCloseCounts counts each session once, across all connection generations.
type UDPCloseCounts struct {
	Session, Client, Transport uint64
}

func (c *UDPCloseCounts) add(other UDPCloseCounts) {
	c.Session += other.Session
	c.Client += other.Client
	c.Transport += other.Transport
}

type ClientDiagnostics struct {
	ClientStats
	Attempts            uint64        // Includes configuration lookup. Shared callers count once.
	ConsecutiveFailures uint64        // Reset by a successful handshake.
	BackoffSkips        uint64        // Calls served from the cached error without dialing.
	Backoff             time.Duration // Last scheduled delay, reset on success or Close.
	RetryAfter          time.Duration // Remaining delay, zero when eligible to retry.
	LastCloseReason     CloseReason   // Latest connection loss or permanent Close.
	UDPClosed           UDPCloseCounts
}

func (c *clientImpl) Stats() ClientStats {
	return c.Diagnostics().ClientStats
}

func (c *clientImpl) Diagnostics() ClientDiagnostics {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	m := c.udpSM
	if m != nil {
		m.mutex.RLock()
		defer m.mutex.RUnlock()
	}
	reason := c.reason
	if reason == "" && c.conn.Context().Err() != nil {
		reason = CloseTransport
	}
	s := ClientDiagnostics{
		ClientStats: ClientStats{Connections: 1, Connected: reason == "", Closed: reason != ""},
		Attempts:    1, LastCloseReason: reason,
	}
	if m != nil {
		s.UDPClosed = m.closes
		if !s.Closed && !m.closed {
			s.UDPEnabled = true
			s.UDPSessions = len(m.m)
		}
	}
	return s
}

func (rc *reconnectableClientImpl) Stats() ClientStats {
	return rc.Diagnostics().ClientStats
}

func (rc *reconnectableClientImpl) Diagnostics() ClientDiagnostics {
	rc.m.Lock()
	defer rc.m.Unlock()
	var s ClientDiagnostics
	if c, ok := rc.client.(*clientImpl); ok {
		s = c.Diagnostics()
	}
	s.Closed = rc.ctx.Err() != nil
	s.Connections = rc.count
	s.Connecting = !s.Closed && rc.pending != nil && rc.pending.client == nil
	s.Attempts = rc.attempts
	s.ConsecutiveFailures = rc.failures
	s.BackoffSkips = rc.backoffSkips
	s.Backoff = rc.delay
	if rc.lastErr != nil {
		s.RetryAfter = max(0, time.Until(rc.retryAt))
	}
	if s.LastCloseReason == "" {
		s.LastCloseReason = rc.lastClose
	}
	s.UDPClosed.add(rc.udpClosed)
	return s
}
