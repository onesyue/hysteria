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

func (c *clientImpl) Stats() ClientStats {
	closed := c.conn.Context().Err() != nil
	s := ClientStats{Connections: 1, Connected: !closed, Closed: closed}
	if !closed && c.udpSM != nil {
		s.UDPEnabled = true
		s.UDPSessions = c.udpSM.Count()
	}
	return s
}

func (rc *reconnectableClientImpl) Stats() ClientStats {
	rc.m.Lock()
	defer rc.m.Unlock()
	var s ClientStats
	if c, ok := rc.client.(*clientImpl); ok {
		s = c.Stats()
	}
	s.Closed = rc.ctx.Err() != nil
	s.Connections = rc.count
	s.Connecting = !s.Closed && rc.pending != nil && rc.pending.client == nil
	return s
}
