package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/congestion"
	"github.com/apernet/hysteria/core/v2/internal/pmtud"
	"github.com/apernet/hysteria/core/v2/internal/utils"
	"github.com/apernet/quic-go"
)

const (
	defaultStreamReceiveWindow = 8388608                            // 8MB
	defaultConnReceiveWindow   = defaultStreamReceiveWindow * 5 / 2 // 20MB
	defaultMaxIdleTimeout      = 30 * time.Second
	defaultMaxIncomingStreams  = 1024
	defaultUDPIdleTimeout      = 60 * time.Second
	defaultMaxUDPSessions      = 256
)

type Config struct {
	TLSConfig             TLSConfig
	QUICConfig            QUICConfig
	Conn                  net.PacketConn
	StatelessResetKey     *quic.StatelessResetKey
	Cleanup               io.Closer
	RequestHook           RequestHook
	Outbound              Outbound
	CongestionConfig      CongestionConfig
	BandwidthConfig       BandwidthConfig
	IgnoreClientBandwidth bool
	DisableUDP            bool
	UDPIdleTimeout        time.Duration
	// MaxUDPSessions bounds live UDP sessions per authenticated QUIC connection,
	// including incomplete fragments. Zero selects 256; negative values are
	// invalid. At capacity, new session IDs are dropped and existing sessions
	// keep working. This is separate from QUIC stream/receive-window budgets.
	MaxUDPSessions int
	Authenticator  Authenticator
	EventLogger    EventLogger
	TrafficLogger  TrafficLogger
	MasqHandler    http.Handler
	// AuthTimeout (yue fork) closes a connection that has not authenticated
	// this long after it was accepted. Zero keeps upstream behaviour: an
	// unauthenticated connection lives until the QUIC idle timeout, however
	// many HTTP/3 requests it keeps sending to the masquerade handler.
	AuthTimeout time.Duration
	// Diagnostics optionally collects aggregate pre-auth and UDP session
	// counters. Leave nil to disable collection.
	Diagnostics *Diagnostics
}

// Diagnostics collects counters across the servers configured to use it.
// Its zero value is ready for use. Do not copy it after first use.
type Diagnostics struct {
	preAuthReceiveRefusals      atomic.Uint64
	authTimeouts                atomic.Uint64
	authSuccesses               atomic.Uint64
	authenticatorRejections     atomic.Uint64
	connectionTrackerRejections atomic.Uint64
	udpSessionsOpened           atomic.Uint64
	udpSessionsClosed           atomic.Uint64
	udpIdleCloses               atomic.Uint64
	udpSessionLimitDrops        atomic.Uint64
	udpClosingDrops             atomic.Uint64
}

// DiagnosticsSnapshot holds cumulative counts without client or session identifiers.
type DiagnosticsSnapshot struct {
	PreAuthReceiveRefusals uint64 // Local unread-byte cap only, excluding embedder refusals.
	AuthTimeouts           uint64 // Connections expired before authentication.
	AuthSuccesses          uint64 // Once per authenticated connection.
	AuthRejections         uint64 // Attempts rejected by the authenticator or connection tracker.
	UDPSessionsOpened      uint64 // Slot reservations, including incomplete fragments.
	UDPSessionsClosed      uint64 // Released slots, including shutdown and dial errors.
	UDPIdleCloses          uint64 // Subset of closed sessions expired by idle cleanup.
	UDPSessionLimitDrops   uint64 // Datagrams dropped because the session limit was reached.
}

// Snapshot returns a detached copy. Each counter is sampled independently
// and may advance during the read. A nil receiver returns zero counts.
func (d *Diagnostics) Snapshot() DiagnosticsSnapshot {
	return d.SnapshotWithReasons().DiagnosticsSnapshot
}

// DiagnosticsSnapshotWithReasons keeps the original snapshot layout intact
// for callers that construct or compare DiagnosticsSnapshot values.
type DiagnosticsSnapshotWithReasons struct {
	DiagnosticsSnapshot
	AuthenticatorRejections     uint64 // Authenticator denied the request.
	ConnectionTrackerRejections uint64 // Authentication succeeded but registration was refused.
	UDPClosingDrops             uint64 // Packets for closing sockets, separate from session-limit drops.
}

// SnapshotWithReasons includes the breakdown of AuthRejections and drops
// during UDP teardown. The two rejection counts always sum to AuthRejections.
func (d *Diagnostics) SnapshotWithReasons() DiagnosticsSnapshotWithReasons {
	if d == nil {
		return DiagnosticsSnapshotWithReasons{}
	}
	authenticator := d.authenticatorRejections.Load()
	tracker := d.connectionTrackerRejections.Load()
	return DiagnosticsSnapshotWithReasons{
		DiagnosticsSnapshot: DiagnosticsSnapshot{
			PreAuthReceiveRefusals: d.preAuthReceiveRefusals.Load(),
			AuthTimeouts:           d.authTimeouts.Load(),
			AuthSuccesses:          d.authSuccesses.Load(),
			AuthRejections:         authenticator + tracker,
			// Read subsets first to preserve idle <= closed <= opened during churn.
			UDPIdleCloses:        d.udpIdleCloses.Load(),
			UDPSessionsClosed:    d.udpSessionsClosed.Load(),
			UDPSessionsOpened:    d.udpSessionsOpened.Load(),
			UDPSessionLimitDrops: d.udpSessionLimitDrops.Load(),
		},
		AuthenticatorRejections:     authenticator,
		ConnectionTrackerRejections: tracker,
		UDPClosingDrops:             d.udpClosingDrops.Load(),
	}
}

// A non-nil interface can still contain a nil pointer or function. Reject
// misconfigured callbacks rather than silently bypassing a hook or logger.
func typedNil(v any) bool {
	rv := reflect.ValueOf(v)
	return (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Func) && rv.IsNil()
}

// fill fills the fields that are not set by the user with default values when possible,
// and returns an error if the user has not set a required field, or if a field is invalid.
func (c *Config) fill() error {
	if c == nil {
		return errors.ConfigError{Field: "Config", Reason: "must be set"}
	}
	if len(c.TLSConfig.Certificates) == 0 && c.TLSConfig.GetCertificate == nil {
		return errors.ConfigError{Field: "TLSConfig", Reason: "must set at least one of Certificates or GetCertificate"}
	}
	if c.QUICConfig.InitialStreamReceiveWindow == 0 {
		c.QUICConfig.InitialStreamReceiveWindow = defaultStreamReceiveWindow
	} else if c.QUICConfig.InitialStreamReceiveWindow < 16384 {
		return errors.ConfigError{Field: "QUICConfig.InitialStreamReceiveWindow", Reason: "must be at least 16384"}
	}
	if c.QUICConfig.MaxStreamReceiveWindow == 0 {
		c.QUICConfig.MaxStreamReceiveWindow = defaultStreamReceiveWindow
	} else if c.QUICConfig.MaxStreamReceiveWindow < 16384 {
		return errors.ConfigError{Field: "QUICConfig.MaxStreamReceiveWindow", Reason: "must be at least 16384"}
	}
	if c.QUICConfig.InitialConnectionReceiveWindow == 0 {
		c.QUICConfig.InitialConnectionReceiveWindow = defaultConnReceiveWindow
	} else if c.QUICConfig.InitialConnectionReceiveWindow < 16384 {
		return errors.ConfigError{Field: "QUICConfig.InitialConnectionReceiveWindow", Reason: "must be at least 16384"}
	}
	if c.QUICConfig.MaxConnectionReceiveWindow == 0 {
		c.QUICConfig.MaxConnectionReceiveWindow = defaultConnReceiveWindow
	} else if c.QUICConfig.MaxConnectionReceiveWindow < 16384 {
		return errors.ConfigError{Field: "QUICConfig.MaxConnectionReceiveWindow", Reason: "must be at least 16384"}
	}
	if err := c.QUICConfig.ValidateIdleSettings(); err != nil {
		return err
	}
	if c.QUICConfig.MaxIdleTimeout == 0 {
		c.QUICConfig.MaxIdleTimeout = defaultMaxIdleTimeout
	}
	if c.QUICConfig.MaxIncomingStreams == 0 {
		c.QUICConfig.MaxIncomingStreams = defaultMaxIncomingStreams
	} else if c.QUICConfig.MaxIncomingStreams < 8 {
		return errors.ConfigError{Field: "QUICConfig.MaxIncomingStreams", Reason: "must be at least 8"}
	}
	if size := c.QUICConfig.InitialPacketSize; size != 0 && (size < 1200 || size > 1452) {
		return errors.ConfigError{Field: "QUICConfig.InitialPacketSize", Reason: "must be zero or between 1200 and 1452"}
	}
	c.QUICConfig.DisablePathMTUDiscovery = c.QUICConfig.DisablePathMTUDiscovery || pmtud.DisablePathMTUDiscovery
	cc := c.CongestionConfig
	var err error
	cc.Type, err = congestion.NormalizeType(cc.Type)
	if err != nil {
		return errors.ConfigError{Field: "CongestionConfig.Type", Reason: "unsupported congestion type"}
	}
	if cc.Type == congestion.TypeBBR {
		cc.BBRProfile, err = congestion.NormalizeBBRProfile(cc.BBRProfile)
		if err != nil {
			return errors.ConfigError{Field: "CongestionConfig.BBRProfile", Reason: "unsupported BBR profile"}
		}
	}
	c.CongestionConfig = cc
	if c.Conn == nil || typedNil(c.Conn) {
		return errors.ConfigError{Field: "Conn", Reason: "must be set"}
	}
	for _, dep := range [...]struct {
		field string
		value any
	}{
		{"Cleanup", c.Cleanup},
		{"RequestHook", c.RequestHook},
		{"Outbound", c.Outbound},
		{"EventLogger", c.EventLogger},
		{"TrafficLogger", c.TrafficLogger},
		{"MasqHandler", c.MasqHandler},
	} {
		if typedNil(dep.value) {
			return errors.ConfigError{Field: dep.field, Reason: "must not contain a typed nil"}
		}
	}
	if c.Outbound == nil {
		c.Outbound = &defaultOutbound{}
	}
	if c.BandwidthConfig.MaxTx != 0 && c.BandwidthConfig.MaxTx < 65536 {
		return errors.ConfigError{Field: "BandwidthConfig.MaxTx", Reason: "must be at least 65536"}
	}
	if c.BandwidthConfig.MaxRx != 0 && c.BandwidthConfig.MaxRx < 65536 {
		return errors.ConfigError{Field: "BandwidthConfig.MaxRx", Reason: "must be at least 65536"}
	}
	if c.UDPIdleTimeout == 0 {
		c.UDPIdleTimeout = defaultUDPIdleTimeout
	} else if c.UDPIdleTimeout < 2*time.Second || c.UDPIdleTimeout > 600*time.Second {
		return errors.ConfigError{Field: "UDPIdleTimeout", Reason: "must be between 2s and 600s"}
	}
	if c.MaxUDPSessions == 0 {
		c.MaxUDPSessions = defaultMaxUDPSessions
	} else if c.MaxUDPSessions < 0 {
		return errors.ConfigError{Field: "MaxUDPSessions", Reason: "must be positive or zero for the default"}
	}
	if c.Authenticator == nil || typedNil(c.Authenticator) {
		return errors.ConfigError{Field: "Authenticator", Reason: "must be set"}
	}
	if c.AuthTimeout < 0 || (c.AuthTimeout > 0 && c.AuthTimeout < time.Second) {
		return errors.ConfigError{Field: "AuthTimeout", Reason: "must be zero (disabled) or at least 1s"}
	}
	return nil
}

// TLSConfig contains the TLS configuration fields that we want to expose to the user.
type TLSConfig struct {
	Certificates   []tls.Certificate
	GetCertificate func(info *tls.ClientHelloInfo) (*tls.Certificate, error)
	ClientCAs      *x509.CertPool
	ECHKeys        []tls.EncryptedClientHelloKey
	GetECHKeys     func(info *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error)
}

// ValidateIdleSettings checks the configured durations before a caller opens a socket.
func (q QUICConfig) ValidateIdleSettings() error {
	if idle := q.MaxIdleTimeout; idle != 0 && (idle < 4*time.Second || idle > 120*time.Second) {
		return errors.ConfigError{Field: "QUICConfig.MaxIdleTimeout", Reason: "must be between 4s and 120s"}
	}
	if period := q.KeepAlivePeriod; period != 0 && (period < 2*time.Second || period > 60*time.Second) {
		return errors.ConfigError{Field: "QUICConfig.KeepAlivePeriod", Reason: "must be zero or between 2s and 60s"}
	}
	return nil
}

// QUICConfig contains the QUIC configuration fields that we want to expose to the user.
type QUICConfig struct {
	InitialStreamReceiveWindow     uint64
	MaxStreamReceiveWindow         uint64
	InitialConnectionReceiveWindow uint64
	MaxConnectionReceiveWindow     uint64
	AllowConnectionWindowIncrease  func(conn *quic.Conn, delta uint64) bool
	AllowConnectionReceive         func(conn *quic.Conn, delta uint64) bool
	ReleaseConnectionReceive       func(conn *quic.Conn, delta uint64)
	NotifyConnectionClosed         func(conn *quic.Conn)
	MaxIdleTimeout                 time.Duration
	KeepAlivePeriod                time.Duration // Zero disables server keepalive.
	MaxIncomingStreams             int64
	InitialPacketSize              uint16 // Zero selects the encapsulated 1200-byte default.
	DisablePathMTUDiscovery        bool   // The server may still override this to true on unsupported platforms.
	DisableGSO                     bool
	DisableStatelessReset          bool
	// PreAuthReceiveLimit (yue fork) caps the received-but-unread bytes one
	// connection may hold before it authenticates. Zero disables the cap. The
	// connection flow-control window alone lets every unauthenticated
	// connection park InitialConnectionReceiveWindow bytes (megabytes) of
	// process memory; an honest client sends one small HTTP/3 auth request
	// first. Exceeding the cap refuses the receive, which closes that
	// connection (quic-go ConnectionRefused). Bytes already counted are
	// forgotten at authentication: from then on only AllowConnectionReceive
	// decides.
	PreAuthReceiveLimit uint64
}

type CongestionConfig struct {
	Type       string
	BBRProfile string
}

// RequestHook allows filtering and modifying requests before the server connects to the remote.
// A request will only be hooked if Check returns true.
// The returned byte slice, if not empty, will be sent to the remote before proxying - this is
// mainly for "putting back" the content read from the client for sniffing, etc.
// Return a non-nil error to abort the connection.
// For UDP, the first packets of a session are held back until the hook is done with them:
// UDP is called with all the packets held so far each time a new one arrives, and returns
// false to wait for the next one. The server closes the session if the hook needs
// more than 8 packets or 64 KiB of payload. Returning true at either limit sends
// the held packets as-is to the possibly modified reqAddr.
type RequestHook interface {
	Check(isUDP bool, reqAddr string) bool
	TCP(stream HyStream, reqAddr *string) ([]byte, error)
	UDP(packets [][]byte, reqAddr *string) (done bool, err error)
}

// Outbound provides the implementation of how the server should connect to remote servers.
// Although UDP includes a reqAddr, the implementation does not necessarily have to use it
// to make a "connected" UDP connection that does not accept packets from other addresses.
// In fact, the default implementation simply uses net.ListenUDP for a "full-cone" behavior.
// CheckUDP is used to check if a UDP packet to reqAddr is permitted (useful for e.g. ACL).
// info describes the client connection the request comes from, and is never nil.
type Outbound interface {
	TCP(info *RequestInfo, reqAddr string) (net.Conn, error)
	UDP(info *RequestInfo, reqAddr string) (UDPConn, error)
	CheckUDP(info *RequestInfo, reqAddr string) error
}

// RequestInfo carries per-connection context to outbounds.
// The same RequestInfo may be shared by multiple requests from the same client
// connection, so implementations must not modify it.
type RequestInfo struct {
	AuthID     string   // ID returned by the Authenticator
	ClientAddr net.Addr // Remote address of the client's QUIC connection
}

// AuthenticatedOutbound is an optional extension of Outbound (yue fork).
// When the configured Outbound implements it, every TCP request is dialled
// through TCPAuthenticated with the authenticated client's ID instead of
// through TCP, so the outbound can make per-user decisions (yue-node: a
// per-user IPv6 source address). Outbounds without it keep the upstream call.
// UDP is unchanged: one session socket serves many destinations.
type AuthenticatedOutbound interface {
	Outbound
	TCPAuthenticated(authID, reqAddr string) (net.Conn, error)
}

// ContextOutbound is an optional extension of Outbound (yue fork).
// When the configured Outbound implements it, TCP requests pass the stream's
// cancellation context to TCPContext instead of TCP so pending DNS lookups and
// socket dials abort immediately when the stream or connection closes.
type ContextOutbound interface {
	Outbound
	TCPContext(ctx context.Context, info *RequestInfo, reqAddr string) (net.Conn, error)
}

// ContextAuthenticatedOutbound is an optional extension of AuthenticatedOutbound (yue fork).
// When the configured Outbound implements it, authenticated TCP requests pass
// the stream's cancellation context to TCPAuthenticatedContext instead of
// TCPAuthenticated.
type ContextAuthenticatedOutbound interface {
	AuthenticatedOutbound
	TCPAuthenticatedContext(ctx context.Context, authID, reqAddr string) (net.Conn, error)
}

// dialOutboundTCP dials reqAddr for the authenticated client authID through
// the context-aware and/or AuthenticatedOutbound extensions when ob has them,
// else through ob.TCP.
func dialOutboundTCP(ob Outbound, info *RequestInfo, reqAddr string, ctx context.Context) (net.Conn, error) {
	if ctx != nil {
		if cao, ok := ob.(ContextAuthenticatedOutbound); ok {
			return cao.TCPAuthenticatedContext(ctx, info.AuthID, reqAddr)
		}
	}
	if ao, ok := ob.(AuthenticatedOutbound); ok {
		return ao.TCPAuthenticated(info.AuthID, reqAddr)
	}
	if ctx != nil {
		if co, ok := ob.(ContextOutbound); ok {
			return co.TCPContext(ctx, info, reqAddr)
		}
	}
	return ob.TCP(info, reqAddr)
}

// AuthenticatedUDPOutbound is an optional extension of Outbound (yue fork).
// When the configured Outbound implements it, every UDP session socket is
// opened through UDPAuthenticated with the authenticated client's ID instead
// of through UDP, so the outbound can attribute the session's datagrams to a
// user (yue-node: per-user abuse detection on outgoing datagrams). reqAddr is
// the session's first destination, exactly as UDP receives it; the returned
// UDPConn still serves every destination of the session. Outbounds without
// it keep the upstream call. It is independent of AuthenticatedOutbound, so
// an embedder can take either extension alone.
type AuthenticatedUDPOutbound interface {
	Outbound
	UDPAuthenticated(authID, reqAddr string) (UDPConn, error)
}

// dialOutboundUDP opens the session socket for authID through the
// AuthenticatedUDPOutbound extension when ob has it, else through ob.UDP.
func dialOutboundUDP(ob Outbound, info *RequestInfo, reqAddr string) (UDPConn, error) {
	if ao, ok := ob.(AuthenticatedUDPOutbound); ok {
		return ao.UDPAuthenticated(info.AuthID, reqAddr)
	}
	return ob.UDP(info, reqAddr)
}

// UDPConn is like net.PacketConn, but uses string for addresses.
type UDPConn interface {
	ReadFrom(b []byte) (int, string, error)
	WriteTo(b []byte, addr string) (int, error)
	Close() error
}

type defaultOutbound struct{}

var defaultOutboundDialer = net.Dialer{
	Timeout: 10 * time.Second,
}

func (o *defaultOutbound) TCP(info *RequestInfo, reqAddr string) (net.Conn, error) {
	return defaultOutboundDialer.Dial("tcp", reqAddr)
}

func (o *defaultOutbound) TCPContext(ctx context.Context, info *RequestInfo, reqAddr string) (net.Conn, error) {
	if ctx == nil {
		return defaultOutboundDialer.Dial("tcp", reqAddr)
	}
	return defaultOutboundDialer.DialContext(ctx, "tcp", reqAddr)
}

func (o *defaultOutbound) UDP(info *RequestInfo, reqAddr string) (UDPConn, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return &defaultUDPConn{conn}, nil
}

func (o *defaultOutbound) CheckUDP(info *RequestInfo, reqAddr string) error {
	return nil
}

type defaultUDPConn struct {
	*net.UDPConn
}

func (c *defaultUDPConn) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := c.UDPConn.ReadFrom(b)
	if addr != nil {
		return n, addr.String(), err
	} else {
		return n, "", err
	}
}

func (c *defaultUDPConn) WriteTo(b []byte, addr string) (int, error) {
	uAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return 0, err
	}
	return c.UDPConn.WriteTo(b, uAddr)
}

// BandwidthConfig describes the maximum bandwidth that the server can use, in bytes per second.
type BandwidthConfig struct {
	MaxTx                   uint64
	MaxRx                   uint64
	DisableLossCompensation bool
}

// Authenticator is an interface that provides authentication logic.
type Authenticator interface {
	Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string)
}

// EventLogger is an interface that provides logging logic.
type EventLogger interface {
	Connect(addr net.Addr, id string, tx uint64)
	Disconnect(addr net.Addr, id string, err error)
	TCPRequest(addr net.Addr, id, reqAddr string)
	TCPError(addr net.Addr, id, reqAddr string, err error)
	UDPRequest(addr net.Addr, id string, sessionID uint32, reqAddr string)
	UDPError(addr net.Addr, id string, sessionID uint32, err error)
}

type HyStream interface {
	StreamID() quic.StreamID
	Read(p []byte) (n int, err error)
	Write(p []byte) (n int, err error)
	Close() error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	SetDeadline(t time.Time) error
}

// TrafficLogger is an interface that provides traffic logging logic.
// Tx/Rx in this context refers to the server-remote (proxy target) perspective.
// Tx is the bytes sent from the server to the remote.
// Rx is the bytes received by the server from the remote.
// Apart from logging, the Log function can also return false to signal
// that the client should be disconnected. This can be used to implement
// bandwidth limits or post-connection authentication, for example.
// The implementation of this interface must be thread-safe.
type TrafficLogger interface {
	LogTraffic(id string, tx, rx uint64) (ok bool)
	LogOnlineState(id string, online bool)
	TraceStream(stream HyStream, stats *StreamStats)
	UntraceStream(stream HyStream)
}

// SentTrafficLogger is an optional extension for traffic loggers that meter
// and limit in the same callback. Plain LogTraffic is called BEFORE the bytes
// are forwarded (TCP both directions, UDP upstream), so when it returns false
// those bytes are dropped and never reach their destination. Downstream UDP is
// the one exception: it is logged AFTER SendDatagram succeeded (see
// udpIOImpl.SendMessage), so its bytes are already gone whatever the answer.
//
// A logger that implements this receives that post-send case here instead, and
// can therefore charge a refused LogTraffic call nothing (the bytes were
// dropped) while still charging every byte passed to LogSentTraffic (they were
// delivered). Without it the two cases are indistinguishable, and a limiter
// must either overcharge one refused chunk or leak one delivered datagram.
type SentTrafficLogger interface {
	LogSentTraffic(id string, tx, rx uint64) (ok bool)
}

// TrafficVerdict is a TrafficVerdictLogger's answer for one chunk or datagram.
//
// It is an alias of uint8, not a defined type, on purpose: an embedder can
// implement TrafficVerdictLogger with plain uint8 results, so the same
// embedder source builds against fork releases that predate the interface
// (where the methods are simply unused) and against those that call them. The
// three values below are therefore a wire-stable contract: never renumber.
type TrafficVerdict = uint8

const (
	// TrafficAccept forwards (or has forwarded) the bytes.
	TrafficAccept TrafficVerdict = iota
	// TrafficReject refuses only this unit: a TCP stream is closed, an
	// upstream datagram is dropped, an already-sent downstream datagram is
	// left as sent. The QUIC connection and its other streams continue.
	TrafficReject
	// TrafficDisconnect closes the whole QUIC connection, exactly like a
	// LogTraffic call returning false.
	TrafficDisconnect
)

// TrafficVerdictLogger (yue fork) is an optional extension that separates
// "refuse this unit" from "disconnect the client". With plain LogTraffic the
// only refusal is a boolean false, and every false closes the whole QUIC
// connection, so a rate limiter that declines one chunk or one datagram
// disconnects every stream and UDP session the user has on that connection.
// A logger that implements this interface is called here INSTEAD OF
// LogTraffic/LogSentTraffic on the three data paths:
//
//   - LogStreamTraffic: before each TCP stream chunk is forwarded, both
//     directions. It may block (that is how a rate limit slows a stream).
//   - LogDatagramTraffic: before each upstream UDP datagram is forwarded. It
//     runs on the connection's single datagram receive loop, which every UDP
//     session of the connection shares, so it MUST NOT block: a limiter
//     answers TrafficReject to drop the datagram instead of queueing it.
//   - LogSentDatagramTraffic: after a downstream datagram was sent (same
//     contract as SentTrafficLogger: those bytes are already delivered). It
//     runs on that UDP session's own goroutine and may block to pace it.
//
// Loggers without the extension keep the previous behaviour byte for byte.
type TrafficVerdictLogger interface {
	LogStreamTraffic(id string, tx, rx uint64) TrafficVerdict
	LogDatagramTraffic(id string, tx, rx uint64) TrafficVerdict
	LogSentDatagramTraffic(id string, tx, rx uint64) TrafficVerdict
}

// ContextTrafficVerdictLogger extends the two blocking verdict callbacks with
// their transport lifetime. Stream contexts end when the stream is closed or
// either copy direction finishes; datagram contexts end with the connection.
// A limiter must stop waiting on cancellation. Post-send datagrams must still
// be charged, even when their pacing wait is cancelled.
// Loggers without this optional extension retain the legacy callbacks.
type ContextTrafficVerdictLogger interface {
	TrafficVerdictLogger
	LogStreamTrafficContext(ctx context.Context, id string, tx, rx uint64) TrafficVerdict
	LogSentDatagramTrafficContext(ctx context.Context, id string, tx, rx uint64) TrafficVerdict
}

// StreamStatsOptOut is an optional extension for traffic loggers whose
// TraceStream/UntraceStream are no-ops. When WantsStreamStats returns false the
// server skips allocating StreamStats, skips TraceStream/UntraceStream and
// stream-level atomic.Value state updates, and skips the per-chunk StreamStats
// upkeep in copyTwoWayEx (a time.Now plus a LastActiveTime store that boxes a
// time.Time into an atomic.Value). LogTraffic is still called for every chunk
// exactly as before, so metering, rate limiting and the disconnect decision
// are unchanged.
//
// A logger that does not implement this interface keeps the upstream
// behaviour byte for byte.
type StreamStatsOptOut interface {
	WantsStreamStats() bool
}

// wantsStreamStats reports whether per-chunk stream statistics must be kept
// for this logger.
func wantsStreamStats(l TrafficLogger) bool {
	if l == nil {
		return false
	}
	if o, ok := l.(StreamStatsOptOut); ok {
		return o.WantsStreamStats()
	}
	return true
}

// ConnectionTracker is an optional extension for traffic loggers that need
// eager user-scoped disconnects. Registration happens after Authenticate and
// before the successful response is published, closing the stale-credential
// race. The returned cleanup removes exactly this registration.
type ConnectionTracker interface {
	TrackConnection(id string, closeFn func() error) (untrack func(), accepted bool)
}

type StreamState int

const (
	// StreamStateInitial indicates the initial state of a stream.
	// Client has opened the stream, but we have not received the proxy request yet.
	StreamStateInitial StreamState = iota

	// StreamStateHooking indicates that the hook (usually sniff) is processing.
	// Client has sent the proxy request, but sniff requires more data to complete.
	StreamStateHooking

	// StreamStateConnecting indicates that we are connecting to the proxy target.
	StreamStateConnecting

	// StreamStateEstablished indicates the proxy is established.
	StreamStateEstablished

	// StreamStateClosed indicates the stream is closed.
	StreamStateClosed
)

func (s StreamState) String() string {
	switch s {
	case StreamStateInitial:
		return "init"
	case StreamStateHooking:
		return "hook"
	case StreamStateConnecting:
		return "connect"
	case StreamStateEstablished:
		return "estab"
	case StreamStateClosed:
		return "closed"
	default:
		return "unknown"
	}
}

type StreamStats struct {
	State utils.Atomic[StreamState]

	AuthID      string
	ConnID      uint32
	InitialTime time.Time

	ReqAddr       utils.Atomic[string]
	HookedReqAddr utils.Atomic[string]

	Tx atomic.Uint64
	Rx atomic.Uint64

	LastActiveTime utils.Atomic[time.Time]
}

func (s *StreamStats) setHookedReqAddr(addr string) {
	if addr != s.ReqAddr.Load() {
		s.HookedReqAddr.Store(addr)
	}
}
