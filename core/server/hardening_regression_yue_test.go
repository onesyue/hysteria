package server

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/internal/utils"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
)

// Malformed datagrams are skipped before admission and before any logger.
// A parse or fragment failure must not move lastAddr, close the connection,
// or add a single byte to the user's traffic account.
func TestReceiveMessageSkipsMalformedDatagramsWithoutBilling(t *testing.T) {
	first := protocol.UDPMessage{
		SessionID: 7,
		PacketID:  3,
		FragCount: 1,
		Addr:      "192.0.2.1:53",
		Data:      []byte("dns-ok"),
	}
	second := first
	second.PacketID = 4
	second.Addr = "192.0.2.2:53"
	second.Data = []byte("second")

	overAddr := append([]byte{0, 0, 0, 1, 0, 1, 0, 1}, quicvarint.Append(nil, protocol.MaxMessageLength+1)...)
	conn := &scriptedDatagramConn{datagrams: [][]byte{
		nil,
		{},
		make([]byte, 7),
		{0, 0, 0, 1, 0, 1, 0, 1, 0},      // address length 0
		{0, 0, 0, 1, 0, 1, 0, 1, 1, 'a'}, // address, no payload byte
		overAddr,
		withFrag(first, 0, 0),
		withFrag(first, 2, 2),
		serializeUDP(first),
		make([]byte, 3),
		serializeUDP(second),
	}}
	logger := &directionalTrafficLogger{}
	udpIO := &udpIOImpl{Conn: conn, AuthID: "user", TrafficLogger: logger}

	got, err := udpIO.ReceiveMessage()
	require.NoError(t, err)
	require.Equal(t, first.Data, got.Data)
	require.Equal(t, first.Addr, udpIO.lastAddr)
	require.Equal(t, uint64(len(first.Data)), logger.tx)
	require.Zero(t, logger.rx)
	require.Equal(t, 1, logger.calls)

	got, err = udpIO.ReceiveMessage()
	require.NoError(t, err)
	require.Equal(t, second.Data, got.Data)
	require.Equal(t, second.Addr, udpIO.lastAddr)
	require.Equal(t, uint64(len(first.Data)+len(second.Data)), logger.tx)
	require.Zero(t, logger.rx)
	require.Equal(t, 2, logger.calls)
	require.False(t, conn.closed)
}

func TestReceiveMessageDoesNotBillASessionTheServerWillNotAdmit(t *testing.T) {
	rejected := protocol.UDPMessage{
		SessionID: 9,
		FragCount: 1,
		Addr:      "192.0.2.9:53",
		Data:      []byte("nope"),
	}
	accepted := protocol.UDPMessage{
		SessionID: 7,
		FragCount: 1,
		Addr:      "192.0.2.1:53",
		Data:      []byte("yes"),
	}
	conn := &scriptedDatagramConn{datagrams: [][]byte{serializeUDP(rejected), serializeUDP(accepted)}}
	logger := &directionalTrafficLogger{}
	udpIO := &udpIOImpl{
		Conn:          conn,
		AuthID:        "user",
		TrafficLogger: logger,
		CanAdmitSession: func(id uint32) bool {
			return id != rejected.SessionID
		},
	}

	got, err := udpIO.ReceiveMessage()
	require.NoError(t, err)
	require.Equal(t, accepted.Data, got.Data)
	require.Equal(t, accepted.Addr, udpIO.lastAddr)
	require.Equal(t, uint64(len(accepted.Data)), logger.tx)
	require.Zero(t, logger.rx)
	require.Equal(t, 1, logger.calls)
	require.Equal(t, "user", logger.id)
	require.False(t, conn.closed)
}

// Downstream UDP is rx from the proxy target. A successful send bills that
// length and nothing on tx. The receive path above is the opposite direction.
func TestSendMessageBillsDownstreamAsReceive(t *testing.T) {
	conn := &scriptedDatagramConn{}
	logger := &directionalTrafficLogger{}
	udpIO := &udpIOImpl{Conn: conn, AuthID: "user", TrafficLogger: logger}
	msg := &protocol.UDPMessage{
		SessionID: 1,
		FragCount: 1,
		Addr:      "192.0.2.1:53",
		Data:      []byte("down"),
	}

	require.NoError(t, udpIO.SendMessage(make([]byte, 256), msg))
	require.Zero(t, logger.tx)
	require.Equal(t, uint64(len(msg.Data)), logger.rx)
	require.Equal(t, 1, logger.calls)
	require.Len(t, conn.sent, 1)
	require.False(t, conn.closed)
}

func TestUDPSessionCloseBeforeUsesExactDeadline(t *testing.T) {
	cutoff := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		name   string
		last   time.Time
		cutoff time.Time
		closed bool
		idle   bool
	}{
		{name: "equal cutoff expires", last: cutoff, cutoff: cutoff, closed: true, idle: true},
		{name: "one nanosecond newer stays", last: cutoff.Add(time.Nanosecond), cutoff: cutoff},
		{name: "older expires", last: cutoff.Add(-time.Nanosecond), cutoff: cutoff, closed: true, idle: true},
		{name: "zero cutoff closes anyway", last: cutoff.Add(time.Hour), closed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var called, gotIdle bool
			entry := &udpSessionEntry{
				Last: utils.NewAtomicTime(tc.last),
				ExitFunc: func(_ error, idle bool) {
					called = true
					gotIdle = idle
				},
			}
			entry.closeBefore(nil, tc.cutoff)
			require.Equal(t, tc.closed, entry.closed.Load())
			require.Equal(t, tc.closed, called)
			if tc.closed {
				require.Equal(t, tc.idle, gotIdle)
			}
		})
	}
}

func TestUDPSessionManagerCleanupRemovesExpiredOnly(t *testing.T) {
	const idle = time.Hour
	manager := newUDPSessionManager(nil, nil, idle, 4)
	now := time.Now()
	expired := &udpSessionEntry{ID: 1, Last: utils.NewAtomicTime(now.Add(-2 * idle))}
	fresh := &udpSessionEntry{ID: 2, Last: utils.NewAtomicTime(now)}
	expired.ExitFunc = func(error, bool) {
		manager.mutex.Lock()
		delete(manager.m, expired.ID)
		manager.mutex.Unlock()
	}
	fresh.ExitFunc = func(error, bool) {
		manager.mutex.Lock()
		delete(manager.m, fresh.ID)
		manager.mutex.Unlock()
	}
	manager.m[expired.ID] = expired
	manager.m[fresh.ID] = fresh

	manager.cleanup(true)

	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	_, stillExpired := manager.m[expired.ID]
	require.False(t, stillExpired)
	require.True(t, expired.closed.Load())
	require.Same(t, fresh, manager.m[fresh.ID])
	require.False(t, fresh.closed.Load())
}

func TestConfigIdleAuthAndUDPTimeoutBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		field  string
		check  func(*testing.T, Config)
	}{
		{
			name: "zero durations take the defaults",
			check: func(t *testing.T, cfg Config) {
				require.Equal(t, 30*time.Second, cfg.QUICConfig.MaxIdleTimeout)
				require.Equal(t, 60*time.Second, cfg.UDPIdleTimeout)
				require.Zero(t, cfg.AuthTimeout)
			},
		},
		{
			name: "idle bounds inclusive",
			mutate: func(cfg *Config) {
				cfg.QUICConfig.MaxIdleTimeout = 4 * time.Second
				cfg.UDPIdleTimeout = 2 * time.Second
				cfg.AuthTimeout = time.Second
			},
			check: func(t *testing.T, cfg Config) {
				require.Equal(t, 4*time.Second, cfg.QUICConfig.MaxIdleTimeout)
				require.Equal(t, 2*time.Second, cfg.UDPIdleTimeout)
				require.Equal(t, time.Second, cfg.AuthTimeout)
			},
		},
		{
			name: "idle and udp upper bounds inclusive",
			mutate: func(cfg *Config) {
				cfg.QUICConfig.MaxIdleTimeout = 120 * time.Second
				cfg.UDPIdleTimeout = 600 * time.Second
			},
			check: func(t *testing.T, cfg Config) {
				require.Equal(t, 120*time.Second, cfg.QUICConfig.MaxIdleTimeout)
				require.Equal(t, 600*time.Second, cfg.UDPIdleTimeout)
			},
		},
		{
			name: "keepalive may outlive the default idle",
			mutate: func(cfg *Config) {
				cfg.QUICConfig.KeepAlivePeriod = 60 * time.Second
			},
			check: func(t *testing.T, cfg Config) {
				require.Equal(t, 30*time.Second, cfg.QUICConfig.MaxIdleTimeout)
				require.Equal(t, 60*time.Second, cfg.QUICConfig.KeepAlivePeriod)
			},
		},
		{
			name:   "idle below 4s",
			mutate: func(cfg *Config) { cfg.QUICConfig.MaxIdleTimeout = 4*time.Second - 1 },
			field:  "QUICConfig.MaxIdleTimeout",
		},
		{
			name:   "idle above 120s",
			mutate: func(cfg *Config) { cfg.QUICConfig.MaxIdleTimeout = 120*time.Second + 1 },
			field:  "QUICConfig.MaxIdleTimeout",
		},
		{
			name:   "udp idle below 2s",
			mutate: func(cfg *Config) { cfg.UDPIdleTimeout = 2*time.Second - 1 },
			field:  "UDPIdleTimeout",
		},
		{
			name:   "udp idle above 600s",
			mutate: func(cfg *Config) { cfg.UDPIdleTimeout = 600*time.Second + 1 },
			field:  "UDPIdleTimeout",
		},
		{
			name:   "negative auth timeout",
			mutate: func(cfg *Config) { cfg.AuthTimeout = -1 },
			field:  "AuthTimeout",
		},
		{
			name:   "auth timeout below 1s",
			mutate: func(cfg *Config) { cfg.AuthTimeout = time.Second - 1 },
			field:  "AuthTimeout",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validationConfig()
			if tc.mutate != nil {
				tc.mutate(&cfg)
			}
			err := cfg.fill()
			if tc.field != "" {
				var invalid errors.ConfigError
				require.ErrorAs(t, err, &invalid)
				require.Equal(t, tc.field, invalid.Field)
				return
			}
			require.NoError(t, err)
			if tc.check != nil {
				tc.check(t, cfg)
			}
		})
	}
}

type scriptedDatagramConn struct {
	datagrams [][]byte
	next      int
	sent      [][]byte
	closed    bool
}

func (c *scriptedDatagramConn) SendDatagram(b []byte) error {
	cp := make([]byte, len(b))
	copy(cp, b)
	c.sent = append(c.sent, cp)
	return nil
}

func (c *scriptedDatagramConn) ReceiveDatagram(context.Context) ([]byte, error) {
	if c.next >= len(c.datagrams) {
		return nil, io.EOF
	}
	datagram := c.datagrams[c.next]
	c.next++
	return datagram, nil
}

func (c *scriptedDatagramConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	c.closed = true
	return nil
}

type directionalTrafficLogger struct {
	id    string
	tx    uint64
	rx    uint64
	calls int
}

func (l *directionalTrafficLogger) LogTraffic(id string, tx, rx uint64) bool {
	l.id = id
	l.calls++
	l.tx += tx
	l.rx += rx
	return true
}

func (l *directionalTrafficLogger) LogOnlineState(string, bool)        {}
func (l *directionalTrafficLogger) TraceStream(HyStream, *StreamStats) {}
func (l *directionalTrafficLogger) UntraceStream(HyStream)             {}

func serializeUDP(msg protocol.UDPMessage) []byte {
	buf := make([]byte, msg.Size())
	n := msg.Serialize(buf)
	if n < 0 {
		panic("udp message does not fit its own size")
	}
	return buf[:n]
}

func withFrag(msg protocol.UDPMessage, fragID, fragCount uint8) []byte {
	msg.FragID = fragID
	msg.FragCount = fragCount
	return serializeUDP(msg)
}
