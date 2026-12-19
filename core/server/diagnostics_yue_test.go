package server

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestDiagnosticsSnapshotFields(t *testing.T) {
	var d *Diagnostics
	require.Zero(t, d.Snapshot())
	for _, snapshot := range []any{d.Snapshot(), client.DiagnosticsSnapshot{}} {
		typ := reflect.TypeOf(snapshot)
		for i := range typ.NumField() {
			f := typ.Field(i)
			if k := f.Type.Kind(); k != reflect.Int64 && k != reflect.Uint64 {
				t.Errorf("%v.%s should only expose a count", typ, f.Name)
			}
		}
	}
}

// Use the real handshake and QUIC transport, with no event or traffic logger.
// Both directions must count fragment payloads once, including during shutdown.
func TestDiagnosticsClientServerUDP(t *testing.T) {
	const addr = "private.example:53"
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	require.NoError(t, err)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	out := &scriptedDownstreamUDPConn{addr: addr, packets: make(chan []byte, 1), closed: make(chan struct{})}
	var sd Diagnostics
	srv, err := NewServer(&Config{
		Conn: socket, Authenticator: sessionLimitAuth{},
		TLSConfig:   TLSConfig{Certificates: []tls.Certificate{cert}},
		Outbound:    &pooledUDPTestOutbound{conns: map[string]*scriptedDownstreamUDPConn{addr: out}},
		Diagnostics: &sd,
	})
	require.NoError(t, err)
	defer srv.Close()
	go srv.Serve()

	var cd client.Diagnostics
	c, _, err := client.NewClient(&client.Config{
		ServerAddr: socket.LocalAddr(), Auth: "private-token",
		TLSConfig:   client.TLSConfig{InsecureSkipVerify: true},
		Diagnostics: &cd,
	})
	require.NoError(t, err)
	defer c.Close()
	udp, err := c.UDP()
	require.NoError(t, err)
	request, reply := bytes.Repeat([]byte{1}, 1400), bytes.Repeat([]byte{2}, 1600)
	out.packets <- reply
	require.NoError(t, udp.Send(request, addr))
	received := make(chan []byte, 1)
	go func() {
		b, _, _ := udp.Receive()
		received <- b
	}()
	select {
	case b := <-received:
		require.Equal(t, reply, b)
	case <-time.After(3 * time.Second):
		t.Fatal("UDP response timed out")
	}
	// The reader may consume the last fragment before the sender records it.
	waitFor(t, "fragment accounting", time.Second, func() bool {
		return cd.Snapshot().UDPReceivedBytes == uint64(len(reply)) && sd.Snapshot().UDPSentBytes == uint64(len(reply))
	})
	wantClient := client.DiagnosticsSnapshot{
		ActiveConnections: 1, ConnectionsOpened: 1, ActiveUDPSessions: 1, UDPSessionsOpened: 1,
		UDPSentDatagrams: 2, UDPSentBytes: uint64(len(request)),
		UDPReceivedDatagrams: 2, UDPReceivedBytes: uint64(len(reply)),
	}
	wantServer := DiagnosticsSnapshot{
		ActiveConnections: 1, ConnectionsOpened: 1, ActiveUDPSessions: 1, UDPSessionsOpened: 1,
		UDPSentDatagrams: 2, UDPSentBytes: uint64(len(reply)),
		UDPReceivedDatagrams: 2, UDPReceivedBytes: uint64(len(request)),
	}
	require.Equal(t, wantClient, cd.Snapshot())
	require.Equal(t, wantServer, sd.Snapshot())
	require.NoError(t, srv.Close())
	waitFor(t, "peer shutdown", 3*time.Second, func() bool {
		s := cd.Snapshot()
		return s.ActiveConnections == 0 && s.ActiveUDPSessions == 0
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = c.Close() })
		wg.Go(func() { _ = udp.Close() })
		wg.Go(func() { _ = cd.Snapshot() })
	}
	wg.Wait()
	wantClient.ActiveConnections, wantClient.ActiveUDPSessions = 0, 0
	wantServer.ActiveConnections, wantServer.ActiveUDPSessions = 0, 0
	require.Equal(t, wantClient, cd.Snapshot())
	require.Equal(t, wantServer, sd.Snapshot())
}

func TestDiagnosticsUDPAccountingExclusions(t *testing.T) {
	d := &Diagnostics{}
	msg := msgOfSize(256)
	buf := make([]byte, msg.Size())
	wire := buf[:msg.Serialize(buf)]
	conn := &receiveOnceUDPConn{datagram: wire}
	io := &udpIOImpl{Conn: conn, diagnostics: d, CanAdmitSession: func(uint32) bool { return false }}
	_, err := io.ReceiveMessage()
	require.Error(t, err)
	conn.datagram = wire
	io.CanAdmitSession = nil
	io.TrafficLogger = &countingTrafficLogger{allow: false}
	_, err = io.ReceiveMessage()
	require.ErrorIs(t, err, errDisconnect)
	require.NoError(t, io.SendMessage(nil, msg))
	conn.sendErr = errors.New("send failed")
	require.ErrorIs(t, io.SendMessage(buf, msg), conn.sendErr)
	require.Equal(t, DiagnosticsSnapshot{UDPSessionLimitDrops: 1}, d.Snapshot())

	// A quota disconnect after a successful send must retain the sent bytes.
	conn.sendErr = nil
	require.ErrorIs(t, io.SendMessage(buf, msg), errDisconnect)
	require.Equal(t, DiagnosticsSnapshot{UDPSessionLimitDrops: 1, UDPSentDatagrams: 1, UDPSentBytes: 256}, d.Snapshot())
}

func TestDiagnosticsConcurrentIdleClose(t *testing.T) {
	sm := newUDPSessionManager(&idleTestIO{}, nil, time.Minute, 1)
	sm.diagnostics = &Diagnostics{}
	sm.feed(&protocol.UDPMessage{SessionID: 1, FragCount: 2})
	sm.m[1].Last.Set(time.Now().Add(-2 * time.Minute))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { sm.cleanup(true) })
		wg.Go(func() { _ = sm.diagnostics.Snapshot() })
	}
	wg.Wait()
	require.Equal(t, DiagnosticsSnapshot{UDPSessionsOpened: 1, UDPIdleCloses: 1}, sm.diagnostics.Snapshot())
}
