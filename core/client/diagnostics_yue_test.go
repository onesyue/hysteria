package client

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestUDPDiagnosticsQueueAndClose(t *testing.T) {
	var d *Diagnostics
	require.Zero(t, d.Snapshot())
	d = &Diagnostics{}
	m := &udpSessionManager{io: &udpIOImpl{}, diagnostics: d, m: make(map[uint32]*udpConn)}
	conn, err := m.NewUDP()
	require.NoError(t, err)
	id := conn.(*udpConn).ID
	m.feed(&protocol.UDPMessage{SessionID: id + 1})
	for range udpMessageChanSize + 1 {
		m.feed(&protocol.UDPMessage{SessionID: id, Data: []byte("abc")})
	}
	want := DiagnosticsSnapshot{
		ActiveUDPSessions: 1, UDPSessionsOpened: 1,
		UDPReceivedDatagrams: udpMessageChanSize, UDPReceivedBytes: 3 * udpMessageChanSize,
		UDPQueueDrops: 1, UDPUnknownSessionDrops: 1,
	}
	first := d.Snapshot()
	require.Equal(t, want, first)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _ = conn.Close() })
		wg.Go(m.closeCleanup)
		wg.Go(func() { _ = d.Snapshot() })
	}
	wg.Wait()
	require.Equal(t, want, first)
	want.ActiveUDPSessions = 0
	require.Equal(t, want, d.Snapshot())
}
