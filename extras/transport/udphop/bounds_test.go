package udphop

import (
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHopPortBounds(t *testing.T) {
	for _, ports := range []string{"", "0", "0-1", "1,0", "65536", "1-65536"} {
		_, err := ResolveUDPHopAddr("127.0.0.1:" + ports)
		require.ErrorAs(t, err, &InvalidPortError{}, ports)
	}
	for _, ports := range []string{"*", "all"} {
		a, err := ResolveUDPHopAddr("127.0.0.1:" + ports)
		require.NoError(t, err)
		require.Len(t, a.Ports, 65535)
		require.Equal(t, uint16(1), a.Ports[0])
		require.Equal(t, uint16(65535), a.Ports[65534])
	}
	a, err := ResolveUDPHopAddr("127.0.0.1:1,65534-65535")
	require.NoError(t, err)
	require.Equal(t, []uint16{1, 65534, 65535}, a.Ports)
	targets, err := a.addrs()
	require.NoError(t, err)
	a.IP[len(a.IP)-1] = 9
	require.Equal(t, "127.0.0.1:65535", targets[2].String())

	a.Ports[1] = 0
	_, err = NewUDPHopPacketConn(a, HopIntervalConfig{}, func() (net.PacketConn, error) {
		t.Fatal("无效端口不应触发监听")
		return nil, nil
	})
	require.ErrorAs(t, err, &InvalidPortError{})
}

func TestHopIntervalExtremes(t *testing.T) {
	const minInterval = 5 * time.Second
	_, err := (HopIntervalConfig{Min: minInterval - 1, Max: minInterval}).normalized()
	require.Error(t, err)
	for _, maximum := range []time.Duration{minInterval, math.MaxInt64} {
		cfg, err := (HopIntervalConfig{Min: minInterval, Max: maximum}).normalized()
		require.NoError(t, err)
		u := &udpHopPacketConn{HopInterval: cfg}
		for range 100 {
			d := u.nextHopInterval()
			require.GreaterOrEqual(t, d, cfg.Min)
			require.LessOrEqual(t, d, cfg.Max)
		}
	}
}

func TestHopTypedNilListener(t *testing.T) {
	listen := func() (net.PacketConn, error) { return (*stubPacketConn)(nil), nil }
	_, err := NewUDPHopPacketConn(&UDPHopAddr{Ports: []uint16{1}}, HopIntervalConfig{}, listen)
	require.Error(t, err)
	current := &stubPacketConn{}
	u := testHopConn(current)
	u.ListenUDPFunc = listen
	u.hop(time.Second)
	require.Same(t, current, u.currentConn)
	require.NoError(t, u.Close())
}

func TestHopConcurrentSnapshotAndClose(t *testing.T) {
	for _, other := range []net.PacketConn{nil, (*udpHopPacketConn)(nil), &stubPacketConn{}} {
		_, ok := Snapshot(other)
		require.False(t, ok)
	}
	conn, err := NewUDPHopPacketConn(&UDPHopAddr{Ports: []uint16{1, 65535}}, HopIntervalConfig{},
		func() (net.PacketConn, error) { return &stubPacketConn{}, nil })
	require.NoError(t, err)
	defer conn.Close()
	u := conn.(*udpHopPacketConn)
	initial, ok := Snapshot(conn)
	require.True(t, ok)
	require.Equal(t, HopIntervalConfig{Min: defaultHopInterval, Max: defaultHopInterval}, initial.HopInterval)
	require.Equal(t, 2, initial.PortCount)
	require.Contains(t, []int{1, 65535}, initial.CurrentPort)

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 32 {
			u.hop(defaultHopInterval)
		}
		_ = conn.Close()
	})
	wg.Go(func() {
		for range 64 {
			_ = conn.SetDeadline(time.Now())
			s, ok := Snapshot(conn)
			if !ok || (s.Closed && (s.PortCount != 0 || s.CurrentPort != 0)) ||
				(!s.Closed && (s.PortCount != 2 || (s.CurrentPort != 1 && s.CurrentPort != 65535))) {
				t.Errorf("无效快照 %+v", s)
				return
			}
		}
	})
	wg.Wait()
	s, ok := Snapshot(conn)
	require.True(t, ok)
	require.True(t, s.Closed)
	require.Zero(t, s.PortCount)
	require.Zero(t, s.CurrentPort)
	require.ErrorIs(t, conn.SetDeadline(time.Time{}), net.ErrClosed)
	require.ErrorIs(t, conn.SetReadDeadline(time.Time{}), net.ErrClosed)
	require.ErrorIs(t, conn.SetWriteDeadline(time.Time{}), net.ErrClosed)
	require.ErrorIs(t, u.SetReadBuffer(1), net.ErrClosed)
	require.ErrorIs(t, u.SetWriteBuffer(1), net.ErrClosed)
	_, err = u.SyscallConn()
	require.ErrorIs(t, err, net.ErrClosed)
}
