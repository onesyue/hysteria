package sniff

import (
	"bytes"
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/extras/v2/utils"
)

type testStream struct {
	pipeStream
	data             io.Reader
	setErr, resetErr error
}

func (s *testStream) Read(p []byte) (int, error) { return s.data.Read(p) }
func (s *testStream) SetReadDeadline(d time.Time) error {
	if d.IsZero() {
		return s.resetErr
	}
	return s.setErr
}

func TestSnifferPortRange(t *testing.T) {
	ports := []utils.PortRange{{Start: 80, End: 80}}
	s := &Sniffer{RewriteDomain: true, TCPPorts: ports, UDPPorts: ports}
	for _, udp := range []bool{false, true} {
		require.True(t, s.Check(udp, "original.test:80"))
		require.False(t, s.Check(udp, "original.test:65616"))
		require.False(t, s.Check(udp, "original.test:-65456"))
	}
}

func TestSniffOutcomes(t *testing.T) {
	want := Snapshot()
	s := &Sniffer{}
	check := func(data []byte, target string) {
		t.Helper()
		addr := "original.test:80"
		got, err := s.TCP(&testStream{data: bytes.NewReader(data)}, &addr)
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, got))
		require.Equal(t, target, addr)
		require.Equal(t, want, Snapshot())
	}
	want.HTTPHits++
	check([]byte("GET / HTTP/1.1\r\nHost: found.test:443\r\n\r\n"), "found.test:80")
	for _, host := range []string{"bad.test:wrong", "bad.test:65536", "[bad.test]:443", "one.test\r\nHost: two.test"} {
		want.HTTPMisses++
		check([]byte("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), "original.test:80")
	}
	want.TLSHits++
	check(goTLSClientHello(t, "found.test"), "found.test:80")
	want.TLSMisses++
	check([]byte{0x16, 3, 1, 0, 10, 1}, "original.test:80")
	want.Unknown++
	check([]byte{0}, "original.test:80")

	addr := "original.test:80"
	_, err := s.TCP(&testStream{setErr: net.ErrClosed}, &addr)
	require.ErrorIs(t, err, net.ErrClosed)
	want.ReadErrors++
	_, err = s.TCP(&testStream{data: bytes.NewReader(nil), resetErr: net.ErrClosed}, &addr)
	require.NoError(t, err)
	want.ResetErrors++
	want.Unknown++
	_, err = s.TCP(&testStream{setErr: context.Canceled}, &addr)
	require.ErrorIs(t, err, context.Canceled)
	want.Canceled++
	require.Equal(t, want, Snapshot())
}

func TestSniffUDPLimit(t *testing.T) {
	s := &Sniffer{}
	addr := "original.test:443"
	packets := quicGoFirstFlight(t, nil, "found.test", 2)
	want := Snapshot()
	done, err := s.UDP(packets[:1], &addr)
	require.NoError(t, err)
	require.False(t, done)
	require.Equal(t, want, Snapshot())

	late := append(slices.Repeat(packets[:1], sniffMaxUDPPackets), packets[1])
	done, err = s.UDP(late, &addr)
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, "original.test:443", addr)
	want.Limited++
	require.Equal(t, want, Snapshot())

	done, err = s.UDP(packets, &addr)
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, "found.test:443", addr)
	want.QUICHits++
	require.Equal(t, want, Snapshot())
}

func TestSniffConcurrentSnapshot(t *testing.T) {
	want := Snapshot()
	var wg sync.WaitGroup
	s := &Sniffer{}
	for range 32 {
		wg.Go(func() {
			addr := "original.test:443"
			_, _ = s.UDP([][]byte{{0}}, &addr)
			_ = Snapshot()
		})
	}
	wg.Wait()
	want.Unknown += 32
	require.Equal(t, want, Snapshot())
}
