package outbounds

import (
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDirectOutboundOwnsBindAddresses(t *testing.T) {
	v4 := net.IPv4(1, 2, 3, 4)
	v6 := append(net.IP(nil), net.IPv6loopback...)
	ob, err := NewDirectOutboundBindToIPs(DirectOutboundModeAuto, v4, v6)
	require.NoError(t, err)
	v4[0]++
	v6[0]++
	d := ob.(*directOutbound)
	require.True(t, d.BindIP4.Equal(net.IPv4(1, 2, 3, 4)) && d.BindIP6.Equal(net.IPv6loopback))
	for _, invalid := range []net.IP{{}, {1}, net.IPv4zero.To4(), net.IPv4zero} {
		_, err := NewDirectOutboundBindToIPs(DirectOutboundModeAuto, nil, invalid)
		require.Error(t, err)
	}
	_, err = d.TCP(nil)
	require.Error(t, err)
	_, err = d.UDP(nil)
	require.Error(t, err)
	_, err = (&directOutboundUDPConn{}).WriteTo(nil, nil)
	require.Error(t, err)
}

func TestProxyNilDestinations(t *testing.T) {
	_, err := (&httpOutbound{}).TCP(nil)
	require.Error(t, err)
	_, err = (&socks5Outbound{}).TCP(nil)
	require.Error(t, err)
	_, err = (&socks5UDPConn{}).WriteTo(nil, nil)
	require.Error(t, err)
}

func TestSOCKS5FailedRelayClosesControl(t *testing.T) {
	control, peer := net.Pipe()
	defer peer.Close()
	conn, err := newSOCKS5UDPConn(control, "missing-port")
	require.Error(t, err)
	require.Nil(t, conn)
	require.ErrorIs(t, control.SetDeadline(time.Time{}), io.ErrClosedPipe)
}

type tunnelConn struct {
	net.Conn
	reply         *strings.Reader
	deadline      time.Time
	deadlineCalls int
	closed, wrote bool
	deadlineErr   error
}

func (c *tunnelConn) Read(b []byte) (int, error) { return c.reply.Read(b) }
func (c *tunnelConn) Write(b []byte) (int, error) {
	if c.deadline.IsZero() {
		return 0, io.ErrNoProgress
	}
	c.wrote = true
	return len(b), nil
}
func (c *tunnelConn) SetDeadline(d time.Time) error {
	c.deadlineCalls++
	c.deadline = d
	return c.deadlineErr
}
func (c *tunnelConn) Close() error { c.closed = true; return nil }

func TestHTTPTunnelDeadlineAndBufferedReads(t *testing.T) {
	req, err := (&httpOutbound{}).addrExToRequest(&AddrEx{Host: "a.test", Port: 443})
	require.NoError(t, err)
	raw := &tunnelConn{reply: strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD")}
	conn, err := establishTunnel(raw, req)
	require.NoError(t, err)
	defer conn.Close()
	require.True(t, raw.wrote && raw.deadline.IsZero())
	require.Equal(t, 3, raw.deadlineCalls)
	n, err := conn.Read(nil)
	require.NoError(t, err)
	require.Zero(t, n)
	var wg sync.WaitGroup
	buf := make([]byte, 4)
	for i := range buf {
		wg.Go(func() {
			if n, err := conn.Read(buf[i : i+1]); n != 1 || err != nil {
				t.Error("missing buffered byte")
			}
		})
	}
	wg.Wait()
	require.ElementsMatch(t, []byte("ABCD"), buf)
	_, err = conn.Read(buf)
	require.ErrorIs(t, err, io.EOF)
}

func TestHTTPTunnelFailureClosesSocket(t *testing.T) {
	req, err := (&httpOutbound{}).addrExToRequest(&AddrEx{Host: "a.test", Port: 443})
	require.NoError(t, err)
	for _, raw := range []*tunnelConn{
		{deadlineErr: net.ErrClosed},
		{reply: strings.NewReader("HTTP/1.1 502 Error\r\n\r\n")},
		{reply: strings.NewReader("")},
	} {
		conn, err := establishTunnel(raw, req)
		require.Error(t, err)
		require.Nil(t, conn)
		require.True(t, raw.closed)
		if raw.deadlineErr != nil {
			require.False(t, raw.wrote)
		}
	}
}
