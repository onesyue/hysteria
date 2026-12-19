package sockopts

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestListenUDPAddrNetworkBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, network string
		port          int
	}{
		{"wrong network", "tcp", 0},
		{"negative port", "udp4", -1},
		{"port overflow", "udp4", 65536},
		{"ephemeral port", "udp4", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts SocketOptions
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tc.port}
			conn, err := opts.ListenUDPAddrNetwork(tc.network, addr)
			if conn != nil {
				defer conn.Close()
			}
			if tc.network == "udp4" && tc.port == 0 {
				require.NoError(t, err)
				require.Positive(t, conn.LocalAddr().(*net.UDPAddr).Port)
				return
			}
			require.Nil(t, conn)
			var op *net.OpError
			require.ErrorAs(t, err, &op)
			require.Equal(t, "listen", op.Op)
			if tc.network == "tcp" {
				require.ErrorIs(t, err, net.UnknownNetworkError(tc.network))
			}
		})
	}
}

func TestListenUDPOptionFailure(t *testing.T) {
	// These hooks are package globals. Keep the subtests sequential and
	// simulate failures without needing privileges or a control socket.
	bind, mark, control := bindInterfaceFunc, firewallMarkFunc, fdControlUnixSocketFunc
	t.Cleanup(func() {
		bindInterfaceFunc, firewallMarkFunc, fdControlUnixSocketFunc = bind, mark, control
	})

	for _, tc := range []struct {
		failAt string
		mark   uint32
		calls  []string
	}{
		{"bindInterface", 0, []string{"bindInterface"}},
		{"fwmark", ^uint32(0), []string{"bindInterface", "fwmark"}},
		{"fdControlUnixSocket", 0, []string{"bindInterface", "fwmark", "fdControlUnixSocket"}},
	} {
		t.Run(tc.failAt, func(t *testing.T) {
			cause := errors.New("invalid option")
			var failed *net.UDPConn
			var calls []string
			record := func(c *net.UDPConn, field string) error {
				calls = append(calls, field)
				if field == tc.failAt {
					failed = c
					return cause
				}
				return nil
			}
			bindInterfaceFunc = func(c *net.UDPConn, device string) error {
				require.Empty(t, device)
				return record(c, "bindInterface")
			}
			firewallMarkFunc = func(c *net.UDPConn, mark uint32) error {
				require.Equal(t, tc.mark, mark)
				return record(c, "fwmark")
			}
			fdControlUnixSocketFunc = func(c *net.UDPConn, path string) error {
				require.Empty(t, path)
				return record(c, "fdControlUnixSocket")
			}

			opts := SocketOptions{
				BindInterface:       new(string),
				FirewallMark:        &tc.mark,
				FdControlUnixSocket: new(string),
			}
			conn, err := opts.ListenUDP()
			if conn != nil {
				defer conn.Close()
			}
			require.ErrorIs(t, err, cause)
			require.Nil(t, conn)
			require.Equal(t, tc.calls, calls)
			require.NotNil(t, failed)
			require.ErrorIs(t, failed.SetDeadline(time.Time{}), net.ErrClosed)
		})
	}
}
