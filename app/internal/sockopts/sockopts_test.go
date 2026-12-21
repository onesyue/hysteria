package sockopts

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNilUDPConn(t *testing.T) {
	var opts SocketOptions
	require.Error(t, opts.applyToUDPConn(nil))
}

func TestNilOptionsUseDefaults(t *testing.T) {
	var opts *SocketOptions
	require.NoError(t, opts.CheckSupported())
	conn, err := opts.ListenUDPAddrNetwork("udp4", nil)
	require.NoError(t, err)
	defer conn.Close()
	require.Positive(t, conn.LocalAddr().(*net.UDPAddr).Port)
}

func TestListenUDPUnsupportedOptions(t *testing.T) {
	bind, mark, control := bindInterfaceFunc, firewallMarkFunc, fdControlUnixSocketFunc
	t.Cleanup(func() {
		bindInterfaceFunc, firewallMarkFunc, fdControlUnixSocketFunc = bind, mark, control
	})
	bindInterfaceFunc, firewallMarkFunc, fdControlUnixSocketFunc = nil, nil, nil
	for _, tc := range []struct {
		field string
		opts  SocketOptions
	}{
		{"bindInterface", SocketOptions{BindInterface: new(string)}},
		{"fwmark", SocketOptions{FirewallMark: new(uint32)}},
		{"fdControlUnixSocket", SocketOptions{FdControlUnixSocket: new(string)}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			conn, err := tc.opts.ListenUDP()
			if conn != nil {
				defer conn.Close()
			}
			require.Nil(t, conn)
			var unsupported *UnsupportedError
			require.ErrorAs(t, err, &unsupported)
			require.Equal(t, tc.field, unsupported.Field)
		})
	}
}

func TestListenUDPZeroMarkFailureClosesSocket(t *testing.T) {
	original := firewallMarkFunc
	t.Cleanup(func() { firewallMarkFunc = original })
	var socket *net.UDPConn
	failure := errors.New("mark failed")
	firewallMarkFunc = func(c *net.UDPConn, mark uint32) error {
		socket = c
		require.Zero(t, mark)
		return failure
	}
	opts := SocketOptions{FirewallMark: new(uint32)}
	conn, err := opts.ListenUDP()
	require.Nil(t, conn)
	require.ErrorIs(t, err, failure)
	require.NotNil(t, socket)
	require.ErrorIs(t, socket.Close(), net.ErrClosed)
}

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
