package sockopts

import (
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
