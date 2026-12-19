package forwarding

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/internal/utils_test"
)

type closedListener struct{ net.Listener }

func (closedListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }

type closedPacketConn struct{ net.PacketConn }

func (closedPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }

func TestInvalidRemote(t *testing.T) {
	c := &utils_test.MockEchoHyClient{}
	for _, tc := range []struct{ name, remote string }{
		{"empty", ""},
		{"missing host", ":53"},
		{"invalid ipv6", "[::zz]:80"},
		{"missing port", "host:"},
		{"zero", "host:0"},
		{"negative", "host:-1"},
		{"overflow", "host:65536"},
		{"userinfo", "user:private-token@host:53"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcp := &TCPTunnel{Remote: tc.remote, HyClient: c}
			udp := &UDPTunnel{Remote: tc.remote, HyClient: c}
			for _, err := range []error{tcp.Serve(closedListener{}), udp.Serve(closedPacketConn{})} {
				require.EqualError(t, err, "转发目标地址或端口无效")
			}
		})
	}
}

func TestNilInputs(t *testing.T) {
	const remote = "echo.test:80"
	tcp := &TCPTunnel{Remote: remote}
	udp := &UDPTunnel{Remote: remote}
	require.ErrorIs(t, tcp.Serve(closedListener{}), errNilClient)
	require.ErrorIs(t, udp.Serve(closedPacketConn{}), errNilClient)
	var missing *utils_test.MockEchoHyClient
	tcp.HyClient, udp.HyClient = missing, missing
	require.ErrorIs(t, tcp.Serve(closedListener{}), errNilClient)
	require.ErrorIs(t, udp.Serve(closedPacketConn{}), errNilClient)
	tcp.HyClient, udp.HyClient = &utils_test.MockEchoHyClient{}, &utils_test.MockEchoHyClient{}
	require.ErrorIs(t, tcp.Serve(nil), errNilConn)
	require.ErrorIs(t, udp.Serve(nil), errNilConn)
	require.ErrorIs(t, tcp.Serve((*net.TCPListener)(nil)), errNilConn)
	require.ErrorIs(t, udp.Serve((*net.UDPConn)(nil)), errNilConn)
}
