package tproxy

import (
	"net"
	"testing"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/stretchr/testify/require"
)

type inertClient struct{ client.Client }

func TestTransparentListenerDiagnostics(t *testing.T) {
	tcp := &TCPTProxy{HyClient: inertClient{}}
	udp := &UDPTProxy{HyClient: inertClient{}}
	ip := net.ParseIP("2001:db8::1")
	tcpAddr := &net.TCPAddr{IP: ip, Port: 65535}
	udpAddr := &net.UDPAddr{IP: ip, Port: 65535}
	ts := tcp.Diagnostics(tcpAddr, "2001:db8::/32")
	us := udp.Diagnostics(udpAddr, "2001:db8::/32")
	require.NoError(t, ts.Err())
	require.Equal(t, "tproxy", ts.Mode)
	require.Equal(t, "ipv6", ts.Family)
	require.Equal(t, "tcp", ts.Network)
	require.False(t, ts.Ephemeral)
	ts.Network = "udp"
	require.Equal(t, ts, us)
	require.Error(t, tcp.Diagnostics(tcpAddr, "::/129").Err())
	require.Error(t, udp.Diagnostics(udpAddr, "192.0.2.0/24").Err())
}

func TestTransparentListenerInvalidConfiguration(t *testing.T) {
	tcp := &TCPTProxy{HyClient: inertClient{}}
	udp := &UDPTProxy{HyClient: inertClient{}}
	var missing *inertClient
	for _, tc := range []struct {
		name string
		tcp  *TCPTProxy
		udp  *UDPTProxy
		ta   *net.TCPAddr
		ua   *net.UDPAddr
	}{
		{"nil receiver", nil, nil, &net.TCPAddr{}, &net.UDPAddr{}},
		{"missing client", &TCPTProxy{}, &UDPTProxy{}, &net.TCPAddr{}, &net.UDPAddr{}},
		{"typed nil client", &TCPTProxy{HyClient: missing}, &UDPTProxy{HyClient: missing}, &net.TCPAddr{}, &net.UDPAddr{}},
		{"nil address", tcp, udp, nil, nil},
		{"invalid port", tcp, udp, &net.TCPAddr{Port: 65536}, &net.UDPAddr{Port: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := tc.tcp.Diagnostics(tc.ta, "")
			us := tc.udp.Diagnostics(tc.ua, "")
			require.Error(t, ts.Err())
			require.Error(t, us.Err())
			tcpErr := tc.tcp.ListenAndServe(tc.ta)
			udpErr := tc.udp.ListenAndServe(tc.ua)
			require.Error(t, tcpErr)
			require.Error(t, udpErr)
			if ts.Supported {
				require.EqualError(t, tcpErr, ts.Problem)
				require.EqualError(t, udpErr, us.Problem)
			}
		})
	}
}
