package diagnostic

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInspect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		addr   net.Addr
		cidr   string
		family string // Empty for invalid inputs.
	}{
		{"implicit bind", &net.TCPAddr{}, "", "wildcard"},
		{"IPv4 wildcard", &net.TCPAddr{IP: net.IPv4zero}, "", "wildcard"},
		{"IPv6 wildcard", &net.UDPAddr{IP: net.IPv6unspecified}, "", "wildcard"},
		{"mapped IPv4", &net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 65535}, "192.0.2.0/24", "ipv4"},
		{"IPv6 host", &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}, "2001:db8::1/128", "ipv6"},
		{"nil", nil, "", ""},
		{"nil TCP", (*net.TCPAddr)(nil), "", ""},
		{"nil UDP", (*net.UDPAddr)(nil), "", ""},
		{"malformed IP", &net.UDPAddr{IP: net.IP{1, 2, 3}}, "", ""},
		{"negative port", &net.TCPAddr{Port: -1}, "", ""},
		{"large port", &net.UDPAddr{Port: 65536}, "", ""},
		{"malformed prefix", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}, "192.0.2.0/33", ""},
		{"large IPv6 prefix", &net.UDPAddr{IP: net.IPv6loopback}, "::/129", ""},
		{"wrong family", &net.TCPAddr{IP: net.IPv6loopback}, "0.0.0.0/0", ""},
		{"outside prefix", &net.UDPAddr{IP: net.IPv6loopback}, "2001:db8::/32", ""},
		{"wildcard is not a specific bind", &net.UDPAddr{}, "0.0.0.0/0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Inspect(tc.addr, tc.cidr)
			if tc.family == "" {
				require.Error(t, got.Err())
				return
			}
			require.NoError(t, got.Err())
			require.Equal(t, tc.family, got.Family)
		})
	}
}
