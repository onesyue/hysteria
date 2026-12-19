package correctnet

import (
	"net"
	"testing"
)

func TestSnapshotCapabilities(t *testing.T) {
	wildcard := NetworkCapabilities{"tcp", "udp", "ip"}
	v4 := NetworkCapabilities{"tcp4", "udp4", "ip4"}
	v6 := NetworkCapabilities{"tcp6", "udp6", "ip6"}
	for _, tc := range []struct {
		name string
		ip   net.IP
		want NetworkCapabilities
		ok   bool
	}{
		{"无地址", nil, wildcard, true},
		{"空地址", net.IP{}, wildcard, true},
		{"四字节地址", net.IP{192, 0, 2, 1}, v4, true},
		{"映射地址", net.ParseIP("::ffff:192.0.2.1"), v4, true},
		{"指定 IPv4 通配", net.IPv4zero, v4, true},
		{"指定 IPv6 通配", net.IPv6zero, v6, true},
		{"IPv6 单播", net.ParseIP("2001:db8::1"), v6, true},
		{"无效长度", net.IP{1, 2, 3}, NetworkCapabilities{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := SnapshotCapabilities(tc.ip)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("得到 %+v、%t，期望 %+v、%t", got, ok, tc.want, tc.ok)
			}
		})
	}
}
