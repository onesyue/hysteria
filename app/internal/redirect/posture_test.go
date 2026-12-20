package redirect

import (
	"net"
	"testing"
)

func TestCheckRules(t *testing.T) {
	anyAddr := &net.TCPAddr{Port: 1}
	a := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}
	b := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 1}
	for _, tc := range []struct {
		name      string
		listeners []*net.TCPAddr
		want      Posture
	}{
		{"empty", nil, Empty},
		{"nil", []*net.TCPAddr{nil}, InvalidListener},
		{"malformed", []*net.TCPAddr{{IP: make(net.IP, 3), Port: 1}}, InvalidListener},
		{"zone without address", []*net.TCPAddr{{Zone: "test", Port: 1}}, InvalidListener},
		{"zero", []*net.TCPAddr{{}}, InvalidPort},
		{"overflow", []*net.TCPAddr{{Port: 65536}}, InvalidPort},
		{"wildcard first", []*net.TCPAddr{anyAddr, a}, BindConflict},
		{"wildcard last", []*net.TCPAddr{a, {IP: net.IPv6unspecified, Port: 1}}, BindConflict},
		{"mapped duplicate", []*net.TCPAddr{a, {IP: a.IP.To4(), Port: 1}}, BindConflict},
		{"distinct", []*net.TCPAddr{a, b, {Port: 65535}}, OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckRules(tc.listeners); got != tc.want {
				t.Errorf("class = %s, want %s", got, tc.want)
			}
		})
	}
}
