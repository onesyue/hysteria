package firewall

import (
	"net"
	"slices"
	"testing"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

func TestCheckUDPPortRedirect(t *testing.T) {
	listen := &net.UDPAddr{Port: 1}
	ports := eUtils.PortUnion{{Start: 1, End: 65535}}
	for _, tc := range []struct {
		name  string
		addr  *net.UDPAddr
		ports eUtils.PortUnion
		want  Posture
	}{
		{"empty", listen, nil, Empty},
		{"missing listener", nil, ports, InvalidListener},
		{"malformed address", &net.UDPAddr{IP: make(net.IP, 2), Port: 1}, ports, InvalidListener},
		{"zero", &net.UDPAddr{}, ports, InvalidListener},
		{"overflow", &net.UDPAddr{Port: 65537}, ports, InvalidListener},
		{"zero range", listen, eUtils.PortUnion{{End: 1}}, InvalidRange},
		{"wraparound", listen, eUtils.PortUnion{{Start: 65535, End: 1}}, InvalidRange},
		{"overlap", listen, eUtils.PortUnion{{Start: 1, End: 3}, {Start: 3, End: 4}}, RangeConflict},
		{"unsorted", listen, eUtils.PortUnion{{Start: 2, End: 3}, {Start: 1, End: 1}}, RangeConflict},
		{"different target", &net.UDPAddr{Port: 2}, ports, TargetMismatch},
		{"single", listen, eUtils.PortUnion{{Start: 1, End: 1}}, OK},
		{"full range", listen, ports, OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.ports)
			if got := CheckUDPPortRedirect(tc.addr, tc.ports); got != tc.want {
				t.Errorf("class = %s, want %s", got, tc.want)
			}
			if !slices.Equal(before, tc.ports) {
				t.Fatal("mutated input")
			}
		})
	}
}
