package firewall

import (
	"net"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

type Posture string

const (
	OK              Posture = "ok"
	Empty           Posture = "empty"
	InvalidListener Posture = "invalid_listener"
	InvalidRange    Posture = "invalid_range"
	RangeConflict   Posture = "range_conflict"
	TargetMismatch  Posture = "target_mismatch"
)

// CheckUDPPortRedirect checks a canonical port union without probing a backend.
// The first port is the target. A single port needs no redirect.
func CheckUDPPortRedirect(addr *net.UDPAddr, ports eUtils.PortUnion) Posture {
	if len(ports) == 0 {
		return Empty
	}
	if addr == nil || addr.Port < 1 || addr.Port > 65535 || (addr.IP != nil && addr.IP.To16() == nil) {
		return InvalidListener
	}
	for i, p := range ports {
		if p.Start == 0 || p.Start > p.End {
			return InvalidRange
		}
		if i > 0 && p.Start <= ports[i-1].End {
			return RangeConflict
		}
	}
	if addr.Port != int(ports[0].Start) {
		return TargetMismatch
	}
	return OK
}
