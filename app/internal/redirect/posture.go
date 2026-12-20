package redirect

import (
	"net"
	"net/netip"
)

type Posture string

const (
	OK              Posture = "ok"
	Empty           Posture = "empty"
	InvalidListener Posture = "invalid_listener"
	InvalidPort     Posture = "invalid_port"
	BindConflict    Posture = "bind_conflict"
)

// CheckRules checks synthetic TCP redirect targets without resolving names or
// binding sockets. A wildcard reserves the entire port in this offline model.
func CheckRules(listeners []*net.TCPAddr) Posture {
	if len(listeners) == 0 {
		return Empty
	}
	seen := make(map[netip.AddrPort]bool, len(listeners))
	wildcard := make(map[uint16]bool)
	for _, listener := range listeners {
		if listener == nil {
			return InvalidListener
		}
		if listener.Port < 1 || listener.Port > 65535 {
			return InvalidPort
		}
		port := uint16(listener.Port)
		addr, valid := netip.AddrFromSlice(listener.IP)
		if !valid && listener.IP != nil {
			return InvalidListener
		}
		addr = addr.Unmap()
		if listener.Zone != "" {
			if !addr.Is6() || addr.IsUnspecified() {
				return InvalidListener
			}
			addr = addr.WithZone(listener.Zone)
		}
		key := netip.AddrPortFrom(addr, port)
		anyAddr := !valid || addr.IsUnspecified()
		if previous, exists := wildcard[port]; exists && (anyAddr || previous || seen[key]) {
			return BindConflict
		}
		wildcard[port] = anyAddr
		seen[key] = true
	}
	return OK
}
