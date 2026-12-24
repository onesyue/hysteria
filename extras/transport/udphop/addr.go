package udphop

import (
	"fmt"
	"net"
	"slices"

	"github.com/apernet/hysteria/extras/v2/utils"
)

type InvalidPortError struct {
	PortStr string
}

func (e InvalidPortError) Error() string {
	return fmt.Sprintf("%s is not a valid port number or range", e.PortStr)
}

// UDPHopAddr contains an IP address and a list of ports.
type UDPHopAddr struct {
	IP      net.IP
	Ports   []uint16
	PortStr string
}

func (a *UDPHopAddr) Network() string {
	return "udphop"
}

func (a *UDPHopAddr) String() string {
	if a == nil {
		return "<nil>"
	}
	return net.JoinHostPort(a.IP.String(), a.PortStr)
}

// addrs returns a list of net.Addr's, one for each port.
func (a *UDPHopAddr) addrs() ([]net.Addr, error) {
	if a == nil || len(a.Ports) == 0 {
		return nil, InvalidPortError{}
	}
	if slices.Contains(a.Ports, 0) {
		return nil, InvalidPortError{a.PortStr}
	}
	// Keep the write targets independent of the caller's address.
	ip := slices.Clone(a.IP)
	addrs := make([]net.Addr, len(a.Ports))
	for i, port := range a.Ports {
		addrs[i] = &net.UDPAddr{
			IP:   ip,
			Port: int(port),
		}
	}
	return addrs, nil
}

func ResolveUDPHopAddr(addr string) (*UDPHopAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	pu := utils.ParsePortUnion(portStr)
	if len(pu) == 0 {
		return nil, InvalidPortError{portStr}
	}
	// The shared parser includes port zero in wildcards, but it is not
	// a usable remote destination.
	if portStr == "*" || portStr == "all" {
		pu[0].Start = 1
	} else if pu.Contains(0) {
		return nil, InvalidPortError{portStr}
	}
	ip, err := net.ResolveIPAddr("ip", host)
	if err != nil {
		return nil, err
	}
	return &UDPHopAddr{
		IP:      ip.IP,
		Ports:   pu.Ports(),
		PortStr: portStr,
	}, nil
}
