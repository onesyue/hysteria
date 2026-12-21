package correctnet

import (
	"net"
	"net/http"
	"strings"
)

func extractIPFamily(ip net.IP) (family string) {
	d := diagnostics.Load()
	if len(ip) == 0 {
		if d != nil {
			d.wildcard.Add(1)
		}
		// real family independent wildcard address, such as ":443"
		return ""
	}
	if p4 := ip.To4(); len(p4) == net.IPv4len {
		if d != nil {
			d.ipv4.Add(1)
		}
		return "4"
	}
	if d != nil {
		d.ipv6.Add(1)
	}
	return "6"
}

func tcpAddrNetwork(addr *net.TCPAddr) (network string) {
	if addr == nil {
		return "tcp" + extractIPFamily(nil)
	}
	return "tcp" + extractIPFamily(addr.IP)
}

func udpAddrNetwork(addr *net.UDPAddr) (network string) {
	if addr == nil {
		return "udp" + extractIPFamily(nil)
	}
	return "udp" + extractIPFamily(addr.IP)
}

func ipAddrNetwork(addr *net.IPAddr) (network string) {
	if addr == nil {
		return "ip" + extractIPFamily(nil)
	}
	return "ip" + extractIPFamily(addr.IP)
}

// Validate typed addresses before selecting (and counting) a network family.
// Empty IPs and port zero are valid wildcard and ephemeral binds.
func validateListenAddr(network string, addr net.Addr, ip net.IP, port int) error {
	var reason string
	switch {
	case len(ip) != 0 && len(ip) != net.IPv4len && len(ip) != net.IPv6len:
		reason = "invalid IP address"
	case port < 0 || port > 65535:
		reason = "invalid port"
	default:
		return nil
	}
	return &net.OpError{
		Op: "listen", Net: network, Addr: addr,
		Err: &net.AddrError{Err: reason, Addr: addr.String()},
	}
}

func Listen(network, address string) (net.Listener, error) {
	if network == "tcp" {
		tcpAddr, err := net.ResolveTCPAddr(network, address)
		if err != nil {
			return nil, &net.OpError{Op: "listen", Net: network, Err: err}
		}
		conn, err := ListenTCP(network, tcpAddr)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	return net.Listen(network, address)
}

func ListenTCP(network string, laddr *net.TCPAddr) (*net.TCPListener, error) {
	if laddr != nil && (network == "tcp" || network == "tcp4" || network == "tcp6") {
		if err := validateListenAddr(network, laddr, laddr.IP, laddr.Port); err != nil {
			return nil, err
		}
	}
	if network == "tcp" {
		network = tcpAddrNetwork(laddr)
	}
	return net.ListenTCP(network, laddr)
}

func ListenPacket(network, address string) (listener net.PacketConn, err error) {
	if network == "udp" {
		udpAddr, err := net.ResolveUDPAddr(network, address)
		if err != nil {
			return nil, &net.OpError{Op: "listen", Net: network, Err: err}
		}
		conn, err := ListenUDP(network, udpAddr)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	if strings.HasPrefix(network, "ip:") {
		proto := network[3:]
		ipAddr, err := net.ResolveIPAddr("ip", address)
		if err != nil {
			return nil, &net.OpError{Op: "listen", Net: network, Err: err}
		}
		conn, err := net.ListenIP(ipAddrNetwork(ipAddr)+":"+proto, ipAddr)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	return net.ListenPacket(network, address)
}

func ListenUDP(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	if laddr != nil && (network == "udp" || network == "udp4" || network == "udp6") {
		if err := validateListenAddr(network, laddr, laddr.IP, laddr.Port); err != nil {
			return nil, err
		}
	}
	if network == "udp" {
		network = udpAddrNetwork(laddr)
	}
	return net.ListenUDP(network, laddr)
}

func HTTPListenAndServe(address string, handler http.Handler) error {
	listener, err := Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	return http.Serve(listener, handler)
}
