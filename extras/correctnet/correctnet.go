package correctnet

import (
	"errors"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
)

// ListenErrorKind identifies a failed listen step without retaining the
// address, network name or underlying error.
type ListenErrorKind string

const (
	InvalidIP     ListenErrorKind = "invalid_ip"
	InvalidPort   ListenErrorKind = "invalid_port"
	ResolveFailed ListenErrorKind = "resolve_failed"
	ListenFailed  ListenErrorKind = "listen_failed"
)

var listenErrors struct {
	sync.Mutex
	session *counters
	totals  map[ListenErrorKind]uint64
}

// ListenErrors returns a copy of the failure counts for the current
// SetDiagnosticsEnabled session. Disabled or empty sessions return nil.
func ListenErrors() map[ListenErrorKind]uint64 {
	listenErrors.Lock()
	defer listenErrors.Unlock()
	if listenErrors.session != diagnostics.Load() {
		return nil
	}
	return maps.Clone(listenErrors.totals)
}

func recordListenError(kind ListenErrorKind, err error) error {
	d := diagnostics.Load()
	if err == nil || d == nil {
		return err
	}
	listenErrors.Lock()
	defer listenErrors.Unlock()
	// Recheck under the lock so a late failure cannot reset a newer session.
	if diagnostics.Load() != d {
		return err
	}
	if listenErrors.session != d {
		listenErrors.session = d
		listenErrors.totals = make(map[ListenErrorKind]uint64)
	}
	listenErrors.totals[kind]++
	return err
}

func resolveError(network, address string, err error) error {
	op := &net.OpError{Op: "listen", Net: network, Err: err}
	if diagnostics.Load() == nil {
		return op
	}
	kind := ResolveFailed
	// ResolveTCPAddr and ResolveUDPAddr identify invalid numeric ports by
	// the service component alone. Do not match localized error messages.
	var addrErr *net.AddrError
	if (network == "tcp" || network == "udp") && errors.As(err, &addrErr) {
		if _, port, splitErr := net.SplitHostPort(address); splitErr == nil && port != "" && addrErr.Addr == port {
			kind = InvalidPort
		}
	}
	return recordListenError(kind, op)
}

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
	var kind ListenErrorKind
	switch {
	case len(ip) != 0 && len(ip) != net.IPv4len && len(ip) != net.IPv6len:
		kind = InvalidIP
	case port < 0 || port > 65535:
		kind = InvalidPort
	default:
		return nil
	}
	return recordListenError(kind, &net.OpError{
		Op: "listen", Net: network, Addr: addr,
		Err: &net.AddrError{Err: string(kind), Addr: addr.String()},
	})
}

func Listen(network, address string) (net.Listener, error) {
	if network == "tcp" {
		tcpAddr, err := net.ResolveTCPAddr(network, address)
		if err != nil {
			return nil, resolveError(network, address, err)
		}
		conn, err := ListenTCP(network, tcpAddr)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	l, err := net.Listen(network, address)
	return l, recordListenError(ListenFailed, err)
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
	l, err := net.ListenTCP(network, laddr)
	return l, recordListenError(ListenFailed, err)
}

func ListenPacket(network, address string) (listener net.PacketConn, err error) {
	if network == "udp" {
		udpAddr, err := net.ResolveUDPAddr(network, address)
		if err != nil {
			return nil, resolveError(network, address, err)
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
			return nil, resolveError(network, address, err)
		}
		conn, err := net.ListenIP(ipAddrNetwork(ipAddr)+":"+proto, ipAddr)
		if err != nil {
			return nil, recordListenError(ListenFailed, err)
		}
		return conn, nil
	}
	conn, err := net.ListenPacket(network, address)
	return conn, recordListenError(ListenFailed, err)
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
	conn, err := net.ListenUDP(network, laddr)
	return conn, recordListenError(ListenFailed, err)
}

func HTTPListenAndServe(address string, handler http.Handler) error {
	listener, err := Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	return http.Serve(listener, handler)
}
