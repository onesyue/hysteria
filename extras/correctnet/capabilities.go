package correctnet

import "net"

// NetworkCapabilities describes correctnet's network selection for a local IP.
// IPNetwork is the base network name, without a protocol suffix.
type NetworkCapabilities struct {
	TCPNetwork string
	UDPNetwork string
	IPNetwork  string
}

// SnapshotCapabilities reports the names selected for generic TCP, UDP and IP
// listeners. It does not resolve names, bind sockets or probe OS support.
// An empty IP is a family-independent wildcard. Malformed IPs return false.
func SnapshotCapabilities(ip net.IP) (NetworkCapabilities, bool) {
	if len(ip) != 0 && ip.To16() == nil {
		return NetworkCapabilities{}, false
	}
	return NetworkCapabilities{
		TCPNetwork: tcpAddrNetwork(&net.TCPAddr{IP: ip}),
		UDPNetwork: udpAddrNetwork(&net.UDPAddr{IP: ip}),
		IPNetwork:  ipAddrNetwork(&net.IPAddr{IP: ip}),
	}, true
}
