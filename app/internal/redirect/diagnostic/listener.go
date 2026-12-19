// Package diagnostic describes redirect listeners without opening sockets.
package diagnostic

import (
	"errors"
	"net"
	"reflect"
	"runtime"
)

// Listener contains only fixed labels and flags. Supported describes the build,
// not kernel options, capabilities of the process, or availability of the port.
type Listener struct {
	Mode      string `json:"mode"`
	Network   string `json:"network"`
	Supported bool   `json:"supported"`
	Family    string `json:"family,omitempty"`
	Ephemeral bool   `json:"ephemeral"`
	Problem   string `json:"problem,omitempty"`
}

// MissingClient also recognizes a typed nil pointer stored in a client
// interface. Never call methods on the client to determine its presence.
func MissingClient(c any) bool {
	v := reflect.ValueOf(c)
	return c == nil || (v.Kind() == reflect.Pointer && v.IsNil())
}

// Err returns the configuration error, if any, independently of platform support.
func (s Listener) Err() error {
	if s.Problem != "" {
		return errors.New(s.Problem)
	}
	return nil
}

// Inspect checks a TCP or UDP bind. An optional CIDR requires a specific
// address in that network and never changes the bind or any firewall rule.
func Inspect(addr net.Addr, expectedCIDR string) Listener {
	// Android also builds the linux-tagged implementations.
	s := Listener{Supported: runtime.GOOS == "linux" || runtime.GOOS == "android"}
	var ip net.IP
	var port int
	switch a := addr.(type) {
	case *net.TCPAddr:
		s.Network = "tcp"
		if a == nil {
			s.Problem = "缺少监听地址"
			return s
		}
		ip, port = a.IP, a.Port
	case *net.UDPAddr:
		s.Network = "udp"
		if a == nil {
			s.Problem = "缺少监听地址"
			return s
		}
		ip, port = a.IP, a.Port
	default:
		s.Problem = "需要 TCP 或 UDP 监听地址"
		return s
	}
	switch {
	case ip == nil || ip.IsUnspecified():
		s.Family = "wildcard"
	case ip.To4() != nil:
		s.Family = "ipv4"
	case ip.To16() != nil:
		s.Family = "ipv6"
	default:
		s.Problem = "监听 IP 地址无效"
		return s
	}
	if port < 0 || port > 65535 {
		s.Problem = "监听端口超出范围"
		return s
	}
	s.Ephemeral = port == 0
	if expectedCIDR != "" {
		_, network, err := net.ParseCIDR(expectedCIDR)
		if err != nil {
			s.Problem = "预期网段的 CIDR 格式无效"
		} else if s.Family == "wildcard" || !network.Contains(ip) {
			s.Problem = "需要指定预期网段内的监听地址"
		}
	}
	return s
}
