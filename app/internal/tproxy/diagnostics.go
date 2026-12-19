package tproxy

import (
	"net"

	"github.com/apernet/hysteria/app/v2/internal/redirect/diagnostic"
)

// Diagnostics checks the transparent TCP listener without binding or dialing.
func (r *TCPTProxy) Diagnostics(addr *net.TCPAddr, expectedCIDR string) diagnostic.Listener {
	s := diagnostic.Inspect(addr, expectedCIDR)
	s.Mode = "tproxy"
	if r == nil || diagnostic.MissingClient(r.HyClient) {
		s.Problem = "缺少代理客户端"
	}
	return s
}

// Diagnostics checks the transparent UDP listener without binding or dialing.
func (r *UDPTProxy) Diagnostics(addr *net.UDPAddr, expectedCIDR string) diagnostic.Listener {
	s := diagnostic.Inspect(addr, expectedCIDR)
	s.Mode = "tproxy"
	if r == nil || diagnostic.MissingClient(r.HyClient) {
		s.Problem = "缺少代理客户端"
	}
	return s
}
