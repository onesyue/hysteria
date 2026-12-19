package redirect

import (
	"net"

	"github.com/apernet/hysteria/app/v2/internal/redirect/diagnostic"
)

// Diagnostics checks the redirect configuration without binding or dialing.
func (r *TCPRedirect) Diagnostics(addr *net.TCPAddr, expectedCIDR string) diagnostic.Listener {
	s := diagnostic.Inspect(addr, expectedCIDR)
	s.Mode = "redirect"
	if r == nil || diagnostic.MissingClient(r.HyClient) {
		s.Problem = "缺少代理客户端"
	}
	return s
}
