package firewall

import (
	"net"

	"github.com/apernet/hysteria/app/v2/internal/redirect/diagnostic"
	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

// UDPRedirectSummary counts redirected ports once, regardless of the number of
// chains or address families. An empty backend means no tools were checked.
type UDPRedirectSummary struct {
	diagnostic.Listener
	RedirectRanges int    `json:"redirect_ranges"`
	RedirectPorts  int    `json:"redirect_ports"`
	Backend        string `json:"backend,omitempty"`
	ToolsAvailable bool   `json:"tools_available"`
}

// DiagnoseUDPPortRedirect checks configuration and executable availability.
// It never runs a command or probes privileges. An optional CIDR constrains
// only this check, not the actual rules.
func DiagnoseUDPPortRedirect(addr *net.UDPAddr, ports eUtils.PortUnion, expectedCIDR string) UDPRedirectSummary {
	s, _ := planUDPPortRedirect(addr, ports, expectedCIDR)
	if s.Supported && s.RedirectRanges > 0 {
		s.Backend, s.ToolsAvailable = inspectBackend(addr)
	}
	return s
}

func planUDPPortRedirect(addr *net.UDPAddr, ports eUtils.PortUnion, expectedCIDR string) (UDPRedirectSummary, eUtils.PortUnion) {
	s := UDPRedirectSummary{Listener: diagnostic.Inspect(addr, expectedCIDR)}
	s.Mode = "firewall"
	if s.Problem != "" {
		return s, nil
	}
	if addr.Port == 0 {
		s.Problem = "重定向需要固定的监听端口"
		return s, nil
	}
	for i, p := range ports {
		if p.Start == 0 || p.Start > p.End {
			s.Problem = "重定向端口范围无效"
			return s, nil
		}
		if i > 0 && p.Start <= ports[i-1].End {
			s.Problem = "端口范围必须按升序排列且不能重叠"
			return s, nil
		}
	}
	if len(ports) > 0 && int(ports[0].Start) != addr.Port {
		s.Problem = "重定向目标与监听端口不一致"
		return s, nil
	}
	redirects := redirectPortUnion(ports)
	s.RedirectRanges = len(redirects)
	for _, p := range redirects {
		s.RedirectPorts += int(p.End) - int(p.Start) + 1
	}
	return s, redirects
}
