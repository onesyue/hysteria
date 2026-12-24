package forwarding

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// RuleSummary describes a forwarding rule without retaining its destination
// host, client or logger. A zero port denotes an invalid or absent destination.
type RuleSummary struct {
	Protocol         string        `json:"protocol"`
	RemoteConfigured bool          `json:"remoteConfigured"`
	RemoteKind       string        `json:"remoteKind,omitempty"`
	RemotePort       uint16        `json:"remotePort,omitempty"`
	IdleTimeout      time.Duration `json:"idleTimeoutNs,omitempty"`
}

// Summary inspects only the configured rule. It does not resolve or dial it.
func (t *TCPTunnel) Summary() RuleSummary {
	if t == nil {
		return RuleSummary{Protocol: "tcp"}
	}
	return summarizeRule("tcp", t.Remote)
}

// Summary reports the effective idle timeout without inspecting live sessions.
func (t *UDPTunnel) Summary() RuleSummary {
	if t == nil {
		return RuleSummary{Protocol: "udp"}
	}
	s := summarizeRule("udp", t.Remote)
	s.IdleTimeout = t.Timeout
	if s.IdleTimeout == 0 {
		s.IdleTimeout = defaultTimeout
	}
	return s
}

func summarizeRule(protocol, remote string) RuleSummary {
	s := RuleSummary{Protocol: protocol, RemoteConfigured: remote != ""}
	host, port, err := net.SplitHostPort(remote)
	if err != nil || host == "" || strings.ContainsAny(host, "@/\\?#") || strings.IndexFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return s
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return s
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			s.RemoteKind = "IPv4"
		} else {
			s.RemoteKind = "IPv6"
		}
	} else {
		if !validHostname(host) {
			return s
		}
		s.RemoteKind = "域名"
	}
	s.RemotePort = uint16(n)
	return s
}

// Check the syntax locally, leaving name resolution to the remote server.
func validHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || (strings.Count(host, ".") == 3 && strings.Trim(host, "0123456789.") == "") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) {
				return false
			}
		}
	}
	return true
}
