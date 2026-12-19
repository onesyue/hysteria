package tproxy

import "time"

type Posture string

const (
	OK             Posture = "ok"
	Empty          Posture = "empty"
	InvalidNetwork Posture = "invalid_network"
	InvalidPort    Posture = "invalid_port"
	InvalidTimeout Posture = "invalid_timeout"
	DuplicateRule  Posture = "duplicate_rule"
)

// Rule describes a synthetic transparent listener in a single bind scope.
type Rule struct {
	Network string // tcp or udp
	Port    int
	Timeout time.Duration // UDP only, zero selects the existing default
}

// CheckRules checks fixed interception ports without opening listeners.
// TCP and UDP may share a port. An ephemeral port cannot be a fixed target.
func CheckRules(rules []Rule) Posture {
	if len(rules) == 0 {
		return Empty
	}
	type listener struct {
		network string
		port    int
	}
	seen := make(map[listener]bool, len(rules))
	for _, rule := range rules {
		if rule.Network != "tcp" && rule.Network != "udp" {
			return InvalidNetwork
		}
		if rule.Port < 1 || rule.Port > 65535 {
			return InvalidPort
		}
		if rule.Timeout < 0 || (rule.Network == "tcp" && rule.Timeout != 0) {
			return InvalidTimeout
		}
		key := listener{rule.Network, rule.Port}
		if seen[key] {
			return DuplicateRule
		}
		seen[key] = true
	}
	return OK
}
