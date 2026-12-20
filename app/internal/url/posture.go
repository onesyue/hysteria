package url

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

type Posture string

const (
	OK            Posture = "ok"
	Empty         Posture = "empty"
	InvalidSyntax Posture = "invalid_syntax"
	InvalidEscape Posture = "invalid_escape"
	InvalidScheme Posture = "invalid_scheme"
	InvalidHost   Posture = "invalid_host"
	InvalidPort   Posture = "invalid_port"
	InvalidQuery  Posture = "invalid_query"
)

// CheckURL diagnoses a synthetic Hysteria endpoint without resolving its host
// or returning any part of the input. Parse remains a general URL parser.
func CheckURL(raw string) Posture {
	if raw == "" {
		return Empty
	}
	if stringContainsCTLByte(raw) {
		return InvalidSyntax
	}
	u, err := Parse(raw)
	if err != nil {
		var escape EscapeError
		var port invalidPortError
		var host InvalidHostError
		switch {
		case errors.As(err, &escape):
			return InvalidEscape
		case errors.As(err, &port):
			return InvalidPort
		case errors.As(err, &host):
			return InvalidHost
		}
		return InvalidSyntax
	}
	if u.Scheme != "hysteria2" && u.Scheme != "hy2" {
		return InvalidScheme
	}
	host, port := splitHostPort(u.Host)
	if host == "" {
		return InvalidHost
	}
	if strings.HasPrefix(u.Host, "[") {
		if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() {
			return InvalidHost
		}
	} else if strings.Contains(host, "%") {
		return InvalidHost
	}
	if strings.HasSuffix(u.Host, ":") || (port != "" && !validPortBounds(port)) {
		return InvalidPort
	}
	if _, err := ParseQuery(u.RawQuery); err != nil {
		return InvalidQuery
	}
	return OK
}

// The parser has checked the separators. Check bounds without expanding ranges.
func validPortBounds(port string) bool {
	for part := range strings.SplitSeq(port, ",") {
		first, last, _ := strings.Cut(part, "-")
		var start uint64
		var err error
		if first != "" {
			start, err = strconv.ParseUint(first, 10, 16)
			if err != nil || start == 0 {
				return false
			}
		}
		if last != "" {
			end, err := strconv.ParseUint(last, 10, 16)
			if err != nil || end == 0 || end < start {
				return false
			}
		}
	}
	return true
}
