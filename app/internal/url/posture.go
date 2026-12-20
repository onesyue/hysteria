package url

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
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
	if host == "" || !utf8.ValidString(host) || strings.IndexFunc(host, unicode.IsControl) >= 0 {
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

// Parse allows open ranges for compatibility. Hopping endpoints need both
// bounds, which we can check without expanding the range.
func validPortBounds(port string) bool {
	for part := range strings.SplitSeq(port, ",") {
		first, last, hasRange := strings.Cut(part, "-")
		start, err := strconv.ParseUint(first, 10, 16)
		if err != nil || start == 0 {
			return false
		}
		if hasRange {
			end, err := strconv.ParseUint(last, 10, 16)
			if err != nil || end < start {
				return false
			}
		}
	}
	return true
}
