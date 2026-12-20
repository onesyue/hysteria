package masq

import (
	"net/http"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Collect every Connection option before deleting anything. Direct map
// assignments, unlike Header.Set, need not use canonical field names.
func connectionOptions(h http.Header) map[string]bool {
	var options map[string]bool
	for key, values := range h {
		if !strings.EqualFold(key, "Connection") {
			continue
		}
		if options == nil {
			options = make(map[string]bool)
		}
		for _, line := range values {
			for name := range strings.SplitSeq(line, ",") {
				options[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
			}
		}
	}
	return options
}

func hopHeader(name string, options map[string]bool) bool {
	switch name {
	case "Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Transfer-Encoding", "Upgrade":
		return true
	}
	return options[name]
}

func allowedTrailer(name string, options map[string]bool) bool {
	return name != "Alt-Svc" && !hopHeader(name, options) &&
		httpguts.ValidHeaderFieldName(name) && httpguts.ValidTrailerHeader(name)
}

// Preserve the server's request and body framing. The proxy's Rewrite hook
// can generate fresh forwarding headers from Host, TLS and RemoteAddr.
func requestForHandler(r *http.Request) *http.Request {
	options := connectionOptions(r.Header)
	var h http.Header
	for key, values := range r.Header {
		if !httpguts.ValidHeaderFieldName(key) {
			return nil
		}
		for _, v := range values {
			if !httpguts.ValidHeaderFieldValue(v) {
				return nil
			}
		}
		name := http.CanonicalHeaderKey(key)
		// Trailer declarations on responses belong to net/http. On requests
		// the server has already moved them to Request.Trailer.
		if hopHeader(name, options) || name == "Host" || name == "Trailer" || name == "Forwarded" ||
			name == "X-Real-Ip" || strings.HasPrefix(name, "X-Forwarded-") {
			if h == nil {
				h = r.Header.Clone()
			}
			delete(h, key)
		}
	}
	if h == nil {
		return r
	}

	// Match ReverseProxy's exceptions for trailers and protocol upgrades.
	if httpguts.HeaderValuesContainsToken(r.Header["Te"], "trailers") {
		h.Set("Te", "trailers")
	}
	if r.ProtoMajor == 1 && options["Upgrade"] {
		if protocol := r.Header.Get("Upgrade"); protocol != "" {
			h.Set("Connection", "Upgrade")
			h.Set("Upgrade", protocol)
		}
	}
	out := r.WithContext(r.Context())
	out.Header = h
	return out
}
