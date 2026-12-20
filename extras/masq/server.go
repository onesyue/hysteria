package masq

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"

	"github.com/apernet/hysteria/extras/v2/correctnet"
)

// MasqTCPServer covers the TCP parts of a standard web server (TCP based HTTP/HTTPS).
// We provide this as an option for masquerading, as some may consider a server
// "suspicious" if it only serves the QUIC protocol and not standard HTTP/HTTPS.
type MasqTCPServer struct {
	QUICPort   int
	HTTPSPort  int
	Handler    http.Handler
	TLSConfig  *tls.Config
	ForceHTTPS bool // Always 301 redirect from HTTP to HTTPS
}

func (s *MasqTCPServer) handler(redirect bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			counts.connectRejected.Add(1)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		host, ok := requestHostname(r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if redirect {
			location, ok := s.redirectURL(host, r.URL)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			counts.redirected.Add(1)
			http.Redirect(w, r, location, http.StatusMovedPermanently)
			return
		}
		r = requestForHandler(r)
		if r == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if s.Handler == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		counts.handled.Add(1)
		rw := newAltSvcHijackResponseWriter(w, s.QUICPort)
		s.Handler.ServeHTTP(rw, r)
		rw.finish()
	}
}

// The proxy may preserve the client Host. File and HTTPS redirects can
// both copy RawQuery verbatim into Location.
func requestHostname(r *http.Request) (string, bool) {
	if r.URL == nil || r.URL.Opaque != "" || r.URL.User != nil || !httpguts.ValidHostHeader(r.Host) {
		return "", false
	}
	if r.URL.Host != "" && !strings.EqualFold(r.URL.Host, r.Host) {
		return "", false
	}
	if path := r.URL.Path; path != "" && !strings.HasPrefix(path, "/") {
		return "", false
	}
	for _, c := range r.URL.RawQuery {
		if c <= ' ' || c == 0x7f || c == '#' {
			return "", false
		}
	}
	// Require the entire Host field to parse as a single authority without userinfo.
	u, err := url.Parse("https://" + r.Host)
	if err != nil || u.Host != r.Host || u.Hostname() == "" || strings.HasSuffix(r.Host, ":") {
		return "", false
	}
	host := u.Hostname()
	if strings.HasPrefix(r.Host, "[") {
		if !strings.Contains(host, ":") || net.ParseIP(host) == nil {
			return "", false
		}
	} else if strings.ContainsAny(host, "[],:") {
		return "", false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", false
		}
	}
	return host, true
}

func (s *MasqTCPServer) redirectURL(host string, u *url.URL) (string, bool) {
	if s.HTTPSPort < 0 || s.HTTPSPort > 65535 {
		return "", false
	}
	if s.HTTPSPort != 0 && s.HTTPSPort != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(s.HTTPSPort))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	// RequestURI preserves escaped slashes and an empty query.
	uri := u.RequestURI()
	if !strings.HasPrefix(uri, "/") {
		return "", false
	}
	return "https://" + host + uri, true
}

func (s *MasqTCPServer) ListenAndServeHTTP(addr string) error {
	err := correctnet.HTTPListenAndServe(addr, s.handler(s.ForceHTTPS))
	recordError(err)
	return err
}

func (s *MasqTCPServer) ListenAndServeHTTPS(addr string) error {
	server := &http.Server{
		Addr:      addr,
		Handler:   s.handler(false),
		TLSConfig: s.TLSConfig,
	}
	listener, err := correctnet.Listen("tcp", addr)
	if err != nil {
		recordError(err)
		return err
	}
	defer listener.Close()
	err = server.ServeTLS(listener, "", "")
	recordError(err)
	return err
}

type altSvcWriter interface {
	http.ResponseWriter
	prepareImplicitHeader()
	finish()
}

// altSvcHijackResponseWriter makes sure that the Alt-Svc's port
// is always set with our own value, no matter what the handler sets.
type altSvcHijackResponseWriter struct {
	Port      int
	committed bool
	hijacked  bool
	options   map[string]bool
	http.ResponseWriter
}

func (w *altSvcHijackResponseWriter) prepareHeader(status int) {
	h := w.Header()
	w.options = connectionOptions(h)
	upgrade := h.Get("Upgrade")
	var trailers []string
	for key, values := range h {
		name := http.CanonicalHeaderKey(key)
		switch {
		case name == "Alt-Svc" || hopHeader(name, w.options):
			delete(h, key)
		case name == "Trailer":
			delete(h, key)
			for _, line := range values {
				for field := range strings.SplitSeq(line, ",") {
					field = http.CanonicalHeaderKey(strings.TrimSpace(field))
					if allowedTrailer(field, w.options) {
						trailers = append(trailers, field)
					}
				}
			}
		}
	}
	if len(trailers) > 0 {
		h.Set("Trailer", strings.Join(trailers, ", "))
	}
	if status == http.StatusSwitchingProtocols && w.options["Upgrade"] && upgrade != "" {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", upgrade)
	}
	h.Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=2592000`, w.Port))
}

func (w *altSvcHijackResponseWriter) finish() {
	if w.hijacked {
		return
	}
	w.prepareImplicitHeader()
	// ReverseProxy can discover unannounced trailers after writing the body.
	h := w.Header()
	for key := range h {
		if name, ok := strings.CutPrefix(key, http.TrailerPrefix); ok && !allowedTrailer(http.CanonicalHeaderKey(name), w.options) {
			delete(h, key)
		}
	}
}

// net/http commits an empty response after the handler returns.
func (w *altSvcHijackResponseWriter) prepareImplicitHeader() {
	if !w.committed {
		w.prepareHeader(http.StatusOK)
		w.committed = true
	}
}

func (w *altSvcHijackResponseWriter) WriteHeader(statusCode int) {
	if !w.committed {
		w.prepareHeader(statusCode)
		w.committed = statusCode >= 200 || statusCode == http.StatusSwitchingProtocols
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *altSvcHijackResponseWriter) Write(p []byte) (int, error) {
	w.prepareImplicitHeader()
	n, err := w.ResponseWriter.Write(p)
	recordError(err)
	return n, err
}

var _ http.Hijacker = (*altSvcHijackResponseWriterHijacker)(nil)

// altSvcHijackResponseWriterHijacker is a wrapper around altSvcHijackResponseWriter
// that also implements http.Hijacker. This is needed for WebSocket support.
type altSvcHijackResponseWriterHijacker struct {
	altSvcHijackResponseWriter
}

func (w *altSvcHijackResponseWriterHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err == nil {
		w.committed = true
		w.hijacked = true
	}
	recordError(err)
	return conn, rw, err
}

func newAltSvcHijackResponseWriter(w http.ResponseWriter, port int) altSvcWriter {
	if _, ok := w.(http.Hijacker); ok {
		return &altSvcHijackResponseWriterHijacker{
			altSvcHijackResponseWriter: altSvcHijackResponseWriter{
				Port:           port,
				ResponseWriter: w,
			},
		}
	}
	return &altSvcHijackResponseWriter{
		Port:           port,
		ResponseWriter: w,
	}
}
