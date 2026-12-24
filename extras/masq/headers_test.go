package masq

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestMasqFileServerRange(t *testing.T) {
	s := MasqTCPServer{Handler: http.FileServerFS(fstest.MapFS{
		"page.txt": {Data: []byte("sample")},
	})}
	for _, tc := range []struct {
		name       string
		connection string
		status     int
		body       string
	}{
		{"end to end", "keep-alive", http.StatusPartialContent, "sam"},
		{"connection only", "keep-alive, rAnGe", http.StatusOK, "sample"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/page.txt", nil)
			r.Header.Add("Connection", tc.connection)
			r.Header.Set("Range", "bytes=0-2")
			w := httptest.NewRecorder()
			s.handler(false)(w, r)
			require.Equal(t, tc.status, w.Code)
			require.Equal(t, tc.body, w.Body.String())
			require.Equal(t, "bytes=0-2", r.Header.Get("Range"))
		})
	}
}

type masqTransport func(*http.Request) (*http.Response, error)

func (f masqTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestMasqProxyHeaders(t *testing.T) {
	for _, path := range []string{"/ok", "/error"} {
		t.Run(path[1:], func(t *testing.T) {
			proxy := &httputil.ReverseProxy{
				Rewrite: func(p *httputil.ProxyRequest) {
					p.SetURL(&url.URL{Scheme: "https", Host: "upstream.test"})
					p.Out.Host = p.In.Host
					p.SetXForwarded()
				},
				Transport: masqTransport(func(r *http.Request) (*http.Response, error) {
					require.Equal(t, "[::1]:8443", r.Host)
					require.Equal(t, "192.0.2.5", r.Header.Get("X-Forwarded-For"))
					require.Equal(t, r.Host, r.Header.Get("X-Forwarded-Host"))
					require.Equal(t, "https", r.Header.Get("X-Forwarded-Proto"))
					require.Equal(t, "kept", r.Header.Get("Authorization"))
					for _, k := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-Port", "Connection", "Proxy-Authorization", "X-Local"} {
						require.Empty(t, r.Header.Values(k), k)
					}
					if r.URL.Path == "/error" {
						return nil, errors.New("private upstream details")
					}
					return &http.Response{
						StatusCode: http.StatusNoContent,
						Body:       http.NoBody,
						Header: http.Header{
							"Connection": {"X-Local"},
							"X-Local":    {"private"},
							"Alt-Svc":    {"clear"},
							"Set-Cookie": {"a=1", "b=2"},
						},
					}, nil
				}),
				ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
					w.WriteHeader(http.StatusBadGateway)
				},
			}
			s := MasqTCPServer{Handler: proxy, QUICPort: 443}
			r := httptest.NewRequest(http.MethodGet, "https://[::1]:8443"+path, nil)
			r.RemoteAddr = "192.0.2.5:1234"
			for _, k := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "Proxy-Authorization", "X-Local"} {
				r.Header.Set(k, "untrusted")
			}
			r.Header.Set("Connection", "X-Local, X-Forwarded-Host")
			r.Header.Set("Authorization", "kept")
			before := r.Header.Clone()
			w := httptest.NewRecorder()
			s.handler(false)(w, r)
			require.Equal(t, before, r.Header)
			require.Empty(t, w.Body.String())
			h := w.Result().Header
			require.Empty(t, h.Values("X-Local"))
			require.Equal(t, []string{`h3=":443"; ma=2592000`}, h.Values("Alt-Svc"))
			if path == "/error" {
				require.Equal(t, http.StatusBadGateway, w.Code)
			} else {
				require.Equal(t, http.StatusNoContent, w.Code)
				require.Equal(t, []string{"a=1", "b=2"}, h.Values("Set-Cookie"))
			}
		})
	}
}

func TestMasqUpgradeAndConnectionFields(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header = http.Header{
		"Connection":          {"keep-alive, X-Local", " Upgrade, X-Extra "},
		"x-local":             {"private"},
		"X-Extra":             {"private"},
		"pRoXy-AuThOrIzAtIoN": {"private"},
		"HOST":                {"other.test"},
		"Keep-Alive":          {"timeout=1"},
		"Proxy-Connection":    {"close"},
		"Transfer-Encoding":   {"chunked"},
		"Trailer":             {"X-Sum"},
		"Te":                  {"gzip, trailers"},
		"Upgrade":             {"websocket"},
		"Sec-Websocket-Key":   {"kept"},
	}
	s := MasqTCPServer{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.Header{
			"Connection":        {"Upgrade"},
			"Upgrade":           {"websocket"},
			"Sec-Websocket-Key": {"kept"},
			"Te":                {"trailers"},
		}, r.Header)
		w.Header()["cONNection"] = []string{"X-Local, Alt-Svc"}
		w.Header()["X-LOCAL"] = []string{"private"}
		w.Header().Set("Keep-Alive", "timeout=1")
		w.WriteHeader(http.StatusNoContent)
	}), QUICPort: 443}
	w := httptest.NewRecorder()
	s.handler(false)(w, r)
	require.Equal(t, http.Header{"Alt-Svc": {`h3=":443"; ma=2592000`}}, w.Result().Header)
}

func TestMasqResponseUpgradeAndTrailers(t *testing.T) {
	w := httptest.NewRecorder()
	rw := newAltSvcHijackResponseWriter(w, 443)
	rw.Header().Set("Connection", "X-Local, upgrade")
	rw.Header().Set("Upgrade", "websocket")
	rw.Header().Set("X-Local", "private")
	rw.WriteHeader(http.StatusSwitchingProtocols)
	h := w.Result().Header
	require.Equal(t, "Upgrade", h.Get("Connection"))
	require.Equal(t, "websocket", h.Get("Upgrade"))
	require.Empty(t, h.Values("X-Local"))

	s := MasqTCPServer{QUICPort: 443, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Trailer", "X-Sum, aLt-SvC")
		w.Header().Add("Trailer", "X-Local")
		w.Header().Set("Connection", "X-Local")
		w.Header().Set("Upgrade", "websocket")
		w.WriteHeader(http.StatusOK)
		w.Header().Set("X-Sum", "done")
		w.Header().Set("X-Local", "private")
		w.Header().Set("Alt-Svc", "clear")
		w.Header().Set(http.TrailerPrefix+"alt-svc", "clear")
	})}
	w = httptest.NewRecorder()
	s.handler(false)(w, httptest.NewRequest(http.MethodGet, "/", nil))
	resp := w.Result()
	require.Empty(t, resp.Header.Values("Upgrade"))
	require.Equal(t, `h3=":443"; ma=2592000`, resp.Header.Get("Alt-Svc"))
	require.Equal(t, http.Header{"X-Sum": {"done"}}, resp.Trailer)
}

func TestMasqBadHeadersAndMissingHandler(t *testing.T) {
	for _, headers := range []http.Header{{"Bad Name": {"x"}}, {"X-Test": {"ok", "bad\r\nvalue"}}} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header = headers
		w := httptest.NewRecorder()
		(&MasqTCPServer{Handler: http.NotFoundHandler()}).handler(false)(w, r)
		require.Equal(t, http.StatusBadRequest, w.Code)
		require.Empty(t, w.Body.String())
	}
	w := httptest.NewRecorder()
	(&MasqTCPServer{}).handler(false)(w, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusNotFound, w.Code)
}
