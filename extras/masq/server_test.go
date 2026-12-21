package masq

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedirectPreservesRequestTarget(t *testing.T) {
	for _, tc := range []struct {
		name, host, path, location string
		port                       int
	}{
		{"IPv6", "[2001:db8::1]:8080", "/a%2fb?x=1&x=2", "https://[2001:db8::1]/a%2fb?x=1&x=2", 443},
		{"IPv6 custom port", "[::1]", "/?", "https://[::1]:9443/?", 9443},
		{"double slash", "example.test:80", "//other.test/%2e%2e/a%3Fb", "https://example.test//other.test/%2e%2e/a%3Fb", 0},
		{"empty path", "example.test", "http://example.test", "https://example.test/", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			r.Host = tc.host
			before := *r.URL
			w := httptest.NewRecorder()
			(&MasqTCPServer{HTTPSPort: tc.port}).handler(true)(w, r)
			require.Equal(t, http.StatusMovedPermanently, w.Code)
			require.Equal(t, tc.location, w.Header().Get("Location"))
			require.Equal(t, before, *r.URL)
		})
	}
}

func TestMasqRejectsMalformedTargets(t *testing.T) {
	before := Snapshot()
	check := func(t *testing.T, r *http.Request) {
		t.Helper()
		s := MasqTCPServer{Handler: http.NotFoundHandler()}
		for _, redirect := range []bool{true, false} {
			w := httptest.NewRecorder()
			s.handler(redirect)(w, r)
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.Empty(t, w.Header().Values("Location"))
			require.Empty(t, w.Body.String())
		}
	}
	for _, host := range []string{
		"", ":80", "user@other.test", "example.test/extra", "example.test?query",
		"example.test#fragment", "bad\\host", "bad\r\nhost", "one.test,two.test",
		"example.test:bad", "example.test:65536", "example.test:80:90", "[bad]", "[::1",
		"2001:db8::1:80", "[127.0.0.1]",
	} {
		t.Run("host="+host, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "//other.test/path", nil)
			r.Host = host
			check(t, r)
		})
	}
	for _, tc := range []struct {
		name string
		u    *url.URL
	}{
		{"relative", &url.URL{Path: "suffix"}},
		{"asterisk", &url.URL{Path: "*"}},
		{"opaque", &url.URL{Opaque: "//other.test"}},
		{"userinfo", &url.URL{Path: "/", User: url.User("other")}},
		{"conflicting host", &url.URL{Path: "/", Host: "other.test"}},
		{"query control", &url.URL{Path: "/", RawQuery: "a=1\r\nX-Test: x"}},
		{"query fragment", &url.URL{Path: "/", RawQuery: "a=#other"}},
		{"missing URL", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.URL = tc.u
			check(t, r)
		})
	}
	require.Equal(t, before, Snapshot())
}

func TestAltSvcCaseVariants(t *testing.T) {
	s := MasqTCPServer{QUICPort: 8443, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["alt-svc"] = []string{"clear"}
		w.Header()["ALT-SVC"] = []string{"other"}
		w.Header().Set("X-Test", "kept")
		switch r.URL.Path {
		case "/explicit":
			w.WriteHeader(http.StatusCreated)
		case "/implicit":
			_, _ = w.Write([]byte("ok"))
		}
	})}
	for _, path := range []string{"/empty", "/explicit", "/implicit"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.handler(false)(w, httptest.NewRequest(http.MethodGet, path, nil))
			header := w.Result().Header
			var values []string
			for k, v := range header {
				if strings.EqualFold(k, "Alt-Svc") {
					values = append(values, v...)
				}
			}
			require.Equal(t, []string{`h3=":8443"; ma=2592000`}, values)
			require.Equal(t, "kept", header.Get("X-Test"))
		})
	}
}
