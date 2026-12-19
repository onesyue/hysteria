package masq

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMasqTCPServerRejectsConnect(t *testing.T) {
	s := &MasqTCPServer{
		QUICPort: 443,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, http.MethodGet, r.Method)
			r.Header.Set("X-Test", "ok")
			w.Header().Set("Alt-Svc", "clear")
			w.WriteHeader(http.StatusCreated)
		}),
	}
	for _, redirect := range []bool{false, true} {
		w := httptest.NewRecorder()
		s.handler(redirect)(w, httptest.NewRequest(http.MethodConnect, "example.test:443", nil))
		require.Equal(t, http.StatusMethodNotAllowed, w.Code)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header = nil
	s.handler(false)(w, r)
	require.Nil(t, r.Header, "modified caller's request")
	require.Equal(t, http.StatusCreated, w.Code)
	require.Equal(t, `h3=":443"; ma=2592000`, w.Result().Header.Get("Alt-Svc"))

	w = httptest.NewRecorder()
	s.handler(true)(w, r)
	require.Equal(t, http.StatusMovedPermanently, w.Code)
	require.Equal(t, "https://example.com/", w.Header().Get("Location"))
}

type nilHeaderWriter struct{ *httptest.ResponseRecorder }

func (nilHeaderWriter) Header() http.Header { return nil }

func TestMasqInvalidRequests(t *testing.T) {
	s := &MasqTCPServer{}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, redirect := range []bool{false, true} {
		handle := s.handler(redirect)
		for _, req := range []*http.Request{nil, {}} {
			w := httptest.NewRecorder()
			handle(w, req)
			require.Equal(t, http.StatusBadRequest, w.Code)
		}
		w := nilHeaderWriter{httptest.NewRecorder()}
		handle(w, r)
		require.Equal(t, http.StatusInternalServerError, w.Code)
		handle(nil, r)
	}
	w := httptest.NewRecorder()
	s.handler(false)(w, r)
	require.Equal(t, http.StatusInternalServerError, w.Code)

	broken := nilHeaderWriter{httptest.NewRecorder()}
	newAltSvcHijackResponseWriter(broken, 443).WriteHeader(http.StatusOK)
	require.Equal(t, http.StatusOK, broken.Code)
}

func TestMasqDiagnostics(t *testing.T) {
	var d Diagnostics
	s := &MasqTCPServer{Handler: http.NotFoundHandler(), Diagnostics: &d}
	serve, redirect := s.handler(false), s.handler(true)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			r := httptest.NewRequest(http.MethodGet, "/private?token=secret", nil)
			r.Header.Set("Authorization", "private")
			serve(httptest.NewRecorder(), r)
			redirect(httptest.NewRecorder(), r)
			redirect(httptest.NewRecorder(), httptest.NewRequest(http.MethodConnect, "example.test:443", nil))
			serve(httptest.NewRecorder(), nil)
			_ = d.Snapshot()
		})
	}
	wg.Wait()
	got := d.Snapshot()
	want := Snapshot{Handled: 16, Redirected: 16, ConnectRejected: 16, Invalid: 16}
	require.Equal(t, want, got)
	got.Handled = 0
	require.NotEqual(t, got, d.Snapshot())
	require.Equal(t, want, d.Snapshot())
}
