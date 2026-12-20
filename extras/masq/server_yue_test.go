package masq

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMasqTCPServerRejectsConnect(t *testing.T) {
	want := Snapshot()
	s := &MasqTCPServer{
		QUICPort: 443,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, http.MethodGet, r.Method)
			w.Header().Set("Alt-Svc", "clear")
			if r.URL.Path == "/empty" {
				return
			}
			if r.URL.Path == "/explicit" {
				w.WriteHeader(http.StatusCreated)
			}
			_, _ = w.Write([]byte("sample"))
		}),
	}
	for _, redirect := range []bool{false, true} {
		w := httptest.NewRecorder()
		s.handler(redirect)(w, httptest.NewRequest(http.MethodConnect, "example.test:443", nil))
		require.Equal(t, http.StatusMethodNotAllowed, w.Code)
		want.ConnectRejected++
	}
	for path, status := range map[string]int{"/implicit": 200, "/explicit": 201, "/empty": 200} {
		w := httptest.NewRecorder()
		s.handler(false)(w, httptest.NewRequest(http.MethodGet, path, nil))
		resp := w.Result()
		require.Equal(t, status, resp.StatusCode)
		require.Equal(t, `h3=":443"; ma=2592000`, resp.Header.Get("Alt-Svc"))
		if path == "/implicit" {
			require.Contains(t, resp.Header.Get("Content-Type"), "text/plain")
		}
		want.Handled++
	}
	require.Equal(t, want, Snapshot())
}

func TestHTTPSRedirect(t *testing.T) {
	want := Snapshot()
	for _, tt := range []struct {
		name string
		port int
		host string
	}{
		{"default", 0, "example.test"},
		{"standard", 443, "example.test"},
		{"custom", 8443, "example.test:8443"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &MasqTCPServer{HTTPSPort: tt.port}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "http://example.test:8080/a%2Fb?q=1", nil)
			s.handler(true)(w, r)
			require.Equal(t, http.StatusMovedPermanently, w.Code)
			require.Equal(t, "https://"+tt.host+"/a%2Fb?q=1", w.Header().Get("Location"))
		})
		want.Redirected++
	}
	require.Equal(t, want, Snapshot())
}

type brokenWriter struct {
	*httptest.ResponseRecorder
	err error
}

func (w brokenWriter) Write([]byte) (int, error)                    { return 0, w.err }
func (w brokenWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { return nil, nil, w.err }

func TestMasqErrors(t *testing.T) {
	want := Snapshot()
	_, ok := newAltSvcHijackResponseWriter(httptest.NewRecorder(), 443).(http.Hijacker)
	require.False(t, ok)

	w := newAltSvcHijackResponseWriter(brokenWriter{httptest.NewRecorder(), net.ErrClosed}, 443)
	_, _, err := w.(http.Hijacker).Hijack()
	require.ErrorIs(t, err, net.ErrClosed)
	want.Closed++
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, errors.New("write failed")} {
		w := newAltSvcHijackResponseWriter(brokenWriter{httptest.NewRecorder(), fmt.Errorf("wrapped: %w", cause)}, 443)
		_, err := w.Write(nil)
		require.ErrorIs(t, err, cause)
	}
	want.Canceled++
	want.Timeouts++
	want.OtherErrors++
	require.Equal(t, want, Snapshot())
}

func TestMasqConcurrentSnapshot(t *testing.T) {
	want := Snapshot()
	handler := (&MasqTCPServer{}).handler(false)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodConnect, "example.test:443", nil))
			_ = Snapshot()
		})
	}
	wg.Wait()
	want.ConnectRejected += 32
	require.Equal(t, want, Snapshot())
}

func TestMasqHijackDoesNotCommit(t *testing.T) {
	rw := brokenWriter{httptest.NewRecorder(), nil}
	w := newAltSvcHijackResponseWriter(rw, 443)
	_, _, err := w.(http.Hijacker).Hijack()
	require.NoError(t, err)
	w.prepareImplicitHeader()
	require.Empty(t, rw.Header().Get("Alt-Svc"))
}
