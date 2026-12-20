package trafficlogger

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTPDiagnosticsIsolation(t *testing.T) {
	var stats HTTPStats
	const secret = "Bearer private-token"
	s := NewTrafficStatsServerWithDiagnostics(secret, &stats)
	NewTrafficStatsServer("").ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	require.Nil(t, stats.Snapshot())

	for _, tc := range []struct {
		name, method, target string
		auth                 []string
		status               int
		result               HTTPResult
	}{
		{"no header", "GET", "/traffic", nil, 401, HTTPUnauthorized},
		{"wrong token", "GET", "/online", []string{"Bearer private-other"}, 401, HTTPUnauthorized},
		{"duplicate header", "GET", "/traffic?clear=true", []string{secret, "other"}, 401, HTTPUnauthorized},
		{"unknown route", "GET", "/private-route?key=private-value", []string{secret}, 404, HTTPNotFound},
		{"wrong method", "GET", "/kick", []string{secret}, 404, HTTPNotFound},
		{"authorized", "GET", "/traffic", []string{secret}, 200, HTTPSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			r.Header["Authorization"] = tc.auth
			w := httptest.NewRecorder()
			want := stats.Snapshot()
			if want == nil {
				want = make(map[HTTPResult]uint64)
			}
			want[tc.result]++
			s.ServeHTTP(w, r)
			require.Equal(t, tc.status, w.Code)
			require.NotContains(t, w.Body.String(), "private")
			require.Equal(t, want, stats.Snapshot())
		})
	}
}

func TestMalformedRequestsPreserveTraffic(t *testing.T) {
	var stats HTTPStats
	s := NewTrafficStatsServerWithDiagnostics("", &stats)
	s.LogTraffic("sample", 1, 2)
	for _, r := range []*http.Request{
		nil,
		{},
		httptest.NewRequest(http.MethodGet, "/traffic?clear=1&clear=0", nil),
		httptest.NewRequest(http.MethodGet, "/traffic?clear=true&bad=%zz", nil),
	} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		require.Equal(t, http.StatusBadRequest, w.Code)
	}
	require.Equal(t, map[HTTPResult]uint64{HTTPInvalidRequest: 4}, stats.Snapshot())
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/traffic?clear=1", nil))
	require.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"))
	require.JSONEq(t, `{"sample":{"tx":1,"rx":2}}`, w.Body.String())
}

func TestKickValidationAndRedaction(t *testing.T) {
	const secret = "Bearer private-secret"
	for _, tc := range []struct {
		name   string
		body   io.Reader
		result HTTPResult
	}{
		{"nil body", nil, HTTPInvalidBody},
		{"null", strings.NewReader("null"), HTTPInvalidBody},
		{"null ID", strings.NewReader(`["sample",null]`), HTTPInvalidBody},
		{"wrong type", strings.NewReader(`["sample",23]`), HTTPInvalidBody},
		{"invalid UTF-8", strings.NewReader("[\"sample\",\"\xff\"]"), HTTPInvalidBody},
		{"lone high surrogate", strings.NewReader("[\"sample\",\"\\ud800\"]"), HTTPInvalidBody},
		{"lone low surrogate", strings.NewReader("[\"sample\",\"\\uDC00\"]"), HTTPInvalidBody},
		{"two high surrogates", strings.NewReader("[\"sample\",\"\\uD800\\uD801\"]"), HTTPInvalidBody},
		{"read failure", readFunc(func([]byte) (int, error) { return 0, errors.New(secret) }), HTTPReadFailed},
		{"timeout", readFunc(func([]byte) (int, error) { return 0, fmt.Errorf("%s: %w", secret, context.DeadlineExceeded) }), HTTPTimeout},
		{"oversized", readFunc(func([]byte) (int, error) { return 0, &http.MaxBytesError{Limit: 1} }), HTTPOversized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stats HTTPStats
			s := NewTrafficStatsServerWithDiagnostics(secret, &stats)
			r := httptest.NewRequest(http.MethodPost, "/kick", tc.body)
			if tc.body == nil {
				r.Body = nil
			}
			r.Header.Set("Authorization", secret)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.Equal(t, "expected a JSON array of strings\n", w.Body.String())
			require.Equal(t, map[HTTPResult]uint64{tc.result: 1}, stats.Snapshot())
			for _, id := range []string{"sample", "", "\ufffd"} {
				require.True(t, s.LogTraffic(id, 1, 0))
			}
		})
	}
}

func TestKickPreservesExactIDs(t *testing.T) {
	s := NewTrafficStatsServer("")
	for _, input := range []string{`[]`, `[""," a ","\ud83d\uDE80","\\ud800","\ufffd"]`} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/kick", strings.NewReader(input)))
		require.Equal(t, http.StatusOK, w.Code)
		require.Empty(t, w.Body.String())
	}
	require.True(t, s.LogTraffic("a", 0, 0))
	require.False(t, s.LogTraffic(" a ", 0, 0))
	require.False(t, s.LogTraffic("", 0, 0))
	require.False(t, s.LogTraffic("\U0001f680", 0, 0))
	require.False(t, s.LogTraffic(`\ud800`, 0, 0))
	require.False(t, s.LogTraffic("\ufffd", 0, 0))
}

func TestHTTPErrorOutcomes(t *testing.T) {
	var stats HTTPStats
	s := NewTrafficStatsServerWithDiagnostics("", &stats)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/traffic?clear=1", nil))
	require.Equal(t, http.StatusRequestTimeout, w.Code)
	for _, err := range []error{errors.New("Bearer private"), context.Canceled, context.DeadlineExceeded} {
		p := probeWriter{httptest.NewRecorder(), func() error { return err }}
		s.ServeHTTP(p, httptest.NewRequest(http.MethodGet, "/online", nil))
	}
	require.Equal(t, map[HTTPResult]uint64{HTTPCanceled: 2, HTTPWriteFailed: 1, HTTPTimeout: 1}, stats.Snapshot())
}
