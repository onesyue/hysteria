package trafficlogger

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRejectedRequestsPreserveStats(t *testing.T) {
	const secret = "private-key"
	s := NewTrafficStatsServer(secret)
	s.LogTraffic("sample", 7, 9)
	for _, tc := range []struct {
		method, target string
		status         int
		allow          string
	}{
		{"POST", "/", 405, "GET"},
		{"HEAD", "/traffic?clear=true", 405, "GET"},
		{"get", "/online", 405, "GET"},
		{"GET", "/kick", 405, "POST"},
		{"PATCH", "/dump/streams", 405, "GET"},
		{"POST", "/missing", 404, ""},
		{"GET", "/traffic?clear", 400, ""},
		{"GET", "/traffic?clear=bad", 400, ""},
		{"GET", "/traffic?clear=true&clear=false", 400, ""},
		{"GET", "/traffic?clear=1&%63lear=1", 400, ""},
		{"GET", "/traffic?clear=1&bad=%zz", 400, ""},
		{"GET", "/traffic?clear=1;bad", 400, ""},
		{"GET", "/traffic?clear=true&extra=1", 400, ""},
		{"POST", "/kick?clear=1", 400, ""},
		{"GET", "/online?bad=%zz", 400, ""},
	} {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			want := Snapshot()
			switch tc.status {
			case 405:
				want.MethodNotAllowed++
			case 400:
				want.InvalidQueries++
			case 404:
				want.NotFound++
			}
			r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(`["sample"]`))
			r.Header.Set("Authorization", secret)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			require.Equal(t, tc.status, w.Code)
			require.Equal(t, tc.allow, w.Header().Get("Allow"))
			require.NotContains(t, w.Body.String(), secret)
			require.Equal(t, want, Snapshot())
		})
	}
	require.True(t, s.LogTraffic("sample", 0, 0))
	for _, query := range []string{"?clear=false", "?clear=1", ""} {
		r := httptest.NewRequest("GET", "/traffic"+query, nil)
		r.Header.Set("Authorization", secret)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		require.Equal(t, http.StatusOK, w.Code)
		if query == "" {
			require.JSONEq(t, "{}", w.Body.String())
		} else {
			require.JSONEq(t, `{"sample":{"tx":7,"rx":9}}`, w.Body.String())
		}
	}
}

func TestTrafficSecrets(t *testing.T) {
	const secret = "private-key"
	s := NewTrafficStatsServer(secret)
	for _, headers := range [][]string{nil, {"wrong"}, {secret, "wrong"}} {
		r := httptest.NewRequest("POST", "/traffic?clear="+secret, nil)
		r.Header["Authorization"] = headers
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		require.Equal(t, http.StatusUnauthorized, w.Code)
		require.Empty(t, w.Header().Get("Allow"))
		require.NotContains(t, w.Body.String(), secret)
	}
	body := readFunc(func(b []byte) (int, error) {
		return copy(b, `["sample"]`), errors.New("transport: " + secret)
	})
	r := httptest.NewRequest("POST", "/kick", body)
	r.Header.Set("Authorization", secret)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.True(t, s.LogTraffic("sample", 0, 0))
	require.NotContains(t, w.Body.String(), secret)
	require.NotContains(t, fmt.Sprintf("%v %+v %#v %+v", s, s, s, Snapshot()), secret)
}

func TestConcurrentKickAndClear(t *testing.T) {
	const users = 32
	s := NewTrafficStatsServer("")
	start := make(chan struct{})
	var wg sync.WaitGroup
	before := Snapshot()
	for i := range users {
		id := fmt.Sprintf("user-%d", i)
		wg.Go(func() {
			<-start
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest("POST", "/kick", strings.NewReader(`["`+id+`"]`)))
			if w.Code != http.StatusOK {
				t.Errorf("kick %s: %d", id, w.Code)
			}
		})
		for range 2 {
			wg.Go(func() {
				<-start
				s.LogTraffic(id, 1, 2)
			})
		}
	}
	close(start)
	var first, last map[string]trafficStatsEntry
	getStats(t, s, "/traffic?clear=1", &first)
	wg.Wait()
	// A kick may land after both writes. One final call consumes any pending kick.
	for i := range users {
		s.LogTraffic(fmt.Sprintf("user-%d", i), 1, 2)
	}
	getStats(t, s, "/traffic", &last)
	for i := range users {
		id := fmt.Sprintf("user-%d", i)
		require.Equal(t, uint64(2), first[id].Tx+last[id].Tx, id)
		require.Equal(t, uint64(4), first[id].Rx+last[id].Rx, id)
	}
	require.Equal(t, before.Kicks+users, Snapshot().Kicks)
}
