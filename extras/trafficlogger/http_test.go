package trafficlogger

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/quic-go"
)

func TestKickBody(t *testing.T) {
	const valid = `["sample"]`
	for _, tc := range []struct {
		name      string
		payload   string
		limit     int
		status    int
		oversized bool
	}{
		{"exact", valid, len(valid), 200, false},
		{"whitespace", valid + "\t\n", 100, 200, false},
		{"null array", "null", 100, 400, false},
		{"null id", `["sample",null]`, 100, 400, false},
		{"empty id", `["sample",""]`, 100, 400, false},
		{"second array", valid + " []", 100, 400, false},
		{"trailing garbage", valid + "!", 100, 400, false},
		{"truncated", valid[:len(valid)-1], 100, 400, false},
		{"over limit", valid, len(valid) - 1, 400, true},
		{"over limit after valid prefix", valid + " ", len(valid), 400, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTrafficStatsServer("")
			want := Snapshot()
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/kick", strings.NewReader(tc.payload))
			r.ContentLength = -1
			http.MaxBytesHandler(s, int64(tc.limit)).ServeHTTP(w, r)
			require.Equal(t, tc.status, w.Code)
			require.Equal(t, tc.status != 200, s.LogTraffic("sample", 1, 0))
			require.True(t, s.LogTraffic("sample", 1, 0))
			switch {
			case tc.oversized:
				want.Oversized++
			case tc.status == 200:
				want.Kicks++
			default:
				want.InvalidBodies++
			}
			require.Equal(t, want, Snapshot())
		})
	}
}

func TestCanceledMutations(t *testing.T) {
	s := NewTrafficStatsServer("")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	want := Snapshot()
	require.True(t, s.LogTraffic("sample", 1, 0))
	for _, r := range []*http.Request{
		httptest.NewRequestWithContext(ctx, http.MethodPost, "/kick", strings.NewReader(`["sample"]`)),
		httptest.NewRequestWithContext(ctx, http.MethodGet, "/traffic?clear=true", nil),
	} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		require.Equal(t, http.StatusRequestTimeout, w.Code)
		want.Canceled++
	}
	require.True(t, s.LogTraffic("sample", 1, 0))
	for _, expected := range []string{`{"sample":{"tx":2,"rx":0}}`, `{}`} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/traffic?clear=true", nil))
		require.JSONEq(t, expected, w.Body.String())
	}
	require.Equal(t, want, Snapshot())
}

type probeWriter struct {
	*httptest.ResponseRecorder
	write func() error
}

func (p probeWriter) Write(b []byte) (int, error) {
	if err := p.write(); err != nil {
		return 0, err
	}
	return p.ResponseRecorder.Write(b)
}

func TestOnlineReleasesLockBeforeWrite(t *testing.T) {
	s := NewTrafficStatsServer("").(*trafficStatsServerImpl)
	s.LogOnlineState("sample", true)
	w := probeWriter{httptest.NewRecorder(), func() error {
		if !s.Mutex.TryLock() {
			t.Fatal("online response still holds the stats lock")
		}
		s.Mutex.Unlock()
		s.LogOnlineState("sample", false)
		return nil
	}}
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/online", nil))
	require.JSONEq(t, `{"sample":1}`, w.Body.String())
}

type syntheticStream struct{ server.HyStream }

func (syntheticStream) StreamID() quic.StreamID { return 1 }

func TestTrafficWriteErrors(t *testing.T) {
	s := NewTrafficStatsServer("")
	s.TraceStream(syntheticStream{}, &server.StreamStats{})
	want := Snapshot()
	for _, tc := range []struct {
		name, path, accept string
		err                error
	}{
		{"dump text", "/dump/streams", "text/plain", context.Canceled},
		{"dump JSON", "/dump/streams", "application/json", errors.New("write failed")},
		{"traffic", "/traffic", "", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			w := probeWriter{httptest.NewRecorder(), func() error {
				writes++
				return tc.err
			}}
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			r.Header.Set("Accept", tc.accept)
			s.ServeHTTP(w, r)
			require.Equal(t, 1, writes)
		})
	}
	want.Canceled++
	want.Timeouts++
	want.WriteErrors++
	require.Equal(t, want, Snapshot())
}

func TestTrafficConcurrentSnapshot(t *testing.T) {
	want := Snapshot()
	s := NewTrafficStatsServer("")
	private := NewTrafficStatsServer("sample")
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			s.LogTraffic("sample", 1, 1)
			s.LogOnlineState("sample", true)
			for _, path := range []string{"/online", "/traffic?clear=true", "/missing"} {
				s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
			}
			private.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/online", nil))
			_ = Snapshot()
		})
	}
	wg.Wait()
	want.NotFound += 32
	want.Unauthorized += 32
	require.Equal(t, want, Snapshot())
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(b []byte) (int, error) { return f(b) }

func TestKickBodyReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		err           error
	}{
		{"truncated transfer", `["sample"]`, io.ErrUnexpectedEOF},
		{"unbounded second string", `["sample"]"`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := false
			body := readFunc(func(b []byte) (int, error) {
				if read {
					t.Fatal("read beyond invalid input")
				}
				read = true
				return copy(b, tc.payload), tc.err
			})
			s := NewTrafficStatsServer("")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/kick", body))
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.True(t, s.LogTraffic("sample", 0, 0))
		})
	}
}

func TestKickCanceledDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := NewTrafficStatsServer("")
	body := readFunc(func(b []byte) (int, error) {
		cancel()
		return copy(b, `["sample"]`), io.EOF
	})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/kick", body))
	require.Equal(t, http.StatusRequestTimeout, w.Code)
	require.True(t, s.LogTraffic("sample", 0, 0))
}
