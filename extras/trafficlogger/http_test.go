package trafficlogger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apernet/quic-go"

	"github.com/apernet/hysteria/core/v2/server"
)

type testStream struct {
	server.HyStream
	id quic.StreamID
}

func (s *testStream) StreamID() quic.StreamID { return s.id }

type unhashableStream struct {
	server.HyStream
	data []byte
}

func TestInvalidStreamRegistration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stream server.HyStream
		stats  *server.StreamStats
	}{
		{"nil stream", nil, &server.StreamStats{}},
		{"typed nil", (*testStream)(nil), &server.StreamStats{}},
		{"unhashable", unhashableStream{}, &server.StreamStats{}},
		{"nil stats", &testStream{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTrafficStatsServer("")
			s.TraceStream(tc.stream, tc.stats)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/dump/streams", nil))
			if w.Code != http.StatusOK || w.Body.String() != "{\"streams\":[]}\n" {
				t.Error("invalid registration reached the dump")
			}
			s.UntraceStream(tc.stream)
		})
	}
}

func TestOnlineResponseOutsideLock(t *testing.T) {
	s := NewTrafficStatsServer("").(*trafficStatsServerImpl)
	s.LogOnlineState("sample", true)
	w := &lockCheckingWriter{httptest.NewRecorder(), s, t}
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/online", nil))
	var counts map[string]int
	if json.Unmarshal(w.Body.Bytes(), &counts) != nil || counts["sample"] != 1 {
		t.Error("missing online count")
	}
}

type lockCheckingWriter struct {
	*httptest.ResponseRecorder
	s *trafficStatsServerImpl
	t *testing.T
}

func (w *lockCheckingWriter) Write(p []byte) (int, error) {
	if w.s.Mutex.TryLock() {
		w.s.Mutex.Unlock()
	} else {
		w.t.Error("writing response with logger lock held")
	}
	return w.ResponseRecorder.Write(p)
}
