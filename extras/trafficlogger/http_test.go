package trafficlogger

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/apernet/hysteria/core/v2/server"
)

func TestTrafficSnapshot(t *testing.T) {
	s := NewTrafficStatsServer("")
	view := s.(TrafficSnapshotter)
	if view.Snapshot() != (TrafficSnapshot{}) {
		t.Fatal("nonempty initial snapshot")
	}
	s.TraceStream(nil, &server.StreamStats{})
	var missing *struct{ server.HyStream }
	s.TraceStream(missing, &server.StreamStats{})
	unhashable := struct {
		server.HyStream
		data []byte
	}{}
	s.TraceStream(unhashable, &server.StreamStats{})
	s.UntraceStream(unhashable)
	stream := &struct{ server.HyStream }{}
	s.TraceStream(stream, nil)
	if view.Snapshot().Streams != 0 {
		t.Fatal("invalid stream tracked")
	}
	s.TraceStream(stream, &server.StreamStats{})
	s.LogTraffic("a", 1, 2)
	s.LogTraffic("b", 3, 4)
	s.LogOnlineState("a", true)
	s.LogOnlineState("a", true)
	s.LogOnlineState("b", false)
	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/kick", strings.NewReader(`["a","a"]`)))
	before := view.Snapshot()
	want := TrafficSnapshot{TrafficUsers: 2, OnlineUsers: 1, OnlineConnections: 2, Streams: 1, PendingKicks: 1, Tx: 4, Rx: 6}
	if before != want || view.Snapshot() != want {
		t.Fatal("snapshot changed counters")
	}
	if s.LogTraffic("a", 5, 6) || !s.LogTraffic("a", 1, 1) {
		t.Fatal("kick was not consumed exactly once")
	}
	s.UntraceStream(stream)
	s.LogOnlineState("a", false)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/traffic?clear=true", nil))
	if w.Body.String() != `{"a":{"tx":2,"rx":3},"b":{"tx":3,"rx":4}}` || before != want {
		t.Fatal("traffic or previous snapshot changed unexpectedly")
	}
	if view.Snapshot() != (TrafficSnapshot{OnlineUsers: 1, OnlineConnections: 1}) {
		t.Fatal("clear affected live gauges")
	}
}

func TestTrafficSnapshotConcurrent(t *testing.T) {
	s := NewTrafficStatsServer("")
	view := s.(TrafficSnapshotter)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				s.LogTraffic("a", 1, 2)
				if v := view.Snapshot(); v.Rx != 2*v.Tx {
					t.Error("inconsistent totals")
					return
				}
			}
		})
	}
	wg.Wait()
	if v := view.Snapshot(); v.Tx != 400 || v.Rx != 800 {
		t.Fatal("lost traffic")
	}
}

type checkingWriter struct {
	*httptest.ResponseRecorder
	check func()
}

func (w checkingWriter) Write(b []byte) (int, error) {
	w.check()
	return w.ResponseRecorder.Write(b)
}

func TestOnlineReleasesLockBeforeWrite(t *testing.T) {
	s := NewTrafficStatsServer("").(*trafficStatsServerImpl)
	s.LogOnlineState("a", true)
	w := checkingWriter{httptest.NewRecorder(), func() {
		if !s.Mutex.TryLock() {
			t.Fatal("response writer blocks traffic updates")
		}
		s.Mutex.Unlock()
	}}
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/online", nil))
	if w.Body.String() != `{"a":1}` {
		t.Fatal("unexpected online response")
	}
}
