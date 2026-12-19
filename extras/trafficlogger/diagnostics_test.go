package trafficlogger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/apernet/hysteria/core/v2/server"
)

func TestSnapshotUnsupported(t *testing.T) {
	type custom struct{ TrafficStatsServer }
	for _, s := range []TrafficStatsServer{nil, (*trafficStatsServerImpl)(nil), custom{}} {
		if got, ok := Snapshot(s); ok || got != (Diagnostics{}) {
			t.Error("unexpected counters for unsupported server")
		}
	}
}

func TestSnapshotStreamAnomalies(t *testing.T) {
	s := NewTrafficStatsServer("")
	stream := &testStream{id: 1}
	s.TraceStream(stream, &server.StreamStats{})
	stats := &server.StreamStats{}
	stats.Tx.Store(7)
	s.TraceStream(stream, stats)
	s.TraceStream(stream, nil)
	s.TraceStream(nil, stats)
	s.UntraceStream(nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/dump/streams", nil))
	var dump struct{ Streams []dumpStreamEntry }
	if json.Unmarshal(w.Body.Bytes(), &dump) != nil || len(dump.Streams) != 1 || dump.Streams[0].Tx != 7 {
		t.Fatal("expected last valid registration")
	}
	s.UntraceStream(stream)
	s.UntraceStream(stream)
	want := Diagnostics{InvalidTraces: 2, DuplicateTraces: 1, InvalidUntraces: 1, UnmatchedUntraces: 1}
	if got, ok := Snapshot(s); !ok || got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func readTraffic(t *testing.T, s TrafficStatsServer, path string) trafficStatsEntry {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	var entries map[string]trafficStatsEntry
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &entries) != nil {
		t.Error("could not read traffic")
	}
	return entries["sample"]
}

func TestSnapshotAccounting(t *testing.T) {
	s := NewTrafficStatsServer("")
	for _, online := range []bool{true, true, false, false, false} {
		s.LogOnlineState("sample", online)
	}
	const max = ^uint64(0)
	if !s.LogTraffic("sample", max, max) || !s.LogTraffic("sample", 3, 4) {
		t.Fatal("unexpected rejection")
	}
	want := Diagnostics{UnmatchedOffline: 1, TrafficOverflows: 1}
	got, ok := Snapshot(s)
	if !ok || got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	got.TrafficOverflows++
	if readTraffic(t, s, "/traffic?clear=true") != (trafficStatsEntry{Tx: 2, Rx: 3}) ||
		readTraffic(t, s, "/traffic") != (trafficStatsEntry{}) {
		t.Fatal("overflow or clear semantics changed")
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/kick", strings.NewReader(`["sample"]`)))
	if w.Code != http.StatusOK || s.LogTraffic("sample", max, max) || !s.LogTraffic("sample", 1, 2) {
		t.Fatal("kick was not consumed exactly once")
	}
	if readTraffic(t, s, "/traffic") != (trafficStatsEntry{Tx: 1, Rx: 2}) {
		t.Error("kicked bytes counted")
	}
	if after, ok := Snapshot(s); !ok || after != want {
		t.Error("counters changed after snapshot, clear or kick")
	}
	s.LogTraffic("sample", max, 0)
	s.LogTraffic("sample", 0, max)
	if after, _ := Snapshot(s); after.TrafficOverflows != 3 {
		t.Error("single-direction overflows missed")
	}
	if fresh, ok := Snapshot(NewTrafficStatsServer("")); !ok || fresh != (Diagnostics{}) {
		t.Error("counters shared across servers")
	}
}

func TestSnapshotConcurrent(t *testing.T) {
	s := NewTrafficStatsServer("")
	var wg sync.WaitGroup
	const n = 32
	cleared := make(chan trafficStatsEntry, n)
	for i := range n {
		wg.Go(func() {
			stream := &testStream{}
			stats := &server.StreamStats{}
			s.TraceStream(stream, stats)
			s.LogTraffic("sample", 1, 2)
			s.LogOnlineState("sample", false)
			if i%2 == 0 {
				stats.Rx.Add(1)
				s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/dump/streams", nil))
			}
			s.UntraceStream(stream)
			s.UntraceStream(stream)
			if got, ok := Snapshot(s); !ok || got.UnmatchedOffline < got.UnmatchedUntraces {
				t.Error("inconsistent snapshot")
			}
			cleared <- readTraffic(t, s, "/traffic?clear=true")
		})
	}
	wg.Wait()
	close(cleared)
	var total trafficStatsEntry
	for entry := range cleared {
		total.Tx += entry.Tx
		total.Rx += entry.Rx
	}
	if total != (trafficStatsEntry{Tx: n, Rx: 2 * n}) {
		t.Fatal("traffic lost or counted twice")
	}
	if got, ok := Snapshot(s); !ok || got != (Diagnostics{UnmatchedOffline: n, UnmatchedUntraces: n}) {
		t.Fatalf("got %+v", got)
	}
}
