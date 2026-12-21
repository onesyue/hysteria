package trafficlogger

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/quic-go"
)

func getStats(t *testing.T, s TrafficStatsServer, path string, dst any) {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if err := json.Unmarshal(w.Body.Bytes(), dst); err != nil || w.Code != http.StatusOK {
		t.Errorf("%s: status %d, body %q, decode: %v", path, w.Code, w.Body, err)
	}
}

func TestConcurrentTrafficReadAndClear(t *testing.T) {
	const writers, rounds = 8, 100
	s := NewTrafficStatsServer("")
	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/kick", strings.NewReader(`["sample"]`)))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range writers {
		wg.Go(func() {
			<-start
			s.LogOnlineState("sample", true)
			for range rounds {
				s.LogTraffic("sample", 1, 3)
			}
			s.LogOnlineState("sample", false)
		})
	}
	// Each increment belongs to exactly one clear, including the final drain.
	var cleared [2]uint64
	for i := range cleared {
		wg.Go(func() {
			<-start
			for range rounds {
				var stats map[string]trafficStatsEntry
				getStats(t, s, "/traffic?clear=true", &stats)
				entry := stats["sample"]
				if entry.Rx != 3*entry.Tx {
					t.Errorf("partial clear: %+v", entry)
				}
				cleared[i] += entry.Tx
			}
		})
	}
	close(start)
	for range rounds {
		var stats map[string]trafficStatsEntry
		getStats(t, s, "/traffic", &stats)
		assert.Equal(t, stats["sample"].Tx*3, stats["sample"].Rx)
		var online map[string]int
		getStats(t, s, "/online", &online)
		if n, ok := online["sample"]; ok {
			assert.Positive(t, n)
			assert.LessOrEqual(t, n, writers)
		}
	}
	wg.Wait()
	var tail map[string]trafficStatsEntry
	getStats(t, s, "/traffic?clear=true", &tail)
	require.Equal(t, 3*tail["sample"].Tx, tail["sample"].Rx)
	require.Equal(t, uint64(writers*rounds-1), cleared[0]+cleared[1]+tail["sample"].Tx)
	var online map[string]int
	getStats(t, s, "/online", &online)
	require.Empty(t, online)
}

func TestTrafficCountersSaturateIndependently(t *testing.T) {
	s := NewTrafficStatsServer("")
	s.LogTraffic("sample", math.MaxUint64-1, 1)
	s.LogTraffic("sample", 2, 3)
	var stats map[string]trafficStatsEntry
	getStats(t, s, "/traffic", &stats)
	require.Equal(t, trafficStatsEntry{Tx: math.MaxUint64, Rx: 4}, stats["sample"])
	s.LogTraffic("sample", 1, math.MaxUint64)
	getStats(t, s, "/traffic?clear=1", &stats)
	require.Equal(t, trafficStatsEntry{Tx: math.MaxUint64, Rx: math.MaxUint64}, stats["sample"])
	s.LogTraffic("sample", 1, 2)
	getStats(t, s, "/traffic", &stats)
	require.Equal(t, trafficStatsEntry{Tx: 1, Rx: 2}, stats["sample"])
}

func TestTrafficClearWhileClientCloses(t *testing.T) {
	s := NewTrafficStatsServer("")
	s.LogTraffic("sample", 3, 5)
	w := probeWriter{httptest.NewRecorder(), func() error {
		// A new interval has started by the time the old response is written.
		s.LogTraffic("sample", 7, 11)
		return net.ErrClosed
	}}
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/traffic?clear=true", nil))
	var stats map[string]trafficStatsEntry
	getStats(t, s, "/traffic?clear=true", &stats)
	require.Equal(t, trafficStatsEntry{Tx: 7, Rx: 11}, stats["sample"])
}

type checkingStream struct {
	server.HyStream
	check func()
}

func (s *checkingStream) StreamID() quic.StreamID {
	s.check()
	return 7
}

func TestStreamIDOutsideStatsLock(t *testing.T) {
	s := NewTrafficStatsServer("").(*trafficStatsServerImpl)
	stream := &checkingStream{check: func() {
		if !s.Mutex.TryLock() {
			t.Error("StreamID called with stats locked")
			return
		}
		s.Mutex.Unlock()
	}}
	s.TraceStream(stream, &server.StreamStats{AuthID: "sample"})
	var dump struct{ Streams []dumpStreamEntry }
	getStats(t, s, "/dump/streams", &dump)
	require.Len(t, dump.Streams, 1)
	require.Equal(t, uint64(7), dump.Streams[0].Stream)
}

func TestUntraceDuringStreamID(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace bool
	}{
		{"removed", false},
		{"replaced", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTrafficStatsServer("")
			entered, resume := make(chan struct{}), make(chan struct{})
			stream := &checkingStream{check: func() {
				select {
				case <-entered:
					return // A replacement can finish before the first registration.
				default:
					close(entered)
					<-resume
				}
			}}
			var wg sync.WaitGroup
			wg.Go(func() { s.TraceStream(stream, &server.StreamStats{AuthID: "old"}) })
			<-entered
			var pending struct{ Streams []dumpStreamEntry }
			getStats(t, s, "/dump/streams", &pending)
			s.UntraceStream(stream)
			if tc.replace {
				s.TraceStream(stream, &server.StreamStats{AuthID: "new"})
			}
			close(resume)
			wg.Wait()

			require.Equal(t, []dumpStreamEntry{}, pending.Streams)
			var dump struct{ Streams []dumpStreamEntry }
			getStats(t, s, "/dump/streams", &dump)
			if tc.replace {
				require.Len(t, dump.Streams, 1)
				require.Equal(t, "new", dump.Streams[0].Auth)
			} else {
				require.Equal(t, []dumpStreamEntry{}, dump.Streams)
			}
		})
	}
}

func TestInvalidStreams(t *testing.T) {
	type unhashable struct {
		syntheticStream
		_ []byte
	}
	s := NewTrafficStatsServer("")
	for _, stream := range []server.HyStream{nil, (*checkingStream)(nil), unhashable{}} {
		s.TraceStream(stream, &server.StreamStats{})
		s.UntraceStream(stream)
		s.TraceStream(stream, &server.StreamStats{})
	}
	s.TraceStream(syntheticStream{}, nil)
	var dump struct{ Streams []dumpStreamEntry }
	getStats(t, s, "/dump/streams", &dump)
	require.Empty(t, dump.Streams)
}

func TestConcurrentStreamDump(t *testing.T) {
	s := NewTrafficStatsServer("")
	stats := &server.StreamStats{AuthID: "sample"}
	stream := syntheticStream{}
	s.TraceStream(stream, stats)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			stats.Tx.Add(1)
			stats.ReqAddr.Store("example.test")
			s.UntraceStream(stream)
			s.TraceStream(stream, stats)
		}
	})
	for range 50 {
		var dump struct{ Streams []dumpStreamEntry }
		getStats(t, s, "/dump/streams", &dump)
		assert.LessOrEqual(t, len(dump.Streams), 1)
	}
	wg.Wait()
	var dump struct{ Streams []dumpStreamEntry }
	getStats(t, s, "/dump/streams", &dump)
	require.Len(t, dump.Streams, 1)
	require.Equal(t, uint64(100), dump.Streams[0].Tx)
	require.Equal(t, "example.test", dump.Streams[0].ReqAddr)
}
