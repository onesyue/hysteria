package trafficlogger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getStats(t *testing.T, s TrafficStatsServer, path string, dst any) {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if err := json.Unmarshal(w.Body.Bytes(), dst); err != nil || w.Code != http.StatusOK {
		t.Errorf("%s: status %d, body %q, decode: %v", path, w.Code, w.Body, err)
	}
}

func TestConcurrentTrafficReadClearAndKick(t *testing.T) {
	const writers, rounds = 8, 100
	var outcomes HTTPStats
	s := NewTrafficStatsServerWithDiagnostics("", &outcomes)
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Go(func() {
		<-start
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/kick", strings.NewReader(`["sample","sample"]`)))
		assert.Equal(t, http.StatusOK, w.Code)
	})
	var rejected [writers]int
	for i := range writers {
		wg.Go(func() {
			<-start
			s.LogOnlineState("sample", true)
			for range rounds {
				if !s.LogTraffic("sample", 1, 3) {
					rejected[i]++
				}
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
		clear(outcomes.Snapshot())
		assert.Equal(t, stats["sample"].Tx*3, stats["sample"].Rx)
		var online map[string]int
		getStats(t, s, "/online", &online)
		if n, ok := online["sample"]; ok {
			assert.Positive(t, n)
			assert.LessOrEqual(t, n, writers)
		}
	}
	wg.Wait()
	// If the kick raced past all writers, this last call must consume it.
	var kicks int
	for _, n := range rejected {
		kicks += n
	}
	if !s.LogTraffic("sample", 1, 3) {
		kicks++
	}
	require.Equal(t, 1, kicks)
	var tail map[string]trafficStatsEntry
	getStats(t, s, "/traffic?clear=true", &tail)
	require.Equal(t, 3*tail["sample"].Tx, tail["sample"].Rx)
	require.Equal(t, uint64(writers*rounds), cleared[0]+cleared[1]+tail["sample"].Tx)
	var online map[string]int
	getStats(t, s, "/online", &online)
	require.Empty(t, online)
	require.Equal(t, map[HTTPResult]uint64{HTTPSuccess: 4*rounds + 3}, outcomes.Snapshot())
}
