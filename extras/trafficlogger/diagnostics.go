package trafficlogger

// Diagnostics counts anomalies over a stats server's lifetime. Each field
// counts calls, not bytes, users or streams. Clearing traffic has no effect.
type Diagnostics struct {
	TrafficOverflows  uint64 // Either or both byte counters wrapped.
	UnmatchedOffline  uint64 // Offline without a corresponding online event.
	InvalidTraces     uint64 // Nil stats or an invalid stream key.
	DuplicateTraces   uint64 // Replaced an existing registration.
	InvalidUntraces   uint64 // Invalid stream key.
	UnmatchedUntraces uint64 // No registration for this stream.
}

// Snapshot returns a copy of the counters for a server from NewTrafficStatsServer.
// It returns false for nil or other implementations of TrafficStatsServer.
func Snapshot(server TrafficStatsServer) (Diagnostics, bool) {
	s, ok := server.(*trafficStatsServerImpl)
	if !ok || s == nil {
		return Diagnostics{}, false
	}
	s.Mutex.RLock()
	defer s.Mutex.RUnlock()
	return s.diagnostics, true
}
