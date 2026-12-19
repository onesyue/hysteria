package trafficlogger

// TrafficSnapshot counts distinct online users now and bytes for all users
// since the last traffic clear, including users who have gone offline.
type TrafficSnapshot struct {
	ActiveUsers int
	Tx, Rx      uint64
	Overflow    bool // At least one byte counter or sum exceeded MaxUint64.
}

// SnapshotTraffic returns a consistent copy without clearing traffic or
// exposing identities. It returns false for nil or third-party servers.
func SnapshotTraffic(server TrafficStatsServer) (TrafficSnapshot, bool) {
	s, ok := server.(*trafficStatsServerImpl)
	if !ok || s == nil {
		return TrafficSnapshot{}, false
	}
	s.Mutex.RLock()
	defer s.Mutex.RUnlock()

	var total trafficStatsEntry
	for _, entry := range s.StatsMap {
		total.add(entry.Tx, entry.Rx)
		total.overflow = total.overflow || entry.overflow
	}
	return TrafficSnapshot{
		ActiveUsers: len(s.OnlineMap),
		Tx:          total.Tx,
		Rx:          total.Rx,
		Overflow:    total.overflow,
	}, true
}

// UserSnapshot holds a user's current connection count and bytes since clear.
type UserSnapshot struct {
	Connections int
	Tx, Rx      uint64
	Overflow    bool // At least one byte counter exceeded MaxUint64.
}

// LookupUser returns a copy without registering the ID or consuming a kick.
// It returns false for unsupported servers or an ID with neither connections
// nor a traffic record. A zero-byte record is still a record.
func LookupUser(server TrafficStatsServer, id string) (UserSnapshot, bool) {
	s, ok := server.(*trafficStatsServerImpl)
	if !ok || s == nil {
		return UserSnapshot{}, false
	}
	s.Mutex.RLock()
	defer s.Mutex.RUnlock()

	user := UserSnapshot{Connections: s.OnlineMap[id]}
	if entry := s.StatsMap[id]; entry != nil {
		user.Tx, user.Rx, user.Overflow = entry.Tx, entry.Rx, entry.overflow
		return user, true
	}
	return user, user.Connections > 0
}
