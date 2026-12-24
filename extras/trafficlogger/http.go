package trafficlogger

import (
	"bufio"
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

const (
	indexHTML = `<!DOCTYPE html><html lang="en"><head> <meta charset="UTF-8"> <meta name="viewport" content="width=device-width, initial-scale=1.0"> <title>Hysteria Traffic Stats API Server</title> <style>body{font-family: Arial, sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; padding: 0; background-color: #f4f4f4;}.container{padding: 20px; background-color: #fff; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1); border-radius: 5px;}</style></head><body> <div class="container"> <p>This is a Hysteria Traffic Stats API server.</p><p>Check the documentation for usage.</p></div></body></html>`
)

// TrafficStatsServer implements both server.TrafficLogger and http.Handler
// to provide a simple HTTP API to get the traffic stats per user.
type TrafficStatsServer interface {
	server.TrafficLogger
	http.Handler
}

// NewTrafficStatsServer returns a traffic logger and HTTP handler. Callers can
// wrap the handler with http.MaxBytesHandler to limit the entire /kick body.
func NewTrafficStatsServer(secret string) TrafficStatsServer {
	return &trafficStatsServerImpl{
		StatsMap:  make(map[string]trafficStatsEntry),
		KickMap:   make(map[string]struct{}),
		OnlineMap: make(map[string]int),
		StreamMap: make(map[server.HyStream]*tracedStream),
		secret:    secret,
	}
}

type trafficStatsServerImpl struct {
	Mutex     sync.RWMutex
	StatsMap  map[string]trafficStatsEntry
	OnlineMap map[string]int
	StreamMap map[server.HyStream]*tracedStream
	KickMap   map[string]struct{}
	secret    string
}

// Formatting a handler must neither reveal credentials nor traverse live maps.
func (*trafficStatsServerImpl) String() string     { return "TrafficStatsServer" }
func (s *trafficStatsServerImpl) GoString() string { return s.String() }

type trafficStatsEntry struct {
	Tx uint64 `json:"tx"`
	Rx uint64 `json:"rx"`
}

func addBytes(total, delta uint64) uint64 {
	if delta > math.MaxUint64-total {
		return math.MaxUint64
	}
	return total + delta
}

func (s *trafficStatsServerImpl) LogTraffic(id string, tx, rx uint64) bool {
	// A typed nil logger is disabled and must not disconnect the client.
	if s == nil {
		return true
	}
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	if _, ok := s.KickMap[id]; ok {
		delete(s.KickMap, id)
		return false
	}

	entry := s.StatsMap[id]
	entry.Tx = addBytes(entry.Tx, tx)
	entry.Rx = addBytes(entry.Rx, rx)
	s.StatsMap[id] = entry

	return true
}

// LogOnlineState updates the online state to the online map.
func (s *trafficStatsServerImpl) LogOnlineState(id string, online bool) {
	if s == nil {
		return
	}
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	if online {
		if n := s.OnlineMap[id]; n < math.MaxInt {
			s.OnlineMap[id] = n + 1
		}
	} else if s.OnlineMap[id] > 1 {
		s.OnlineMap[id]--
	} else {
		delete(s.OnlineMap, id)
	}
}

type tracedStream struct {
	id          uint64
	authID      string
	connID      uint32
	initialTime time.Time
	stats       *server.StreamStats
}

func validStreamKey(stream server.HyStream) bool {
	v := reflect.ValueOf(stream)
	return v.IsValid() && v.Comparable() && (v.Kind() != reflect.Pointer || !v.IsNil())
}

func (s *trafficStatsServerImpl) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	if s == nil || stats == nil || !validStreamKey(stream) {
		return
	}
	// Reserve this registration before calling the stream outside the lock.
	// UntraceStream or a later TraceStream can detach it during StreamID.
	entry := &tracedStream{}
	s.Mutex.Lock()
	s.StreamMap[stream] = entry
	s.Mutex.Unlock()

	id := uint64(stream.StreamID())
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	current, ok := s.StreamMap[stream]
	if !ok || current != entry {
		return
	}
	// Non-atomic metadata is frozen at registration. Counters stay live.
	entry.id = id
	entry.authID = stats.AuthID
	entry.connID = stats.ConnID
	entry.initialTime = stats.InitialTime
	entry.stats = stats
}

func (s *trafficStatsServerImpl) UntraceStream(stream server.HyStream) {
	if s == nil || !validStreamKey(stream) {
		return
	}
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	delete(s.StreamMap, stream)
}

func (s *trafficStatsServerImpl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	auth := r.Header.Values("Authorization")
	if s.secret != "" && (len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte(s.secret)) != 1) {
		counts.unauthorized.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var method string
	switch r.URL.Path {
	case "/", "/traffic", "/online", "/dump/streams":
		method = http.MethodGet
	case "/kick":
		method = http.MethodPost
	default:
		counts.notFound.Add(1)
		http.NotFound(w, r)
		return
	}
	if r.Method != method {
		counts.methodNotAllowed.Add(1)
		w.Header().Set("Allow", method)
		http.Error(w, "请求方法不支持", http.StatusMethodNotAllowed)
		return
	}
	clearStats, ok := parseStatsQuery(r.URL)
	if !ok {
		counts.invalidQueries.Add(1)
		http.Error(w, "查询参数无效", http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/":
		writeResponse(w, []byte(indexHTML))
	case "/traffic":
		s.getTraffic(w, r, clearStats)
	case "/kick":
		s.kick(w, r)
	case "/online":
		s.getOnline(w, r)
	case "/dump/streams":
		s.getDumpStreams(w, r)
	}
}

// Only /traffic accepts a query. Never act on a partially decoded clear.
func parseStatsQuery(u *url.URL) (clearStats, valid bool) {
	if u.RawQuery == "" {
		return false, !u.ForceQuery
	}
	if u.Path != "/traffic" || strings.Contains(u.RawQuery, "&") {
		return false, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["clear"]) != 1 {
		return false, false
	}
	clearStats, err = strconv.ParseBool(q.Get("clear"))
	return clearStats, err == nil
}

// snapshotTraffic gives the caller exclusive ownership of the returned counters.
// On clear, every accepted update belongs to exactly one side of the map swap.
func (s *trafficStatsServerImpl) snapshotTraffic(ctx context.Context, clear bool) (map[string]trafficStatsEntry, error) {
	if !clear {
		s.Mutex.RLock()
		defer s.Mutex.RUnlock()
		return maps.Clone(s.StatsMap), nil
	}
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stats := s.StatsMap
	s.StatsMap = make(map[string]trafficStatsEntry)
	return stats, nil
}

func (s *trafficStatsServerImpl) getTraffic(w http.ResponseWriter, r *http.Request, clearStats bool) {
	stats, err := s.snapshotTraffic(r.Context(), clearStats)
	if err != nil {
		recordError(err, &counts.canceled)
		w.WriteHeader(http.StatusRequestTimeout)
		return
	}
	// Marshal sorts the user IDs outside the stats lock.
	jb, err := json.Marshal(stats)
	if err != nil {
		http.Error(w, "服务器内部错误", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeResponse(w, jb)
}

func (s *trafficStatsServerImpl) getOnline(w http.ResponseWriter, r *http.Request) {
	s.Mutex.RLock()
	online := maps.Clone(s.OnlineMap)
	s.Mutex.RUnlock()
	jb, err := json.Marshal(online)
	if err != nil {
		http.Error(w, "服务器内部错误", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeResponse(w, jb)
}

type dumpStreamEntry struct {
	State string `json:"state"`

	Auth       string `json:"auth"`
	Connection uint32 `json:"connection"`
	Stream     uint64 `json:"stream"`

	ReqAddr       string `json:"req_addr"`
	HookedReqAddr string `json:"hooked_req_addr"`

	Tx uint64 `json:"tx"`
	Rx uint64 `json:"rx"`

	InitialAt    string `json:"initial_at"`
	LastActiveAt string `json:"last_active_at"`

	// for text/plain output
	initialTime    time.Time
	lastActiveTime time.Time
}

func (stream *tracedStream) snapshot() (dumpStreamEntry, bool) {
	if stream == nil || stream.stats == nil {
		return dumpStreamEntry{}, false // StreamID is still pending.
	}
	s := stream.stats
	return dumpStreamEntry{
		State:          s.State.Load().String(),
		Auth:           stream.authID,
		Connection:     stream.connID,
		Stream:         stream.id,
		ReqAddr:        s.ReqAddr.Load(),
		HookedReqAddr:  s.HookedReqAddr.Load(),
		Tx:             s.Tx.Load(),
		Rx:             s.Rx.Load(),
		initialTime:    stream.initialTime,
		lastActiveTime: s.LastActiveTime.Load(),
	}, true
}

func formatDumpStreamLine(state, auth, connection, stream, reqAddr, hookedReqAddr, tx, rx, lifetime, lastActive string) string {
	return fmt.Sprintf("%-8s %-12s %12s %8s %12s %12s %12s %12s %-16s %s", state, auth, connection, stream, tx, rx, lifetime, lastActive, reqAddr, hookedReqAddr)
}

func (e *dumpStreamEntry) String() string {
	stateText := strings.ToUpper(e.State)
	connectionText := fmt.Sprintf("%08X", e.Connection)
	streamText := strconv.FormatUint(e.Stream, 10)
	reqAddrText := e.ReqAddr
	if reqAddrText == "" {
		reqAddrText = "-"
	}
	hookedReqAddrText := e.HookedReqAddr
	if hookedReqAddrText == "" {
		hookedReqAddrText = "-"
	}
	txText := strconv.FormatUint(e.Tx, 10)
	rxText := strconv.FormatUint(e.Rx, 10)
	lifetime := time.Since(e.initialTime)
	if lifetime < 10*time.Minute {
		lifetime = lifetime.Round(time.Millisecond)
	} else {
		lifetime = lifetime.Round(time.Second)
	}
	lastActive := time.Since(e.lastActiveTime)
	if lastActive < 10*time.Minute {
		lastActive = lastActive.Round(time.Millisecond)
	} else {
		lastActive = lastActive.Round(time.Second)
	}

	return formatDumpStreamLine(stateText, e.Auth, connectionText, streamText, reqAddrText, hookedReqAddrText, txText, rxText, lifetime.String(), lastActive.String())
}

// Compare wall times without monotonic readings. RFC3339 preserves the offset
// even when two timestamps represent the same instant.
func compareStreamTime(a, b time.Time) int {
	if order := a.UTC().Compare(b.UTC()); order != 0 {
		return order
	}
	_, aOffset := a.Zone()
	_, bOffset := b.Zone()
	return cmp.Compare(aOffset, bOffset)
}

func (s *trafficStatsServerImpl) snapshotStreams() []dumpStreamEntry {
	s.Mutex.RLock()
	entries := make([]dumpStreamEntry, 0, len(s.StreamMap))
	for _, stream := range s.StreamMap {
		entry, ok := stream.snapshot()
		if !ok {
			continue
		}
		entries = append(entries, entry)
	}
	s.Mutex.RUnlock()

	slices.SortFunc(entries, func(lhs, rhs dumpStreamEntry) int {
		if ret := cmp.Compare(lhs.Auth, rhs.Auth); ret != 0 {
			return ret
		}
		if ret := cmp.Compare(lhs.Connection, rhs.Connection); ret != 0 {
			return ret
		}
		if ret := cmp.Compare(lhs.Stream, rhs.Stream); ret != 0 {
			return ret
		}
		// Distinct connections may reuse both the connection and stream IDs.
		return cmp.Or(
			compareStreamTime(lhs.initialTime, rhs.initialTime),
			cmp.Compare(lhs.ReqAddr, rhs.ReqAddr),
			cmp.Compare(lhs.HookedReqAddr, rhs.HookedReqAddr),
			cmp.Compare(lhs.State, rhs.State),
			cmp.Compare(lhs.Tx, rhs.Tx),
			cmp.Compare(lhs.Rx, rhs.Rx),
			compareStreamTime(lhs.lastActiveTime, rhs.lastActiveTime),
		)
	})
	return entries
}

func (s *trafficStatsServerImpl) getDumpStreams(w http.ResponseWriter, r *http.Request) {
	entries := s.snapshotStreams()
	accept := r.Header.Get("Accept")

	if strings.Contains(accept, "text/plain") {
		// Generate netstat-like output for humans
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")

		// Print table header
		if _, err := fmt.Fprintln(w, formatDumpStreamLine("State", "Auth", "Connection", "Stream", "Req-Addr", "Hooked-Req-Addr", "TX-Bytes", "RX-Bytes", "Lifetime", "Last-Active")); err != nil {
			recordError(err, &counts.writeErrors)
			return
		}
		for _, entry := range entries {
			if _, err := fmt.Fprintln(w, entry.String()); err != nil {
				recordError(err, &counts.writeErrors)
				return
			}
		}
		return
	}

	// Response with json by default
	for i := range entries {
		e := &entries[i]
		e.InitialAt = e.initialTime.Format(time.RFC3339Nano)
		e.LastActiveAt = e.lastActiveTime.Format(time.RFC3339Nano)
	}
	wrapper := struct {
		Streams []dumpStreamEntry `json:"streams"`
	}{entries}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(&wrapper); err != nil {
		recordError(err, &counts.writeErrors)
	}
}

// Preserve a read error returned alongside the closing bracket. Decode can
// succeed on those bytes even though the request body was cut short.
type kickReader struct {
	io.Reader
	err error
}

func (b *kickReader) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.Reader.Read(p)
	b.err = err
	return n, err
}

func decodeKick(body io.Reader) ([]string, error) {
	b := &kickReader{Reader: body}
	dec := json.NewDecoder(b)
	var ids []string
	if err := dec.Decode(&ids); err != nil {
		return nil, err
	}
	if ids == nil || slices.Contains(ids, "") {
		return nil, errors.New("用户列表无效")
	}
	// Reject a second value at its first byte, without buffering it.
	tail := bufio.NewReader(io.MultiReader(dec.Buffered(), b))
	for {
		c, err := tail.ReadByte()
		if err == io.EOF {
			return ids, nil
		}
		if err != nil {
			return nil, err
		}
		switch c {
		case ' ', '\t', '\r', '\n':
		default:
			return nil, errors.New("请求体只能包含一个 JSON 数组")
		}
	}
}

func (s *trafficStatsServerImpl) kick(w http.ResponseWriter, r *http.Request) {
	if err := r.Context().Err(); err != nil {
		recordError(err, &counts.canceled)
		w.WriteHeader(http.StatusRequestTimeout)
		return
	}
	ids, err := decodeKick(r.Body)
	if err != nil {
		recordError(err, &counts.invalidBodies)
		http.Error(w, "踢出请求无效", http.StatusBadRequest)
		return
	}
	s.Mutex.Lock()
	if err := r.Context().Err(); err != nil {
		s.Mutex.Unlock()
		recordError(err, &counts.canceled)
		w.WriteHeader(http.StatusRequestTimeout)
		return
	}
	for _, id := range ids {
		s.KickMap[id] = struct{}{}
	}
	s.Mutex.Unlock()
	counts.kicks.Add(1)
	w.WriteHeader(http.StatusOK)
}
