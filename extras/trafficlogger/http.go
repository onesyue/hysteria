package trafficlogger

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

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

// HTTPResult is the terminal outcome of a request. The categories are fixed
// so no credentials, IDs, URLs, request bodies or error text enter the stats.
type HTTPResult string

const (
	HTTPSuccess        HTTPResult = "success"
	HTTPUnauthorized   HTTPResult = "unauthorized"
	HTTPNotFound       HTTPResult = "not_found"
	HTTPInvalidRequest HTTPResult = "invalid_request"
	HTTPInvalidBody    HTTPResult = "invalid_body"
	HTTPOversized      HTTPResult = "oversized"
	HTTPCanceled       HTTPResult = "canceled"
	HTTPTimeout        HTTPResult = "timeout"
	HTTPReadFailed     HTTPResult = "read_failed"
	HTTPWriteFailed    HTTPResult = "write_failed"
	HTTPInternalError  HTTPResult = "internal_error"
)

// HTTPStats counts one outcome per request. Its zero value is ready to use.
type HTTPStats struct {
	mu     sync.Mutex
	totals map[HTTPResult]uint64
}

// Snapshot returns an independent copy, or nil before the first request.
func (stats *HTTPStats) Snapshot() map[HTTPResult]uint64 {
	stats.mu.Lock()
	defer stats.mu.Unlock()
	return maps.Clone(stats.totals)
}

func (stats *HTTPStats) record(result HTTPResult) {
	stats.mu.Lock()
	defer stats.mu.Unlock()
	if stats.totals == nil {
		stats.totals = make(map[HTTPResult]uint64)
	}
	stats.totals[result]++
}

func httpFailure(err error, fallback HTTPResult) HTTPResult {
	var timeout net.Error
	var oversized *http.MaxBytesError
	switch {
	case errors.Is(err, context.Canceled):
		return HTTPCanceled
	case errors.As(err, &timeout) && timeout.Timeout():
		return HTTPTimeout
	case errors.As(err, &oversized):
		return HTTPOversized
	default:
		return fallback
	}
}

// NewTrafficStatsServer returns a traffic logger and HTTP handler. Callers can
// wrap the handler with http.MaxBytesHandler to limit the entire /kick body.
func NewTrafficStatsServer(secret string) TrafficStatsServer {
	return NewTrafficStatsServerWithDiagnostics(secret, nil)
}

// NewTrafficStatsServerWithDiagnostics additionally records HTTP outcomes in
// stats when non-nil. The existing process-wide Snapshot is unaffected.
func NewTrafficStatsServerWithDiagnostics(secret string, stats *HTTPStats) TrafficStatsServer {
	return &trafficStatsServerImpl{
		stats:     stats,
		StatsMap:  make(map[string]trafficStatsEntry),
		KickMap:   make(map[string]struct{}),
		OnlineMap: make(map[string]int),
		StreamMap: make(map[server.HyStream]*server.StreamStats),
		Secret:    secret,
	}
}

type trafficStatsServerImpl struct {
	stats     *HTTPStats
	Mutex     sync.RWMutex
	StatsMap  map[string]trafficStatsEntry
	OnlineMap map[string]int
	StreamMap map[server.HyStream]*server.StreamStats
	KickMap   map[string]struct{}
	Secret    string
}

type trafficStatsEntry struct {
	Tx uint64 `json:"tx"`
	Rx uint64 `json:"rx"`
}

func (s *trafficStatsServerImpl) LogTraffic(id string, tx, rx uint64) (ok bool) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	_, ok = s.KickMap[id]
	if ok {
		delete(s.KickMap, id)
		return false
	}

	entry := s.StatsMap[id]
	entry.Tx += tx
	entry.Rx += rx
	s.StatsMap[id] = entry

	return true
}

// LogOnlineState updates the online state to the online map.
func (s *trafficStatsServerImpl) LogOnlineState(id string, online bool) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	if online {
		s.OnlineMap[id]++
	} else {
		s.OnlineMap[id]--
		if s.OnlineMap[id] <= 0 {
			delete(s.OnlineMap, id)
		}
	}
}

func (s *trafficStatsServerImpl) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	s.StreamMap[stream] = stats
}

func (s *trafficStatsServerImpl) UntraceStream(stream server.HyStream) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	delete(s.StreamMap, stream)
}

// Observe write failures on every route, including error responses. A write
// failure takes precedence over the handler's result.
type observedResponse struct {
	http.ResponseWriter
	failure HTTPResult
}

func (w *observedResponse) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err != nil {
		w.failure = httpFailure(err, HTTPWriteFailed)
	}
	return n, err
}

func (s *trafficStatsServerImpl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.stats == nil {
		s.serveHTTP(w, r)
		return
	}
	response := &observedResponse{ResponseWriter: w}
	result := s.serveHTTP(response, r)
	if response.failure != "" {
		result = response.failure
	}
	s.stats.record(result)
}

func (s *trafficStatsServerImpl) serveHTTP(w http.ResponseWriter, r *http.Request) HTTPResult {
	if r == nil || r.URL == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return HTTPInvalidRequest
	}
	if auth := r.Header.Values("Authorization"); s.Secret != "" && (len(auth) != 1 || auth[0] != s.Secret) {
		counts.unauthorized.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return HTTPUnauthorized
	}
	if r.Method == http.MethodGet && r.URL.Path == "/" {
		writeResponse(w, []byte(indexHTML))
		return HTTPSuccess
	}
	if r.Method == http.MethodGet && r.URL.Path == "/traffic" {
		return s.getTraffic(w, r)
	}
	if r.Method == http.MethodPost && r.URL.Path == "/kick" {
		return s.kick(w, r)
	}
	if r.Method == http.MethodGet && r.URL.Path == "/online" {
		return s.getOnline(w)
	}
	if r.Method == http.MethodGet && r.URL.Path == "/dump/streams" {
		s.getDumpStreams(w, r)
		return HTTPSuccess
	}
	counts.notFound.Add(1)
	http.NotFound(w, r)
	return HTTPNotFound
}

func (s *trafficStatsServerImpl) getTraffic(w http.ResponseWriter, r *http.Request) HTTPResult {
	// Never act on a partial query or an ambiguous clear instruction.
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["clear"]) > 1 {
		http.Error(w, "invalid query", http.StatusBadRequest)
		return HTTPInvalidRequest
	}
	bClear, _ := strconv.ParseBool(query.Get("clear"))
	var stats map[string]trafficStatsEntry
	if bClear {
		s.Mutex.Lock()
		if err := r.Context().Err(); err != nil {
			s.Mutex.Unlock()
			recordError(err, &counts.canceled)
			w.WriteHeader(http.StatusRequestTimeout)
			return httpFailure(err, HTTPCanceled)
		}
		stats = s.StatsMap
		s.StatsMap = make(map[string]trafficStatsEntry)
		s.Mutex.Unlock()
	} else {
		s.Mutex.RLock()
		// Entries are values, so the snapshot shares no counters with writers.
		stats = maps.Clone(s.StatsMap)
		s.Mutex.RUnlock()
	}
	return writeStats(w, stats)
}

func (s *trafficStatsServerImpl) getOnline(w http.ResponseWriter) HTTPResult {
	s.Mutex.RLock()
	online := maps.Clone(s.OnlineMap)
	s.Mutex.RUnlock()
	return writeStats(w, online)
}

func writeStats(w http.ResponseWriter, stats any) HTTPResult {
	jb, err := json.Marshal(stats)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return HTTPInternalError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeResponse(w, jb)
	return HTTPSuccess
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

func (e *dumpStreamEntry) fromStreamStats(stream server.HyStream, s *server.StreamStats) {
	e.State = s.State.Load().String()
	e.Auth = s.AuthID
	e.Connection = s.ConnID
	e.Stream = uint64(stream.StreamID())
	e.ReqAddr = s.ReqAddr.Load()
	e.HookedReqAddr = s.HookedReqAddr.Load()
	e.Tx = s.Tx.Load()
	e.Rx = s.Rx.Load()
	e.initialTime = s.InitialTime
	e.lastActiveTime = s.LastActiveTime.Load()
	e.InitialAt = e.initialTime.Format(time.RFC3339Nano)
	e.LastActiveAt = e.lastActiveTime.Format(time.RFC3339Nano)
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

func (s *trafficStatsServerImpl) getDumpStreams(w http.ResponseWriter, r *http.Request) {
	var entries []dumpStreamEntry

	s.Mutex.RLock()
	entries = make([]dumpStreamEntry, len(s.StreamMap))
	index := 0
	for stream, stats := range s.StreamMap {
		entries[index].fromStreamStats(stream, stats)
		index++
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
		return 0
	})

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

var errInvalidKick = errors.New("expected a JSON array of strings")

// Pointers distinguish null from the valid empty string.
type kickIDs []*string

// The decoder has checked JSON syntax, but would silently replace malformed
// Unicode with U+FFFD. That could disconnect a different user.
func (ids *kickIDs) UnmarshalJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errInvalidKick
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		r := unicodeEscape(data[i:])
		if !utf16.IsSurrogate(r) {
			i++ // Skip the escaped character, including a literal backslash.
			continue
		}
		if utf16.DecodeRune(r, unicodeEscape(data[i+6:])) == utf8.RuneError {
			return errInvalidKick
		}
		i += 11 // Two six-byte escapes.
	}
	if err := json.Unmarshal(data, (*[]*string)(ids)); err != nil {
		return err
	}
	if *ids == nil || slices.Contains(*ids, nil) {
		return errInvalidKick
	}
	return nil
}

func unicodeEscape(data []byte) rune {
	if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
		return 0
	}
	code, _ := strconv.ParseUint(string(data[2:6]), 16, 16)
	return rune(code)
}

func decodeKick(b *kickReader) (kickIDs, error) {
	if b.Reader == nil {
		return nil, errInvalidKick
	}
	dec := json.NewDecoder(b)
	var ids kickIDs
	if err := dec.Decode(&ids); err != nil {
		return nil, err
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
			return nil, errInvalidKick
		}
	}
}

func (s *trafficStatsServerImpl) kick(w http.ResponseWriter, r *http.Request) HTTPResult {
	if err := r.Context().Err(); err != nil {
		recordError(err, &counts.canceled)
		w.WriteHeader(http.StatusRequestTimeout)
		return httpFailure(err, HTTPCanceled)
	}
	body := &kickReader{Reader: r.Body}
	ids, err := decodeKick(body)
	if err != nil {
		result := HTTPInvalidBody
		if body.err != nil && body.err != io.EOF {
			err = body.err
			result = httpFailure(err, HTTPReadFailed)
		}
		recordError(err, &counts.invalidBodies)
		http.Error(w, errInvalidKick.Error(), http.StatusBadRequest)
		return result
	}
	s.Mutex.Lock()
	if err := r.Context().Err(); err != nil {
		s.Mutex.Unlock()
		recordError(err, &counts.canceled)
		w.WriteHeader(http.StatusRequestTimeout)
		return httpFailure(err, HTTPCanceled)
	}
	for _, id := range ids {
		s.KickMap[*id] = struct{}{}
	}
	s.Mutex.Unlock()
	counts.kicks.Add(1)
	w.WriteHeader(http.StatusOK)
	return HTTPSuccess
}
