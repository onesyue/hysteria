// Package pprofdiag validates and manages a debug listener. Only the app's
// pprof build registers the profiling handlers on the default HTTP mux.
package pprofdiag

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

// CheckListenAddr returns the bind address and any exposure warning without
// DNS or socket I/O. Pin localhost to loopback and preserve wildcard binds.
// Port zero requests an ephemeral port.
func CheckListenAddr(addr string) (bind, warning string, err error) {
	for _, c := range addr {
		if c < '!' || c > '~' {
			return "", "", fmt.Errorf("invalid pprof listen address %q", addr)
		}
	}
	bind = addr
	if host, port, ok := strings.Cut(addr, ":"); ok && strings.EqualFold(host, "localhost") {
		bind = "127.0.0.1:" + port
	}
	literal := bind
	if strings.HasPrefix(bind, ":") {
		literal = "0.0.0.0" + bind
	}
	ap, err := netip.ParseAddrPort(literal)
	if err != nil {
		return "", "", fmt.Errorf("invalid pprof listen address %q: %w", addr, err)
	}
	if !ap.Addr().IsLoopback() {
		warning = fmt.Sprintf("pprof on %s may be accessible outside loopback", addr)
	}
	return bind, warning, nil
}

var ErrAlreadyRunning = errors.New("pprof server already running")

// Server owns one listener at a time. Its zero value is ready to use.
type Server struct {
	mu     sync.Mutex
	server *http.Server
	done   chan struct{}
}

// Start binds synchronously so a failed start can be retried immediately.
func (s *Server) Start(addr string) (net.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server != nil {
		return nil, ErrAlreadyRunning
	}
	bind, warning, err := CheckListenAddr(addr)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		return nil, err
	}
	if warning != "" {
		log.Printf("WARNING: %s", warning)
	}
	srv := &http.Server{}
	done := make(chan struct{})
	s.server, s.done = srv, done
	go func() {
		defer close(done)
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("pprof: %v", err)
		}
	}()
	return ln.Addr(), nil
}

// Stop is idempotent. Wait for Serve to release the listener even if Close
// ran before Serve had a chance to register it.
func (s *Server) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server == nil {
		return nil
	}
	err := s.server.Close()
	<-s.done
	s.server, s.done = nil, nil
	return err
}
