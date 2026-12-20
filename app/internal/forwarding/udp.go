package forwarding

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

const (
	udpBufferSize = 4096

	defaultTimeout      = 60 * time.Second
	idleCleanupInterval = 1 * time.Second
)

var atomicTimeBase = time.Now()

// atomicTime stores a time as an offset from atomicTimeBase, so that Set does not allocate.
type atomicTime struct {
	v atomic.Int64
}

func newAtomicTime(t time.Time) *atomicTime {
	a := &atomicTime{}
	a.Set(t)
	return a
}

func (t *atomicTime) Set(new time.Time) {
	t.v.Store(int64(new.Sub(atomicTimeBase)))
}

func (t *atomicTime) Get() time.Time {
	return atomicTimeBase.Add(time.Duration(t.v.Load()))
}

// sessionKey avoids calling String() on a UDP address for every packet.
type sessionKey struct {
	AddrPort netip.AddrPort
	String   string
}

func newSessionKey(addr net.Addr) sessionKey {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		// AddrPort converts Port to uint16, which would alias invalid ports.
		if udpAddr == nil || udpAddr.Port <= 0 || udpAddr.Port > 65535 {
			return sessionKey{}
		}
		if addrPort := udpAddr.AddrPort(); addrPort.IsValid() {
			// Both forms of an IPv4 address must give the same key
			return sessionKey{AddrPort: netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())}
		}
	} else if isNil(addr) {
		return sessionKey{}
	}
	return sessionKey{String: addr.String()}
}

type sessionEntry struct {
	HyConn client.HyUDPConn
	Last   *atomicTime
	addr   net.Addr
}

func (t *udpSessions) receiveLoop(pc net.PacketConn, key sessionKey, e *sessionEntry) error {
	for {
		data, _, err := e.HyConn.Receive()
		if err != nil {
			return err
		}
		// Receive may still deliver buffered data after the session was closed.
		t.mutex.RLock()
		current := t.m[key] == e
		if current {
			e.Last.Set(time.Now())
			t.writing.Add(1)
		}
		t.mutex.RUnlock()
		if !current {
			return net.ErrClosed
		}
		n, err := pc.WriteTo(data, e.addr)
		t.writing.Add(-1)
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
	}
}

type UDPTunnel struct {
	HyClient    client.Client
	Remote      string
	Timeout     time.Duration
	EventLogger UDPEventLogger
}

// Each Serve call owns its sessions, including all cleanup and receive workers.
type udpSessions struct {
	*UDPTunnel
	workers sync.WaitGroup
	writing atomic.Int64
	m       map[sessionKey]*sessionEntry // addr -> HyConn
	mutex   sync.RWMutex
}

type UDPEventLogger interface {
	Connect(addr net.Addr)
	Error(addr net.Addr, err error)
}

func (tunnel *UDPTunnel) Serve(pc net.PacketConn) error {
	if tunnel == nil || isNil(tunnel.HyClient) {
		return errNilClient
	}
	if isNil(pc) {
		return errNilConn
	}
	rule := tunnel.Summary()
	if rule.RemotePort == 0 {
		return errInvalidRemote
	}
	t := udpSessions{UDPTunnel: tunnel, m: make(map[sessionKey]*sessionEntry)}

	stopCh := make(chan struct{})
	t.workers.Go(func() { t.idleCleanupLoop(stopCh, rule.IdleTimeout) })
	defer func() {
		close(stopCh)
		t.cleanup(time.Time{})
		// A read failure (e.g. deadline) need not release a blocked WriteTo.
		if t.writing.Load() > 0 {
			if err := pc.SetWriteDeadline(time.Now()); err == nil {
				defer pc.SetWriteDeadline(time.Time{})
			}
		}
		t.workers.Wait()
	}()

	buf := make([]byte, udpBufferSize)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if n < 0 || n > len(buf) {
			continue
		}
		t.feed(pc, addr, buf[:n])
	}
}

func (t *udpSessions) idleCleanupLoop(stopCh <-chan struct{}, timeout time.Duration) {
	ticker := time.NewTicker(idleCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			t.cleanup(now.Add(-timeout))
		case <-stopCh:
			return
		}
	}
}

// A zero cutoff stops all sessions. Removal under the lock transfers sole
// ownership of Close and the final event, without holding the lock over I/O.
func (t *udpSessions) cleanup(cutoff time.Time) {
	var expired []*sessionEntry
	t.mutex.Lock()
	for key, entry := range t.m {
		if cutoff.IsZero() || entry.Last.Get().Before(cutoff) {
			delete(t.m, key)
			expired = append(expired, entry)
		}
	}
	t.mutex.Unlock()
	for _, entry := range expired {
		t.finish(entry, nil)
	}
}

func (t *udpSessions) fail(key sessionKey, entry *sessionEntry, err error) {
	t.mutex.Lock()
	if t.m[key] != entry {
		// Already detached, possibly replaced by a new session for this peer.
		t.mutex.Unlock()
		return
	}
	delete(t.m, key)
	t.mutex.Unlock()
	t.finish(entry, err)
}

func (t *udpSessions) finish(entry *sessionEntry, err error) {
	_ = entry.HyConn.Close()
	if !isNil(t.EventLogger) {
		t.EventLogger.Error(entry.addr, err)
	}
}

// Serve is the sole producer of new sessions.
func (t *udpSessions) feed(pc net.PacketConn, addr net.Addr, data []byte) {
	key := newSessionKey(addr)
	if !key.AddrPort.IsValid() {
		if _, udp := addr.(*net.UDPAddr); udp || key.String == "" {
			return
		}
	}
	t.mutex.RLock()
	entry := t.m[key]
	if entry != nil {
		entry.Last.Set(time.Now())
	}
	t.mutex.RUnlock()

	if entry == nil {
		if !isNil(t.EventLogger) {
			t.EventLogger.Connect(addr)
		}
		hyConn, err := t.HyClient.UDP()
		if err == nil && isNil(hyConn) {
			err = errNilConn
		}
		if err != nil {
			if !isNil(t.EventLogger) {
				t.EventLogger.Error(addr, err)
			}
			return
		}
		entry = &sessionEntry{
			HyConn: hyConn,
			Last:   newAtomicTime(time.Now()),
			addr:   addr,
		}
		// Publish before Receive can fail, even on the first packet.
		t.mutex.Lock()
		t.m[key] = entry
		t.mutex.Unlock()
		t.workers.Go(func() {
			t.fail(key, entry, t.receiveLoop(pc, key, entry))
		})
	}

	if err := entry.HyConn.Send(data, t.Remote); err != nil {
		t.fail(key, entry, err)
	}
}
