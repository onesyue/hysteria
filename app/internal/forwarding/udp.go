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
		if addrPort := udpAddr.AddrPort(); addrPort.IsValid() {
			// Both forms of an IPv4 address must give the same key
			return sessionKey{AddrPort: netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())}
		}
	}
	return sessionKey{String: addr.String()}
}

type sessionEntry struct {
	HyConn client.HyUDPConn
	Last   *atomicTime
	addr   net.Addr
}

func (t *UDPTunnel) receiveLoop(pc net.PacketConn, key sessionKey, e *sessionEntry) error {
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
		}
		t.mutex.RUnlock()
		if !current {
			return net.ErrClosed
		}
		n, err := pc.WriteTo(data, e.addr)
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		t.received.Add(uint64(n))
	}
}

type UDPTunnel struct {
	HyClient    client.Client
	Remote      string
	Timeout     time.Duration
	EventLogger UDPEventLogger

	counters
	workers sync.WaitGroup
	m       map[sessionKey]*sessionEntry // addr -> HyConn
	mutex   sync.RWMutex
}

type UDPEventLogger interface {
	Connect(addr net.Addr)
	Error(addr net.Addr, err error)
}

func (t *UDPTunnel) Serve(pc net.PacketConn) error {
	t.m = make(map[sessionKey]*sessionEntry)

	stopCh := make(chan struct{})
	t.workers.Go(func() { t.idleCleanupLoop(stopCh) })
	defer func() {
		close(stopCh)
		t.cleanup(time.Time{})
		// A read failure (e.g. deadline) need not release a blocked WriteTo.
		if err := pc.SetWriteDeadline(time.Now()); err == nil {
			defer pc.SetWriteDeadline(time.Time{})
		}
		t.workers.Wait()
	}()

	// One extra byte distinguishes an oversized datagram from an exact fit.
	buf := make([]byte, udpBufferSize+1)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if n > udpBufferSize {
			t.failures.Add(1)
			continue
		}
		t.feed(pc, addr, buf[:n])
	}
}

func (t *UDPTunnel) idleCleanupLoop(stopCh <-chan struct{}) {
	timeout := t.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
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
func (t *UDPTunnel) cleanup(cutoff time.Time) {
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

func (t *UDPTunnel) fail(key sessionKey, entry *sessionEntry, err error) {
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

func (t *UDPTunnel) finish(entry *sessionEntry, err error) {
	t.active.Add(-1)
	if err != nil {
		t.failures.Add(1)
	}
	_ = entry.HyConn.Close()
	if t.EventLogger != nil {
		t.EventLogger.Error(entry.addr, err)
	}
}

// Serve is the sole producer of new sessions.
func (t *UDPTunnel) feed(pc net.PacketConn, addr net.Addr, data []byte) {
	key := newSessionKey(addr)
	t.mutex.RLock()
	entry := t.m[key]
	if entry != nil {
		entry.Last.Set(time.Now())
	}
	t.mutex.RUnlock()

	if entry == nil {
		if t.EventLogger != nil {
			t.EventLogger.Connect(addr)
		}
		hyConn, err := t.HyClient.UDP()
		if err != nil {
			t.failures.Add(1)
			if t.EventLogger != nil {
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
		t.active.Add(1)
		t.mutex.Unlock()
		t.workers.Go(func() {
			t.fail(key, entry, t.receiveLoop(pc, key, entry))
		})
	}

	if err := entry.HyConn.Send(data, t.Remote); err != nil {
		t.fail(key, entry, err)
		return
	}
	t.sent.Add(uint64(len(data)))
}
