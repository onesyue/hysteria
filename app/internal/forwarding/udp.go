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
	udpQueueSize  = 16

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
	a.v.Store(int64(t.Sub(atomicTimeBase)))
	return a
}

// Send and Receive can refresh the same session concurrently. A delayed
// update must never move the last activity time backwards.
func (t *atomicTime) Set(new time.Time) {
	next := int64(new.Sub(atomicTimeBase))
	for old := t.v.Load(); next > old; old = t.v.Load() {
		if t.v.CompareAndSwap(old, next) {
			return
		}
	}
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
	stats  *sessionCounters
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
	sessionDiagnostics
}

// Each Serve call owns its sessions, including all cleanup and receive workers.
type udpSessions struct {
	*UDPTunnel
	workers sync.WaitGroup
	writing atomic.Int64
	m       map[sessionKey]*sessionEntry // addr -> HyConn
	mutex   sync.RWMutex
	stop    chan struct{}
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
	t := udpSessions{UDPTunnel: tunnel, m: make(map[sessionKey]*sessionEntry), stop: make(chan struct{})}

	// Keep ReadFrom available to observe socket closure during a dial or
	// Send. The ring holds the queue plus one buffer each for the sender
	// and reader. Only a successful handoff advances the ring.
	type packet struct {
		addr net.Addr
		data []byte
	}
	packets := make(chan packet, udpQueueSize)
	t.workers.Go(func() {
		for p := range packets {
			t.feed(pc, p.addr, p.data)
		}
	})
	t.workers.Go(func() { t.idleCleanupLoop(rule.IdleTimeout) })
	defer func() {
		t.cleanup(time.Time{})
		close(packets)
		// A read failure (e.g. deadline) need not release a blocked WriteTo.
		if t.writing.Load() > 0 {
			if err := pc.SetWriteDeadline(time.Now()); err == nil {
				defer pc.SetWriteDeadline(time.Time{})
			}
		}
		t.workers.Wait()
	}()

	var buffers [udpQueueSize + 2][udpBufferSize]byte
	var stalled *time.Timer
	defer func() {
		if stalled != nil {
			stalled.Stop()
		}
	}()
	i := 0
	for {
		buf := buffers[i][:]
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if n < 0 || n > len(buf) {
			continue
		}
		p := packet{addr, buf[:n]}
		select {
		case packets <- p:
		default:
			// Preserve backpressure for bursts, but a stuck client must
			// not prevent the next ReadFrom from observing shutdown.
			if stalled == nil {
				stalled = time.NewTimer(idleCleanupInterval)
			} else {
				stalled.Reset(idleCleanupInterval)
			}
			select {
			case packets <- p:
				stalled.Stop()
			case <-stalled.C:
				if stats := t.counters.Load(); stats != nil {
					stats.mu.Lock()
					stats.s.DroppedPackets++
					stats.mu.Unlock()
				}
				continue
			}
		}
		i = (i + 1) % len(buffers)
	}
}

func (t *udpSessions) idleCleanupLoop(timeout time.Duration) {
	interval := idleCleanupInterval
	if timeout > 0 && timeout < interval {
		interval = max(timeout, 10*time.Millisecond)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			t.cleanup(now.Add(-timeout))
		case <-t.stop:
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
		if cutoff.IsZero() || !entry.Last.Get().After(cutoff) {
			delete(t.m, key)
			expired = append(expired, entry)
		}
	}
	end := idleTimeout
	if cutoff.IsZero() && t.m != nil {
		// Retire the map before waking the dialer. Neither a late result nor
		// a packet already queued behind it may start another session.
		t.m = nil
		close(t.stop)
		end = shutdown
	}
	t.mutex.Unlock()
	for _, entry := range expired {
		t.finish(entry, nil, end)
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
	t.finish(entry, err, relayError)
}

func (t *udpSessions) finish(entry *sessionEntry, err error, end sessionEnd) {
	_ = entry.HyConn.Close()
	entry.stats.finish(end)
	if !isNil(t.EventLogger) {
		t.EventLogger.Error(entry.addr, err)
	}
}

// A single sender owns all dials and calls to Send.
func (t *udpSessions) feed(pc net.PacketConn, addr net.Addr, data []byte) {
	key := newSessionKey(addr)
	if !key.AddrPort.IsValid() {
		if _, udp := addr.(*net.UDPAddr); udp || key.String == "" {
			return
		}
	}
	t.mutex.RLock()
	if t.m == nil {
		t.mutex.RUnlock()
		return
	}
	entry := t.m[key]
	if entry != nil {
		entry.Last.Set(time.Now())
	}
	t.mutex.RUnlock()

	if entry == nil {
		stats := t.start()
		if !isNil(t.EventLogger) {
			t.EventLogger.Connect(addr)
		}
		hyConn, err, stopped := dial(t.stop, t.HyClient.UDP)
		if err != nil || stopped {
			if stopped {
				stats.finish(shutdown)
			} else {
				stats.finish(dialError)
			}
			if !isNil(t.EventLogger) {
				t.EventLogger.Error(addr, err)
			}
			return
		}
		entry = &sessionEntry{
			HyConn: hyConn,
			Last:   newAtomicTime(time.Now()),
			addr:   addr,
			stats:  stats,
		}
		// Publish before Receive can fail, even on the first packet.
		t.mutex.Lock()
		if t.m == nil {
			t.mutex.Unlock()
			t.finish(entry, nil, shutdown)
			return
		}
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
