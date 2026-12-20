package server

import (
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"

	"github.com/apernet/hysteria/core/v2/internal/frag"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/internal/utils"
)

const (
	idleCleanupInterval = 1 * time.Second
	maxSessionACLCache  = 256
)

type udpIO interface {
	ReceiveMessage() (*protocol.UDPMessage, error)
	SendMessage([]byte, *protocol.UDPMessage) error
	Hook(packets [][]byte, reqAddr *string) (bool, error)
	UDP(reqAddr string) (UDPConn, error)
	CheckUDP(reqAddr string) error
}

type udpEventLogger interface {
	New(sessionID uint32, reqAddr string)
	Close(sessionID uint32, err error)
}

type udpSessionEntry struct {
	ID           uint32
	OverrideAddr string // Ignore the address in the UDP message, always use this if not empty
	OriginalAddr string // The original address in the UDP message
	D            *frag.Defragger
	Last         *utils.AtomicTime
	IO           udpIO

	DialFunc func(addr string) (UDPConn, error)
	ExitFunc func(err error)

	held     []*protocol.UDPMessage // Messages held back until the hook is done with them
	conn     UDPConn
	connLock sync.Mutex
	closed   atomic.Bool // also checked before accounting, outside connLock
	workers  *sync.WaitGroup

	aclCache map[string]error
}

func newUDPSessionEntry(
	id uint32, io udpIO, workers *sync.WaitGroup,
	dialFunc func(string) (UDPConn, error),
	exitFunc func(error),
) (e *udpSessionEntry) {
	e = &udpSessionEntry{
		ID:      id,
		D:       &frag.Defragger{},
		Last:    utils.NewAtomicTime(time.Now()),
		IO:      io,
		workers: workers,

		DialFunc: dialFunc,
		ExitFunc: exitFunc,
	}

	return e
}

// CloseWithErr closes the session and calls ExitFunc with the given error.
// A nil error indicates the session is cleaned up due to timeout.
func (e *udpSessionEntry) CloseWithErr(err error) {
	e.closeBefore(err, time.Time{})
}

// The idle scan is only a snapshot. Serialize the final expiry decision with
// traffic in both directions. A zero cutoff closes unconditionally.
func (e *udpSessionEntry) closeBefore(err error, cutoff time.Time) {
	e.connLock.Lock()
	if e.closed.Load() || (!cutoff.IsZero() && !e.Last.Get().Before(cutoff)) {
		e.connLock.Unlock()
		return
	}
	e.closed.Store(true)
	conn := e.conn
	e.connLock.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	e.ExitFunc(err)
}

func (e *udpSessionEntry) touch() bool {
	e.connLock.Lock()
	defer e.connLock.Unlock()
	if e.closed.Load() {
		return false
	}
	e.Last.Set(time.Now())
	return true
}

// Feed feeds a UDP message to the session.
// If the message itself is a complete message, or it completes a fragmented message,
// the message is written to the session's UDP connection, and the number of bytes
// written is returned. Otherwise, 0 and nil are returned.
// Until the connection is established, messages are held back instead, and are
// written together once the hook is done with them.
func (e *udpSessionEntry) Feed(msg *protocol.UDPMessage) (int, error) {
	if !e.touch() {
		return 0, net.ErrClosed
	}
	dfMsg := e.D.Feed(msg)
	if dfMsg == nil {
		return 0, nil
	}
	if e.conn != nil {
		return e.write(dfMsg)
	}

	e.held = append(e.held, dfMsg)
	packets := make([][]byte, len(e.held))
	for i, m := range e.held {
		packets[i] = m.Data
	}
	firstAddr := e.held[0].Addr
	addr := firstAddr
	done, err := e.IO.Hook(packets, &addr)
	if err != nil {
		e.CloseWithErr(err)
		return 0, err
	}
	if !done {
		return 0, nil
	}
	if err := e.initConn(firstAddr, addr); err != nil {
		return 0, err
	}
	if e.OverrideAddr == "" {
		e.aclCache = map[string]error{firstAddr: nil}
	}
	held := e.held
	e.held = nil
	total := 0
	for _, m := range held {
		n, err := e.write(m)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// write writes a message to the session's UDP connection.
func (e *udpSessionEntry) write(dfMsg *protocol.UDPMessage) (int, error) {
	addr := dfMsg.Addr
	if e.OverrideAddr != "" {
		addr = e.OverrideAddr
	} else if err := e.checkAddr(addr); err != nil {
		return 0, err
	}

	return e.conn.WriteTo(dfMsg.Data, addr)
}

// checkAddr checks outbound policy for the given address.
// The decision is cached in e.aclCache for future use.
func (e *udpSessionEntry) checkAddr(addr string) error {
	if decision, ok := e.aclCache[addr]; ok {
		return decision
	}
	decision := e.IO.CheckUDP(addr)
	if len(e.aclCache) >= maxSessionACLCache {
		for k := range e.aclCache {
			delete(e.aclCache, k)
			break
		}
	}
	if e.aclCache == nil {
		e.aclCache = make(map[string]error, 4)
	}
	e.aclCache[addr] = decision
	return decision
}

// initConn initializes the UDP connection of the session to addr,
// which is what the hook turned the address of the first message into.
// If no error is returned, the e.conn is set to the new connection.
func (e *udpSessionEntry) initConn(firstAddr, addr string) error {
	// We need this lock to ensure not to create conn after session exit
	e.connLock.Lock()

	if e.closed.Load() {
		e.connLock.Unlock()
		return net.ErrClosed
	}

	conn, err := e.DialFunc(addr)
	if err != nil {
		// Fail fast if DialFunc failed
		// (usually indicates the connection has been rejected by the ACL)
		e.connLock.Unlock()
		// CloseWithErr acquires the connLock again
		e.CloseWithErr(err)
		return err
	}

	e.conn = conn

	if firstAddr != addr {
		// Hook changed the address, enable address override
		e.OverrideAddr = addr
		e.OriginalAddr = firstAddr
	}
	e.workers.Go(e.receiveLoop)

	e.connLock.Unlock()
	return nil
}

var udpMsgBufPool = sync.Pool{
	New: func() any {
		return new([protocol.MaxUDPSize]byte)
	},
}

// receiveLoop receives incoming UDP packets, packs them into UDP messages,
// and sends using the IO.
// Exit when either the underlying UDP connection returns error (e.g. closed),
// or the IO returns error when sending.
func (e *udpSessionEntry) receiveLoop() {
	udpBuf := make([]byte, protocol.MaxUDPSize)
	// Reused for every packet, SendMessage does not keep it
	var msg protocol.UDPMessage
	for {
		udpN, rAddr, err := e.conn.ReadFrom(udpBuf)
		if err != nil {
			e.CloseWithErr(err)
			return
		}
		if !e.touch() {
			return
		}

		if e.OriginalAddr != "" {
			// Use the original address in the opposite direction,
			// otherwise the QUIC clients or NAT on the client side
			// may not treat it as the same UDP session.
			rAddr = e.OriginalAddr
		}

		msg = protocol.UDPMessage{
			SessionID: e.ID,
			PacketID:  0,
			FragID:    0,
			FragCount: 1,
			Addr:      rAddr,
			Data:      udpBuf[:udpN],
		}
		// Borrow the serialization buffer only across sendMessageAutoFrag:
		// quic.Conn.SendDatagram copies the serialized frame payload into a new
		// DatagramFrame synchronously before queueing, so returning msgBufPtr
		// before blocking in ReadFrom cuts idle per-session buffer retention by 50%.
		msgBufPtr := udpMsgBufPool.Get().(*[protocol.MaxUDPSize]byte)
		err = sendMessageAutoFrag(e.IO, msgBufPtr[:], &msg)
		udpMsgBufPool.Put(msgBufPtr)
		if err != nil {
			e.CloseWithErr(err)
			return
		}
	}
}

// sendMessageAutoFrag tries to send a UDP message as a whole first,
// but if it fails due to quic.ErrMessageTooLarge, it tries again by
// fragmenting the message.
func sendMessageAutoFrag(io udpIO, buf []byte, msg *protocol.UDPMessage) error {
	err := io.SendMessage(buf, msg)
	var errTooLarge *quic.DatagramTooLargeError
	if errors.As(err, &errTooLarge) {
		// Message too large, try fragmentation
		msg.PacketID = uint16(rand.IntN(0xFFFF)) + 1
		fMsgs := frag.FragUDPMessage(msg, int(errTooLarge.MaxDatagramPayloadSize))
		for _, fMsg := range fMsgs {
			err := io.SendMessage(buf, &fMsg)
			if err != nil {
				return err
			}
		}
		return nil
	} else {
		return err
	}
}

// udpSessionManager manages the lifecycle of UDP sessions.
// Each UDP session is identified by a SessionID, and corresponds to a UDP connection.
// A UDP session is created when a UDP message with a new SessionID is received.
// Similar to standard NAT, a UDP session is destroyed when no UDP message is received
// for a certain period of time (specified by idleTimeout).
type udpSessionManager struct {
	io          udpIO
	eventLogger udpEventLogger
	idleTimeout time.Duration
	maxSessions int

	mutex sync.RWMutex
	m     map[uint32]*udpSessionEntry

	// The idle cleanup loop runs only while at least one session exists (yue
	// fork). Every authenticated HY2 connection owns a manager, and most of
	// them never carry UDP, so an always-on 1 s ticker per connection was pure
	// scheduler/timer upkeep. Both fields are guarded by mutex, which is also
	// what inserts into and deletes from m, so "last session gone -> loop
	// exits" and "first session added -> loop starts" cannot interleave badly.
	stopCh         chan struct{} // set by Run; nil until then
	cleanupRunning bool
	workers        sync.WaitGroup
}

func newUDPSessionManager(io udpIO, eventLogger udpEventLogger, idleTimeout time.Duration, maxSessions int) *udpSessionManager {
	return &udpSessionManager{
		io:          io,
		eventLogger: eventLogger,
		idleTimeout: idleTimeout,
		maxSessions: maxSessions,
		m:           make(map[uint32]*udpSessionEntry),
	}
}

// Run runs the session manager main loop.
// Exit and returns error when the underlying io returns error (e.g. closed).
func (m *udpSessionManager) Run() error {
	stopCh := make(chan struct{})
	m.mutex.Lock()
	m.stopCh = stopCh
	m.mutex.Unlock()
	defer func() {
		// Only Run starts workers. Stop the ticker and unblock socket reads
		// before joining, including receivers already removed from the map.
		close(stopCh)
		m.cleanup(false)
		m.workers.Wait()
	}()

	for {
		msg, err := m.io.ReceiveMessage()
		if err != nil {
			return err
		}
		m.feed(msg)
	}
}

// startIdleCleanupLocked starts the idle cleanup loop if it is not running.
// The caller holds m.mutex for writing.
func (m *udpSessionManager) startIdleCleanupLocked() {
	if m.cleanupRunning || m.stopCh == nil {
		return
	}
	m.cleanupRunning = true
	stopCh := m.stopCh
	m.workers.Go(func() { m.idleCleanupLoop(stopCh) })
}

func (m *udpSessionManager) idleCleanupLoop(stopCh <-chan struct{}) {
	ticker := time.NewTicker(idleCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.cleanup(true)
			// Exit once no session is left; the next new session restarts
			// the loop under the same lock (see startIdleCleanupLocked).
			m.mutex.Lock()
			if len(m.m) == 0 {
				m.cleanupRunning = false
				m.mutex.Unlock()
				return
			}
			m.mutex.Unlock()
		case <-stopCh:
			m.mutex.Lock()
			m.cleanupRunning = false
			m.mutex.Unlock()
			return
		}
	}
}

// idleCleanupActive reports whether the idle cleanup loop is running.
func (m *udpSessionManager) idleCleanupActive() bool {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return m.cleanupRunning
}

func (m *udpSessionManager) cleanup(idleOnly bool) {
	// We use RLock here as we are only scanning the map, not deleting from it.
	m.mutex.RLock()
	timeoutEntry := make([]*udpSessionEntry, 0, len(m.m))
	var cutoff time.Time
	if idleOnly {
		cutoff = time.Now().Add(-m.idleTimeout)
	}
	for _, entry := range m.m {
		if !idleOnly || entry.Last.Get().Before(cutoff) {
			timeoutEntry = append(timeoutEntry, entry)
		}
	}
	m.mutex.RUnlock()

	for _, entry := range timeoutEntry {
		// This eventually calls entry.ExitFunc,
		// where the m.mutex will be locked again to remove the entry from the map.
		entry.closeBefore(nil, cutoff)
	}
}

// canAdmit is checked before receive accounting. Run is the only producer of
// sessions, so between this check and feed no other goroutine can consume a
// free slot; concurrent cleanup can only release one. feed keeps its own cap
// for non-network callers and reserves before allocating fragment state.
func (m *udpSessionManager) canAdmit(id uint32) bool {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	if entry := m.m[id]; entry != nil {
		return !entry.closed.Load()
	}
	return len(m.m) < m.maxSessions
}

func (m *udpSessionManager) feed(msg *protocol.UDPMessage) {
	m.mutex.Lock()
	entry := m.m[msg.SessionID]

	// Create a new session if not exists
	if entry == nil {
		// Reserve before defragmentation, hooks or socket creation: incomplete
		// fragments consume memory too. Never evict a working session to make
		// room for a new ID, or close the QUIC connection when it reaches its
		// cap. A later datagram may retry after idle/error cleanup frees space.
		if len(m.m) >= m.maxSessions {
			m.mutex.Unlock()
			return
		}
		dialFunc := func(addr string) (UDPConn, error) {
			// Log the event
			m.eventLogger.New(entry.ID, addr)
			// Dial target
			return m.io.UDP(addr)
		}
		exitFunc := func(err error) {
			// Reserve the ID and capacity through the callback, without
			// holding the map lock or billing traffic for the closed entry.
			m.eventLogger.Close(entry.ID, err)
			m.mutex.Lock()
			if m.m[entry.ID] == entry {
				delete(m.m, entry.ID)
			}
			m.mutex.Unlock()
		}

		entry = newUDPSessionEntry(msg.SessionID, m.io, &m.workers, dialFunc, exitFunc)

		// Insert the session into the map
		m.m[msg.SessionID] = entry
		m.startIdleCleanupLocked()
	}
	m.mutex.Unlock()

	// Feed the message to the session
	// Feed (send) errors are ignored for now,
	// as some are temporary (e.g. invalid address)
	_, _ = entry.Feed(msg)
}

func (m *udpSessionManager) Count() int {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return len(m.m)
}
