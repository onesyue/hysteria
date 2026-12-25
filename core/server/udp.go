package server

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/apernet/quic-go"

	"github.com/apernet/hysteria/core/v2/internal/frag"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/apernet/hysteria/core/v2/internal/utils"
)

const (
	idleCleanupInterval = 1 * time.Second
	maxSessionACLCache  = 256
	maxHookPackets      = 8 // Matches the built-in QUIC sniffer's window.
	maxHookBytes        = 64 << 10
)

var errUDPHookLimit = errors.New("UDP hook packet buffer limit reached")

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
	ExitFunc func(err error, idle bool)
	workers  *sync.WaitGroup

	// Serialize packets for this ID, including the hook, first dial and ACL
	// cache. Close and the receive loop never wait on a blocked packet.
	feedMu   sync.Mutex
	held     []*protocol.UDPMessage // Messages held back until the hook is done with them
	aclCache map[string]error

	connLock       sync.Mutex
	conn           UDPConn
	closed         atomic.Bool // Also read by admission without taking connLock.
	dialing        bool
	closeAfterDial func(UDPConn)
}

func newUDPSessionEntry(
	id uint32, io udpIO,
	dialFunc func(string) (UDPConn, error),
	exitFunc func(error, bool),
	workers *sync.WaitGroup,
) (e *udpSessionEntry) {
	e = &udpSessionEntry{
		ID:   id,
		D:    &frag.Defragger{},
		Last: utils.NewAtomicTime(time.Now()),
		IO:   io,

		DialFunc: dialFunc,
		ExitFunc: exitFunc,
		workers:  workers,
	}

	return e
}

// CloseWithErr closes the session and calls ExitFunc with the given error.
// A nil error indicates manager shutdown.
func (e *udpSessionEntry) CloseWithErr(err error) {
	e.closeBefore(err, time.Time{})
}

func (e *udpSessionEntry) closeBefore(err error, cutoff time.Time) {
	e.connLock.Lock()

	idle := !cutoff.IsZero()
	if e.closed.Load() || (idle && e.Last.Get().After(cutoff)) {
		// Already closed, or active again since the idle scan.
		e.connLock.Unlock()
		return
	}

	e.closed.Store(true)
	if e.dialing {
		// Reserve the slot until the outstanding dial has disposed of its
		// result. The idle sweep can continue with other sessions meanwhile.
		e.closeAfterDial = func(conn UDPConn) { e.finishClose(conn, err, idle) }
		e.connLock.Unlock()
		return
	}
	conn := e.conn
	e.connLock.Unlock()
	e.finishClose(conn, err, idle)
}

func (e *udpSessionEntry) finishClose(conn UDPConn, err error, idle bool) {
	if conn != nil {
		_ = conn.Close()
	}
	e.ExitFunc(err, idle)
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
	// A closing dial may still hold feedMu. Reject late packets immediately.
	if e.closed.Load() {
		return 0, net.ErrClosed
	}
	e.feedMu.Lock()
	defer e.feedMu.Unlock()
	if e.closed.Load() {
		return 0, net.ErrClosed
	}
	// The first fragment reserves a slot. Only a complete datagram can
	// refresh it, so repeated or constantly replaced partial packets expire.
	dfMsg := e.D.Feed(msg)
	if dfMsg == nil {
		return 0, nil
	}
	if !e.touch() {
		return 0, net.ErrClosed
	}
	if e.conn != nil {
		return e.write(dfMsg)
	}

	held := append(e.held, dfMsg)
	e.held = nil
	packets := make([][]byte, len(held))
	size := 0
	for i, m := range held {
		size += len(m.Data)
		packets[i] = m.Data
	}
	if size > maxHookBytes {
		e.CloseWithErr(errUDPHookLimit)
		return 0, errUDPHookLimit
	}
	firstAddr := held[0].Addr
	addr := firstAddr
	done, err := e.IO.Hook(packets, &addr)
	if e.closed.Load() {
		return 0, net.ErrClosed
	}
	if err != nil {
		e.CloseWithErr(err)
		return 0, err
	}
	if !done {
		if len(held) >= maxHookPackets || size >= maxHookBytes {
			e.CloseWithErr(errUDPHookLimit)
			return 0, errUDPHookLimit
		}
		// Retain only the payload, not the receive buffer backing it.
		saved := *dfMsg
		saved.Data = bytes.Clone(dfMsg.Data)
		held[len(held)-1] = &saved
		e.held = held
		return 0, nil
	}
	if err := e.initConn(firstAddr, addr); err != nil {
		return 0, err
	}
	if e.OverrideAddr == "" {
		e.aclCache = map[string]error{firstAddr: nil}
	}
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

	// Policy checks can outlive this session, even across reuse of its ID.
	if e.closed.Load() {
		return 0, net.ErrClosed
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
	e.connLock.Lock()
	if e.closed.Load() {
		e.connLock.Unlock()
		return net.ErrClosed
	}
	e.dialing = true
	e.connLock.Unlock()

	conn, err := e.DialFunc(addr)
	if err == nil && (conn == nil || typedNil(conn)) {
		err = errors.New("outbound returned no UDP connection")
	}
	if err != nil {
		// Only a successful dial transfers ownership. A failed outbound
		// may return a typed nil in the UDPConn interface.
		conn = nil
	}

	e.connLock.Lock()
	e.dialing = false
	if closeConn := e.closeAfterDial; closeConn != nil {
		e.connLock.Unlock()
		closeConn(conn)
		return net.ErrClosed
	}
	if err != nil {
		e.closed.Store(true)
		e.connLock.Unlock()
		e.finishClose(conn, err, false)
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

// udpBufBorrowHook is an optional nil-in-production observer used by unit tests
// to verify zero pooled buffer retention while UDP sessions sit idle.
var udpBufBorrowHook atomic.Pointer[func(int)]

func borrowUDPMsgBuf() *[protocol.MaxUDPSize]byte {
	if h := udpBufBorrowHook.Load(); h != nil {
		(*h)(1)
	}
	return udpMsgBufPool.Get().(*[protocol.MaxUDPSize]byte)
}

func returnUDPMsgBuf(b *[protocol.MaxUDPSize]byte) {
	udpMsgBufPool.Put(b)
	if h := udpBufBorrowHook.Load(); h != nil {
		(*h)(-1)
	}
}

// receiveLoop receives incoming UDP packets, packs them into UDP messages,
// and sends using the IO.
// Exit when either the underlying UDP connection returns error (e.g. closed),
// or the IO returns error when sending.
func (e *udpSessionEntry) receiveLoop() {
	if sc, ok := e.conn.(syscall.Conn); ok {
		if rawConn, err := sc.SyscallConn(); err == nil && rawConn != nil {
			var state udpRawReadState
			for {
				if !e.receiveAndForwardRaw(rawConn, &state) {
					return
				}
			}
		}
	}
	e.receiveLoopFallback()
}

// receiveAndForwardRaw waits for socket readability via syscall.RawConn.Read
// holding 0 B of heap/pool buffers across idle periods, borrows pooled 64 KiB
// buffers only across the non-blocking read + frame serialization, and returns
// them before the next readability wait.
func (e *udpSessionEntry) receiveAndForwardRaw(rawConn syscall.RawConn, state *udpRawReadState) bool {
	udpBufPtr, udpN, rAddr, err := readUDPRaw(e.conn, rawConn, state)
	if err == nil && (udpN < 0 || udpN > len(udpBufPtr)) {
		returnUDPMsgBuf(udpBufPtr)
		err = errors.New("invalid UDP read count")
	}
	if err != nil {
		e.CloseWithErr(err)
		return false
	}
	if !e.touch() {
		returnUDPMsgBuf(udpBufPtr)
		return false
	}
	err = e.forwardUDPPacket(rAddr, udpBufPtr[:udpN])
	returnUDPMsgBuf(udpBufPtr)
	if err != nil {
		e.CloseWithErr(err)
		return false
	}
	return true
}

func (e *udpSessionEntry) receiveLoopFallback() {
	udpBufPtr := borrowUDPMsgBuf()
	defer returnUDPMsgBuf(udpBufPtr)
	for {
		udpN, rAddr, err := e.conn.ReadFrom(udpBufPtr[:])
		if err == nil && (udpN < 0 || udpN > len(udpBufPtr)) {
			err = errors.New("invalid UDP read count")
		}
		if err != nil {
			e.CloseWithErr(err)
			return
		}
		if !e.touch() {
			return
		}
		if err := e.forwardUDPPacket(rAddr, udpBufPtr[:udpN]); err != nil {
			e.CloseWithErr(err)
			return
		}
	}
}

func (e *udpSessionEntry) forwardUDPPacket(rAddr string, payload []byte) error {
	if e.OriginalAddr != "" {
		// Use the original address in the opposite direction,
		// otherwise the QUIC clients or NAT on the client side
		// may not treat it as the same UDP session.
		rAddr = e.OriginalAddr
	}
	msg := protocol.UDPMessage{
		SessionID: e.ID,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      rAddr,
		Data:      payload,
	}
	// Borrow the serialization buffer only across sendMessageAutoFrag:
	// quic.Conn.SendDatagram copies the serialized frame payload into a new
	// DatagramFrame synchronously before queueing.
	msgBufPtr := borrowUDPMsgBuf()
	err := sendMessageAutoFrag(e.IO, msgBufPtr[:], &msg)
	returnUDPMsgBuf(msgBufPtr)
	return err
}

// sendMessageAutoFrag tries to send a UDP message as a whole first,
// but if it fails due to quic.ErrMessageTooLarge, it tries again by
// fragmenting the message.
func sendMessageAutoFrag(io udpIO, buf []byte, msg *protocol.UDPMessage) error {
	err := io.SendMessage(buf, msg)
	var errTooLarge *quic.DatagramTooLargeError
	if errors.As(err, &errTooLarge) {
		// Message too large, try fragmentation
		if errTooLarge == nil || errTooLarge.MaxDatagramPayloadSize <= int64(msg.HeaderSize()) ||
			errTooLarge.MaxDatagramPayloadSize >= int64(msg.Size()) {
			return err
		}
		msg.PacketID = uint16(rand.IntN(0xFFFF)) + 1
		fMsgs := frag.FragUDPMessage(msg, int(errTooLarge.MaxDatagramPayloadSize))
		if len(fMsgs) == 0 {
			// The payload cannot fit in the protocol's fragment count.
			return err
		}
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
	diagnostics *Diagnostics
	workers     sync.WaitGroup
	io          udpIO
	eventLogger udpEventLogger
	idleTimeout time.Duration
	maxSessions int

	mutex  sync.RWMutex
	m      map[uint32]*udpSessionEntry
	closed bool // Shutdown seals admission before taking the final snapshot.

	// The idle cleanup loop runs only while at least one session exists (yue
	// fork). Every authenticated HY2 connection owns a manager, and most of
	// them never carry UDP, so an always-on 1 s ticker per connection was pure
	// scheduler/timer upkeep. Both fields are guarded by mutex, which is also
	// what inserts into and deletes from m, so "last session gone -> loop
	// exits" and "first session added -> loop starts" cannot interleave badly.
	stopCh         chan struct{} // set by Run; nil until then
	cleanupRunning bool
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
		close(stopCh)
		m.cleanup(false)
		// No more feed calls can add workers after the receive loop exits.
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
	stop := m.stopCh
	m.workers.Go(func() { m.idleCleanupLoop(stop) })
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
	m.mutex.Lock()
	var timeoutEntry []*udpSessionEntry
	var cutoff time.Time
	if idleOnly {
		cutoff = time.Now().Add(-m.idleTimeout)
	} else {
		m.closed = true
		timeoutEntry = make([]*udpSessionEntry, 0, len(m.m))
	}
	for _, entry := range m.m {
		if !idleOnly || !entry.Last.Get().After(cutoff) {
			timeoutEntry = append(timeoutEntry, entry)
		}
	}
	m.mutex.Unlock()

	for _, entry := range timeoutEntry {
		// This eventually calls entry.ExitFunc,
		// where the m.mutex will be locked again to remove the entry from the map.
		entry.closeBefore(nil, cutoff)
	}
}

// canAdmit decides admission for one datagram before receive accounting.
// Rejected datagrams never reach feed. Run is the only producer of
// sessions, so between this check and feed no other goroutine can consume a
// free slot; concurrent cleanup can only release one. feed keeps its own cap
// for non-network callers and reserves before allocating fragment state.
func (m *udpSessionManager) canAdmit(id uint32) bool {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	if m.closed {
		return false
	}
	if entry := m.m[id]; entry != nil {
		// Close can block. Keep its slot reserved until the socket is gone,
		// but don't bill packets that Feed would discard in the meantime.
		if entry.closed.Load() {
			if d := m.diagnostics; d != nil {
				d.udpClosingDrops.Add(1)
			}
			return false
		}
		return true
	}
	if len(m.m) < m.maxSessions {
		return true
	}
	m.recordLimitDrop()
	return false
}

func (m *udpSessionManager) recordLimitDrop() {
	if d := m.diagnostics; d != nil {
		d.udpSessionLimitDrops.Add(1)
	}
}

func (m *udpSessionManager) feed(msg *protocol.UDPMessage) {
	if !frag.ValidMessage(msg) {
		return
	}
	m.mutex.Lock()
	if m.closed {
		m.mutex.Unlock()
		return
	}
	entry := m.m[msg.SessionID]

	// Create a new session if not exists
	if entry == nil {
		// Reserve before defragmentation, hooks or socket creation: incomplete
		// fragments consume memory too. Never evict a working session to make
		// room for a new ID, or close the QUIC connection when it reaches its
		// cap. A later datagram may retry after idle/error cleanup frees space.
		if len(m.m) >= m.maxSessions {
			m.mutex.Unlock()
			m.recordLimitDrop()
			return
		}
		id := msg.SessionID
		dialFunc := func(addr string) (UDPConn, error) {
			m.eventLogger.New(id, addr)
			if entry.closed.Load() {
				return nil, net.ErrClosed
			}
			return m.io.UDP(addr)
		}
		exitFunc := func(err error, idle bool) {
			// Release capacity before calling an external logger.
			m.mutex.Lock()
			if m.m[entry.ID] == entry {
				delete(m.m, entry.ID)
				if d := m.diagnostics; d != nil {
					d.udpSessionsClosed.Add(1)
					if idle {
						d.udpIdleCloses.Add(1)
					}
				}
			}
			m.mutex.Unlock()
			m.eventLogger.Close(entry.ID, err)
		}

		entry = newUDPSessionEntry(id, m.io, dialFunc, exitFunc, &m.workers)

		// Insert the session into the map
		m.m[id] = entry
		if d := m.diagnostics; d != nil {
			d.udpSessionsOpened.Add(1)
		}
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
