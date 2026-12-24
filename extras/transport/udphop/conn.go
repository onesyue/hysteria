package udphop

import (
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	packetQueueSize = 1024
	udpBufferSize   = 2048 // QUIC packets are at most 1500 bytes long, so 2k should be more than enough

	defaultHopInterval = 30 * time.Second

	debugEnv = "HYSTERIA_UDPHOP_DEBUG"
)

type HopIntervalConfig struct {
	Min time.Duration
	Max time.Duration
}

type udpHopPacketConn struct {
	Addr          net.Addr
	Addrs         []net.Addr
	HopInterval   HopIntervalConfig
	ListenUDPFunc ListenUDPFunc

	connMutex             sync.RWMutex
	prevStop, currentStop chan struct{}
	prevConn              net.PacketConn
	currentConn           net.PacketConn
	addrIndex             int

	readBufferSize  int
	writeBufferSize int
	deadline        time.Time
	readDeadline    time.Time
	writeDeadline   time.Time

	recvQueue chan *udpPacket
	timeouts  chan readTimeout
	readEpoch atomic.Pointer[readEpoch]
	closeChan chan struct{}
	closed    bool

	bufPool sync.Pool
	debug   bool
}

// A timeout belongs only to the deadline in effect when the read started.
type readEpoch struct {
	changed chan struct{}
}

type readTimeout struct {
	epoch *readEpoch
	err   error
}

type udpPacket struct {
	Buf  []byte
	N    int
	Addr net.Addr
	Err  error
}

type ListenUDPFunc = func() (net.PacketConn, error)

func missingConn(conn net.PacketConn) bool {
	v := reflect.ValueOf(conn)
	return conn == nil || (v.Kind() == reflect.Pointer && v.IsNil())
}

func NewUDPHopPacketConn(addr *UDPHopAddr, hopInterval HopIntervalConfig, listenUDPFunc ListenUDPFunc) (net.PacketConn, error) {
	hopInterval, err := hopInterval.normalized()
	if err != nil {
		return nil, err
	}
	if listenUDPFunc == nil {
		listenUDPFunc = func() (net.PacketConn, error) {
			return net.ListenUDP("udp", nil)
		}
	}
	addrs, err := addr.addrs()
	if err != nil {
		return nil, err
	}
	curConn, err := listenUDPFunc()
	if err != nil {
		return nil, err
	}
	if missingConn(curConn) {
		return nil, errors.New("监听函数未返回连接")
	}
	debug, _ := strconv.ParseBool(os.Getenv(debugEnv))
	hConn := &udpHopPacketConn{
		Addr:          addr,
		Addrs:         addrs,
		HopInterval:   hopInterval,
		ListenUDPFunc: listenUDPFunc,
		prevConn:      nil,
		currentConn:   curConn,
		currentStop:   make(chan struct{}),
		timeouts:      make(chan readTimeout),
		addrIndex:     rand.Intn(len(addrs)),
		recvQueue:     make(chan *udpPacket, packetQueueSize),
		closeChan:     make(chan struct{}),
		bufPool: sync.Pool{
			New: func() interface{} {
				return make([]byte, udpBufferSize+1)
			},
		},
		debug: debug,
	}
	hConn.updateReadDeadline(time.Time{})
	if hConn.debug {
		hConn.debugPrint("Initialized: local=%s target=%s interval=%s", curConn.LocalAddr(), addr, hopInterval)
	}
	go hConn.recvLoop(curConn, hConn.currentStop)
	go hConn.hopLoop()
	return hConn, nil
}

func (c HopIntervalConfig) normalized() (HopIntervalConfig, error) {
	if c.Min == 0 && c.Max == 0 {
		return HopIntervalConfig{Min: defaultHopInterval, Max: defaultHopInterval}, nil
	}
	if c.Min == 0 || c.Max == 0 {
		return HopIntervalConfig{}, errors.New("min and max hop interval must both be set")
	}
	if c.Min > c.Max {
		return HopIntervalConfig{}, errors.New("min hop interval must not be greater than max hop interval")
	}
	if c.Min < 5*time.Second {
		return HopIntervalConfig{}, errors.New("hop interval must be at least 5 seconds")
	}
	return c, nil
}

func (u *udpHopPacketConn) recvLoop(conn net.PacketConn, retired <-chan struct{}) {
	for {
		select {
		case <-retired:
			return
		case <-u.closeChan:
			return
		default:
		}
		buf := u.bufPool.Get().([]byte)
		epoch := u.readEpoch.Load()
		n, addr, err := conn.ReadFrom(buf)
		d := diagnostics.Load()
		if n < 0 || n > len(buf) {
			if err == nil {
				err = io.ErrShortBuffer
			}
			n = 0
		}
		// The spare byte distinguishes a full packet from a truncated prefix.
		if n > udpBufferSize {
			if d != nil {
				d.oversized.Add(1)
			}
			if err == nil {
				u.bufPool.Put(buf)
				continue
			}
			n = 0
		}
		if err != nil {
			if n == 0 {
				u.bufPool.Put(buf)
				buf = nil
				if errors.Is(err, net.ErrClosed) {
					return
				}
			}
			var netErr net.Error
			timeout := errors.As(err, &netErr) && netErr.Timeout()
			if d != nil {
				if timeout {
					d.readTimeouts.Add(1)
				} else {
					d.readErrors.Add(1)
				}
			}
			if timeout && n == 0 {
				if epoch != u.readEpoch.Load() {
					continue
				}
				// An expired deadline keeps firing until reset. Do not fill
				// the data queue with stale errors or spin without a reader.
				select {
				case u.timeouts <- readTimeout{epoch, err}:
				case <-epoch.changed:
				case <-retired:
					return
				case <-u.closeChan:
					return
				}
				continue
			}
			select {
			case u.recvQueue <- &udpPacket{buf, n, addr, err}:
				if timeout {
					continue
				}
			case <-retired:
			case <-u.closeChan:
			}
			return
		}
		select {
		case u.recvQueue <- &udpPacket{buf, n, addr, nil}:
			if d != nil {
				d.queued.Add(1)
			}
		default:
			if d != nil {
				d.queueFull.Add(1)
			}
			u.bufPool.Put(buf)
		}
	}
}

func (u *udpHopPacketConn) hopLoop() {
	next := u.nextHopInterval()
	timer := time.NewTimer(next)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			hopInterval := next
			u.hop(hopInterval)
			next = u.nextHopInterval()
			timer.Reset(next)
		case <-u.closeChan:
			return
		}
	}
}

func (u *udpHopPacketConn) nextHopInterval() time.Duration {
	if u.HopInterval.Min == u.HopInterval.Max {
		return u.HopInterval.Min
	}
	return u.HopInterval.Min + time.Duration(rand.Int63n(int64(u.HopInterval.Max-u.HopInterval.Min)+1))
}

func (u *udpHopPacketConn) hop(hopInterval time.Duration) {
	select {
	case <-u.closeChan:
		return
	default:
	}
	newConn, err := u.ListenUDPFunc()
	if err != nil || missingConn(newConn) {
		if d := diagnostics.Load(); d != nil {
			d.hopErrors.Add(1)
		}
		// Could be temporary, just skip this hop
		if u.debug {
			u.debugPrint("Hop skipped: listen failed: %v", err)
		}
		return
	}
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	if u.closed {
		_ = newConn.Close()
		return
	}
	// Do not retire either healthy socket if the replacement cannot
	// enforce the caller's deadlines.
	if err := u.applyDeadlines(newConn); err != nil {
		_ = newConn.Close()
		if d := diagnostics.Load(); d != nil {
			d.hopErrors.Add(1)
		}
		return
	}
	// We need to keep receiving packets from the previous connection,
	// because otherwise there will be packet loss due to the time gap
	// between we hop to a new port and the server acknowledges this change.
	// So we do the following:
	// Close prevConn,
	// move currentConn to prevConn,
	// set newConn as currentConn,
	// start recvLoop on newConn.
	if u.prevConn != nil {
		if u.prevStop != nil {
			close(u.prevStop)
		}
		_ = u.prevConn.Close()
	}
	u.prevStop, u.currentStop = u.currentStop, make(chan struct{})
	u.prevConn = u.currentConn
	u.currentConn = newConn
	// Set buffer sizes if previously set
	if u.readBufferSize > 0 {
		_ = trySetReadBuffer(u.currentConn, u.readBufferSize)
	}
	if u.writeBufferSize > 0 {
		_ = trySetWriteBuffer(u.currentConn, u.writeBufferSize)
	}
	go u.recvLoop(newConn, u.currentStop)
	if d := diagnostics.Load(); d != nil {
		d.hops.Add(1)
	}
	// Update addrIndex to a new random value
	prevRemote := u.Addrs[u.addrIndex]
	u.addrIndex = rand.Intn(len(u.Addrs))
	if u.debug {
		u.debugPrint("Hop after %s: local=%s -> %s remote=%s -> %s",
			formatHopInterval(hopInterval),
			u.prevConn.LocalAddr(), u.currentConn.LocalAddr(),
			prevRemote, u.Addrs[u.addrIndex])
	}
}

func (u *udpHopPacketConn) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	select {
	case <-u.closeChan:
		return 0, nil, net.ErrClosed
	default:
	}
	for {
		select {
		case p := <-u.recvQueue:
			if p.Buf == nil {
				return 0, nil, p.Err
			}
			n := copy(b, p.Buf[:p.N])
			u.bufPool.Put(p.Buf)
			return n, u.Addr, p.Err
		case timeout := <-u.timeouts:
			if timeout.epoch == u.readEpoch.Load() {
				return 0, nil, timeout.err
			}
		case <-u.closeChan:
			return 0, nil, net.ErrClosed
		}
	}
}

func (u *udpHopPacketConn) WriteTo(b []byte, addr net.Addr) (n int, err error) {
	u.connMutex.RLock()
	if u.closed {
		u.connMutex.RUnlock()
		if d := diagnostics.Load(); d != nil {
			d.writeErrors.Add(1)
		}
		return 0, net.ErrClosed
	}
	// Close and SetWriteDeadline must be able to interrupt a blocked write.
	conn, target := u.currentConn, u.Addrs[u.addrIndex]
	u.connMutex.RUnlock()
	n, err = conn.WriteTo(b, target)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if d := diagnostics.Load(); d != nil {
		if err != nil {
			d.writeErrors.Add(1)
		} else {
			d.written.Add(1)
		}
	}
	return n, err
}

func (u *udpHopPacketConn) Close() error {
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	if u.closed {
		return nil
	}
	close(u.closeChan)
	u.closed = true
	u.Addrs = nil
	var prevErr error
	if u.prevConn != nil {
		prevErr = u.prevConn.Close()
	}
	err := u.currentConn.Close()
	if prevErr != nil {
		return errors.Join(prevErr, err)
	}
	return err
}

func (u *udpHopPacketConn) LocalAddr() net.Addr {
	u.connMutex.RLock()
	defer u.connMutex.RUnlock()
	return u.currentConn.LocalAddr()
}

// Caller holds connMutex.
func (u *udpHopPacketConn) updateReadDeadline(t time.Time) {
	u.readDeadline = t
	if prev := u.readEpoch.Swap(&readEpoch{changed: make(chan struct{})}); prev != nil {
		close(prev.changed)
	}
}

func (u *udpHopPacketConn) applyDeadlines(conn net.PacketConn) error {
	if !u.deadline.IsZero() {
		return conn.SetDeadline(u.deadline)
	}
	if !u.readDeadline.IsZero() {
		if err := conn.SetReadDeadline(u.readDeadline); err != nil {
			return err
		}
	}
	if !u.writeDeadline.IsZero() {
		return conn.SetWriteDeadline(u.writeDeadline)
	}
	return nil
}

// Apply to both live sockets even when one fails. Publish a new read epoch
// only after the underlying deadlines have changed.
func (u *udpHopPacketConn) setDeadline(t time.Time, apply func(net.PacketConn, time.Time) error, read, write bool) error {
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	if u.closed {
		return net.ErrClosed
	}
	var prevErr error
	if u.prevConn != nil {
		prevErr = apply(u.prevConn, t)
	}
	err := apply(u.currentConn, t)
	if err == nil {
		u.deadline = time.Time{}
		if read && write {
			u.deadline = t
		}
		if read {
			u.updateReadDeadline(t)
		}
		if write {
			u.writeDeadline = t
		}
	}
	if prevErr != nil {
		return errors.Join(prevErr, err)
	}
	return err
}

func (u *udpHopPacketConn) SetDeadline(t time.Time) error {
	return u.setDeadline(t, net.PacketConn.SetDeadline, true, true)
}

func (u *udpHopPacketConn) SetReadDeadline(t time.Time) error {
	return u.setDeadline(t, net.PacketConn.SetReadDeadline, true, false)
}

func (u *udpHopPacketConn) SetWriteDeadline(t time.Time) error {
	return u.setDeadline(t, net.PacketConn.SetWriteDeadline, false, true)
}

// UDP-specific methods below

func (u *udpHopPacketConn) SetReadBuffer(bytes int) error {
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	if u.closed {
		return net.ErrClosed
	}
	u.readBufferSize = bytes
	if u.prevConn != nil {
		_ = trySetReadBuffer(u.prevConn, bytes)
	}
	return trySetReadBuffer(u.currentConn, bytes)
}

func (u *udpHopPacketConn) SetWriteBuffer(bytes int) error {
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	if u.closed {
		return net.ErrClosed
	}
	u.writeBufferSize = bytes
	if u.prevConn != nil {
		_ = trySetWriteBuffer(u.prevConn, bytes)
	}
	return trySetWriteBuffer(u.currentConn, bytes)
}

func (u *udpHopPacketConn) SyscallConn() (syscall.RawConn, error) {
	u.connMutex.RLock()
	defer u.connMutex.RUnlock()
	if u.closed {
		return nil, net.ErrClosed
	}
	sc, ok := u.currentConn.(syscall.Conn)
	if !ok {
		return nil, errors.New("not supported")
	}
	return sc.SyscallConn()
}

func trySetReadBuffer(pc net.PacketConn, bytes int) error {
	sc, ok := pc.(interface {
		SetReadBuffer(bytes int) error
	})
	if ok {
		return sc.SetReadBuffer(bytes)
	}
	return nil
}

func trySetWriteBuffer(pc net.PacketConn, bytes int) error {
	sc, ok := pc.(interface {
		SetWriteBuffer(bytes int) error
	})
	if ok {
		return sc.SetWriteBuffer(bytes)
	}
	return nil
}

func (u *udpHopPacketConn) debugPrint(format string, a ...any) {
	fmt.Printf("[UDPHop] [%s] %s\n",
		time.Now().Format("15:04:05"),
		fmt.Sprintf(format, a...))
}

func formatHopInterval(d time.Duration) string {
	seconds := d.Seconds()
	return fmt.Sprintf("%.2fs", seconds)
}
