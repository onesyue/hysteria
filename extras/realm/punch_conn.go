package realm

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/pion/stun/v3"
)

const defaultPunchEventBuffer = 16

var ErrInvalidPunchAttempt = errors.New("invalid punch attempt")

type PunchPacketEvent struct {
	AttemptID string
	From      netip.AddrPort
	Packet    PunchPacket
}

type STUNPacketEvent struct {
	Message *stun.Message
	Addr    netip.AddrPort
}

// PunchPacketConn routes registered punch packets to Events while exposing all
// other packets through the wrapped PacketConn for QUIC.
type PunchPacketConn struct {
	net.PacketConn

	// udp is non-nil when the wrapped PacketConn is a *net.UDPConn. It is used
	// to expose UDP-specific methods (SyscallConn, SetReadBuffer,
	// SetWriteBuffer) so quic-go and obfs wrappers can keep their UDP
	// optimizations even when sitting above us.
	udp *net.UDPConn

	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
	discovery chan struct{}
	mu        sync.RWMutex
	attempts  map[string]PunchMetadata
	events    chan PunchPacketEvent
	stun      chan STUNPacketEvent
}

func NewPunchPacketConn(conn net.PacketConn, eventBuffer int) (*PunchPacketConn, error) {
	if conn == nil {
		return nil, fmt.Errorf("%w: conn is nil", ErrInvalidPunchAttempt)
	}
	if eventBuffer <= 0 {
		eventBuffer = defaultPunchEventBuffer
	}
	udp, _ := conn.(*net.UDPConn)
	return &PunchPacketConn{
		PacketConn: conn,
		udp:        udp,
		done:       make(chan struct{}),
		discovery:  make(chan struct{}, 1),
		attempts:   make(map[string]PunchMetadata),
		events:     make(chan PunchPacketEvent, eventBuffer),
		stun:       make(chan STUNPacketEvent, eventBuffer),
	}, nil
}

// SyscallConn returns the underlying *net.UDPConn's syscall.RawConn. Returns
// errors.ErrUnsupported when the wrapped PacketConn is not a *net.UDPConn.
func (c *PunchPacketConn) SyscallConn() (syscall.RawConn, error) {
	if c.udp == nil {
		return nil, errors.ErrUnsupported
	}
	return c.udp.SyscallConn()
}

// SetReadBuffer proxies to the underlying *net.UDPConn. Returns
// errors.ErrUnsupported when the wrapped PacketConn is not a *net.UDPConn.
func (c *PunchPacketConn) SetReadBuffer(bytes int) error {
	if c.udp == nil {
		return errors.ErrUnsupported
	}
	return c.udp.SetReadBuffer(bytes)
}

// SetWriteBuffer proxies to the underlying *net.UDPConn. Returns
// errors.ErrUnsupported when the wrapped PacketConn is not a *net.UDPConn.
func (c *PunchPacketConn) SetWriteBuffer(bytes int) error {
	if c.udp == nil {
		return errors.ErrUnsupported
	}
	return c.udp.SetWriteBuffer(bytes)
}

func (c *PunchPacketConn) Events() <-chan PunchPacketEvent {
	return c.events
}

func (c *PunchPacketConn) STUNEvents() <-chan STUNPacketEvent {
	return c.stun
}

func (c *PunchPacketConn) AddPunchAttempt(id string, meta PunchMetadata) error {
	if id == "" {
		return fmt.Errorf("%w: id is required", ErrInvalidPunchAttempt)
	}
	if _, _, err := decodePunchMetadata(meta); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.attempts == nil {
		return net.ErrClosed
	}
	c.attempts[id] = meta
	return nil
}

func (c *PunchPacketConn) RemovePunchAttempt(id string) {
	c.mu.Lock()
	delete(c.attempts, id)
	c.mu.Unlock()
}

// Close unblocks the demultiplexed consumers. The event channels may still
// have in-flight producers and must not be closed here.
func (c *PunchPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.attempts = nil
		close(c.done)
		c.mu.Unlock()
		c.closeErr = c.PacketConn.Close()
	})
	return c.closeErr
}

func readPacket(conn net.PacketConn, buf []byte) (int, net.Addr, error) {
	n, addr, err := conn.ReadFrom(buf)
	if n < 0 || n > len(buf) {
		if err == nil {
			err = io.ErrShortBuffer
		}
		return 0, nil, err
	}
	return n, addr, err
}

func (c *PunchPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	// A short caller buffer must not turn a truncated prefix into a punch
	// packet, or cause a valid control packet to escape the demultiplexer.
	buf := p
	if len(p) <= punchMaxWireLen {
		buf = make([]byte, punchMaxWireLen+1)
	}
	for {
		n, addr, err := readPacket(c.PacketConn, buf)
		if err != nil {
			if d := diagnostics.Load(); d != nil {
				d.readErrors.Add(1)
			}
		} else if ev, ok := c.decodeSTUNPacket(buf[:n]); ok {
			c.emitSTUN(ev)
			continue
		} else if ev, ok := c.decodePunchPacket(buf[:n], addr); ok {
			c.emitPunch(ev)
			continue
		} else if d := diagnostics.Load(); d != nil {
			d.forwarded.Add(1)
		}
		if len(buf) != len(p) {
			n = copy(p, buf[:n])
		}
		return n, addr, err
	}
}

func (c *PunchPacketConn) decodeSTUNPacket(packet []byte) (STUNPacketEvent, bool) {
	if !stun.IsMessage(packet) {
		return STUNPacketEvent{}, false
	}
	msg, addr, err := parseSTUNBindingResponse(packet)
	if err != nil {
		return STUNPacketEvent{}, false
	}
	return STUNPacketEvent{Message: msg, Addr: addr}, true
}

func (c *PunchPacketConn) decodePunchPacket(packet []byte, from net.Addr) (PunchPacketEvent, bool) {
	fromAddr, ok := addrToAddrPort(from)
	if !ok {
		return PunchPacketEvent{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for id, meta := range c.attempts {
		punchPacket, err := DecodePunchPacket(packet, meta)
		if err != nil {
			continue
		}
		return PunchPacketEvent{
			AttemptID: id,
			From:      fromAddr,
			Packet:    punchPacket,
		}, true
	}
	return PunchPacketEvent{}, false
}

func (c *PunchPacketConn) emitPunch(ev PunchPacketEvent) {
	d := diagnostics.Load()
	select {
	case c.events <- ev:
		if d != nil {
			d.punchQueued.Add(1)
		}
	default:
		if d != nil {
			d.punchDropped.Add(1)
		}
	}
}

func (c *PunchPacketConn) emitSTUN(ev STUNPacketEvent) {
	d := diagnostics.Load()
	select {
	case c.stun <- ev:
		if d != nil {
			d.stunQueued.Add(1)
		}
	default:
		if d != nil {
			d.stunDropped.Add(1)
		}
	}
}
