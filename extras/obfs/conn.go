package obfs

import (
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

const udpBufferSize = 2048 // QUIC packets are at most 1500 bytes long, so 2k should be more than enough

// obfuscator transforms a packet using separate input and output buffers.
// Obfuscate / Deobfuscate return the number of bytes written to out.
// Invalid packets and insufficient output space return 0.
type obfuscator interface {
	Obfuscate(in, out []byte) int
	Deobfuscate(in, out []byte) int
}

var _ net.PacketConn = (*obfsPacketConn)(nil)

type obfsPacketConn struct {
	Conn net.PacketConn
	Obfs obfuscator

	readBuf    []byte
	readMutex  sync.Mutex
	writeBuf   []byte
	writeMutex sync.Mutex
}

// udpLikePacketConn is the subset of *net.UDPConn methods that quic-go relies
// on for UDP-specific optimizations (DF/PMTU detection and recv/send buffer
// sizing). Anything that satisfies this interface — including a wrapper such
// as realm.PunchPacketConn that proxies these calls down to a *net.UDPConn —
// will keep those optimizations when wrapped in obfs.
type udpLikePacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

// obfsPacketConnUDP is a special case of obfsPacketConn that wraps a
// UDP-flavored PacketConn. We pass additional methods through to quic-go to
// enable UDP-specific optimizations.
type obfsPacketConnUDP struct {
	*obfsPacketConn
	UDPConn udpLikePacketConn
}

// wrapPacketConn enables per-packet obfuscation on a net.PacketConn.
// The obfuscation is transparent to the caller - the n bytes returned by
// ReadFrom and WriteTo are the number of original bytes, not after
// obfuscation/deobfuscation.
func wrapPacketConn(conn net.PacketConn, ob obfuscator) net.PacketConn {
	opc := &obfsPacketConn{
		Conn: conn,
		Obfs: ob,
		// A spare byte distinguishes truncated datagrams from exact fits.
		readBuf:  make([]byte, udpBufferSize+1),
		writeBuf: make([]byte, udpBufferSize),
	}
	if udpConn, ok := conn.(udpLikePacketConn); ok {
		return &obfsPacketConnUDP{
			obfsPacketConn: opc,
			UDPConn:        udpConn,
		}
	} else {
		return opc
	}
}

func (c *obfsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(p) == 0 {
		return 0, nil, io.ErrShortBuffer
	}
	for {
		c.readMutex.Lock()
		size, addr, err := c.Conn.ReadFrom(c.readBuf)
		n := 0
		if size > 0 && size <= udpBufferSize {
			n = c.Obfs.Deobfuscate(c.readBuf[:size], p)
		}
		c.readMutex.Unlock()
		if n > 0 || err != nil {
			return n, addr, err
		}
		// Invalid packet, try again
	}
}

func (c *obfsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	size := c.Obfs.Obfuscate(p, c.writeBuf)
	if size == 0 {
		return 0, io.ErrShortBuffer
	}
	n, err := c.Conn.WriteTo(c.writeBuf[:size], addr)
	if err != nil {
		return 0, err
	}
	if n != size {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *obfsPacketConn) Close() error {
	return c.Conn.Close()
}

func (c *obfsPacketConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

func (c *obfsPacketConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(t)
}

func (c *obfsPacketConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

func (c *obfsPacketConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(t)
}

// UDP-specific methods below

func (c *obfsPacketConnUDP) SetReadBuffer(bytes int) error {
	return c.UDPConn.SetReadBuffer(bytes)
}

func (c *obfsPacketConnUDP) SetWriteBuffer(bytes int) error {
	return c.UDPConn.SetWriteBuffer(bytes)
}

func (c *obfsPacketConnUDP) SyscallConn() (syscall.RawConn, error) {
	return c.UDPConn.SyscallConn()
}
