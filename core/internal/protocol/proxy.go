package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/apernet/hysteria/core/v2/errors"

	"github.com/apernet/quic-go/quicvarint"
)

const (
	FrameTypeTCPRequest = 0x401

	// Max length values are for preventing DoS attacks

	MaxAddressLength = 2048
	MaxMessageLength = 2048
	MaxPaddingLength = 4096

	MaxDatagramFrameSize = 1200
	MaxUDPSize           = 4096

	maxVarInt1 = 63
	maxVarInt2 = 16383
	maxVarInt4 = 1073741823
	maxVarInt8 = 4611686018427387903

	tcpFrameBufSize     = 1536
	coalescedReqBufSize = 4096
)

var (
	tcpFrameBufPool = sync.Pool{
		New: func() any {
			var b [tcpFrameBufSize]byte
			return &b
		},
	}
	coalescedReqBufPool = sync.Pool{
		New: func() any {
			var b [coalescedReqBufSize]byte
			return &b
		},
	}
)

// readVarintFromFirst decodes a QUIC varint whose leading byte has already been
// read, reading any remaining bytes into scratch (which must have len >= 7 and
// belong to a pooled buffer so io.ReadFull does not escape a stack slice).
func readVarintFromFirst(r io.Reader, first byte, scratch []byte) (uint64, error) {
	l := 1 << (first >> 6)
	v := uint64(first & 0x3f)
	if l == 1 {
		return v, nil
	}
	if br, ok := r.(io.ByteReader); ok {
		for range l - 1 {
			b, err := br.ReadByte()
			if err != nil {
				return 0, err
			}
			v = (v << 8) | uint64(b)
		}
		return v, nil
	}
	if _, err := io.ReadFull(r, scratch[:l-1]); err != nil {
		return 0, err
	}
	for _, b := range scratch[:l-1] {
		v = (v << 8) | uint64(b)
	}
	return v, nil
}

// readVarint reads a QUIC varint without allocating a quicvarint.NewReader
// wrapper or a 1-byte heap buffer when r does not implement io.ByteReader
// (such as *utils.QStream / *quic.Stream). scratch must have len >= 8.
func readVarint(r io.Reader, scratch []byte) (uint64, error) {
	if br, ok := r.(io.ByteReader); ok {
		return quicvarint.Read(br)
	}
	if _, err := io.ReadFull(r, scratch[:1]); err != nil {
		return 0, err
	}
	return readVarintFromFirst(r, scratch[0], scratch[1:8])
}

func discardBytes(r io.Reader, n int, scratch []byte) error {
	for n > 0 {
		chunk := min(n, len(scratch))
		if _, err := io.ReadFull(r, scratch[:chunk]); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

func readPayloadAndPadding(r io.Reader, nPayload int, buf []byte) (string, error) {
	if _, err := io.ReadFull(r, buf[:nPayload+1]); err != nil {
		return "", err
	}
	paddingLen, err := readVarintFromFirst(r, buf[nPayload], buf[nPayload+1:nPayload+8])
	if err != nil {
		return "", err
	}
	if paddingLen > MaxPaddingLength {
		return "", errors.ProtocolError{Message: "invalid padding length"}
	}
	nPad := int(paddingLen)
	if nPayload+nPad <= len(buf) {
		if nPad > 0 {
			if _, err := io.ReadFull(r, buf[nPayload:nPayload+nPad]); err != nil {
				return "", err
			}
		}
		return string(buf[:nPayload]), nil
	}
	s := string(buf[:nPayload])
	if err := discardBytes(r, nPad, buf); err != nil {
		return "", err
	}
	return s, nil
}

// TCPRequest format:
// 0x401 (QUIC varint)
// Address length (QUIC varint)
// Address (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

func ReadTCPRequest(r io.Reader) (string, error) {
	bufp := tcpFrameBufPool.Get().(*[tcpFrameBufSize]byte)
	defer tcpFrameBufPool.Put(bufp)

	addrLen, err := readVarint(r, bufp[:8])
	if err != nil {
		return "", err
	}
	if addrLen == 0 || addrLen > MaxAddressLength {
		return "", errors.ProtocolError{Message: "invalid address length"}
	}
	nAddr := int(addrLen)
	if nAddr+8 <= tcpFrameBufSize {
		return readPayloadAndPadding(r, nAddr, bufp[:])
	}
	if nAddr+8 <= coalescedReqBufSize {
		largep := coalescedReqBufPool.Get().(*[coalescedReqBufSize]byte)
		defer coalescedReqBufPool.Put(largep)
		return readPayloadAndPadding(r, nAddr, largep[:])
	}
	buf := make([]byte, nAddr+8)
	return readPayloadAndPadding(r, nAddr, buf)
}

func tcpRequestSize(addrLen, paddingLen int) int {
	return int(quicvarint.Len(FrameTypeTCPRequest)) +
		int(quicvarint.Len(uint64(addrLen))) + addrLen +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
}

func putTCPRequest(dst []byte, addr string, paddingLen int) int {
	i := varintPut(dst, FrameTypeTCPRequest)
	i += varintPut(dst[i:], uint64(len(addr)))
	i += copy(dst[i:], addr)
	i += varintPut(dst[i:], uint64(paddingLen))
	fillRandomPadding(dst[i : i+paddingLen])
	return i + paddingLen
}

func WriteTCPRequest(w io.Writer, addr string) error {
	paddingLen := tcpRequestPadding.randLen()
	sz := tcpRequestSize(len(addr), paddingLen)
	if sz <= tcpFrameBufSize {
		bufp := tcpFrameBufPool.Get().(*[tcpFrameBufSize]byte)
		n := putTCPRequest(bufp[:sz], addr, paddingLen)
		_, err := w.Write(bufp[:n])
		tcpFrameBufPool.Put(bufp)
		return err
	}
	buf := make([]byte, sz)
	n := putTCPRequest(buf, addr, paddingLen)
	_, err := w.Write(buf[:n])
	return err
}

// WriteTCPRequestCoalesced encodes [TCPRequest(addr) || payload] and writes
// both in a single w.Write call. It returns the number of payload bytes
// written and any unwritten suffix of the TCPRequest frame if w.Write stopped
// before completing the request header.
func WriteTCPRequestCoalesced(w io.Writer, addr string, payload []byte) (payloadWritten int, unsentReq []byte, err error) {
	paddingLen := tcpRequestPadding.randLen()
	reqLen := tcpRequestSize(len(addr), paddingLen)
	total := reqLen + len(payload)
	if total <= coalescedReqBufSize {
		bufp := coalescedReqBufPool.Get().(*[coalescedReqBufSize]byte)
		putTCPRequest(bufp[:reqLen], addr, paddingLen)
		copy(bufp[reqLen:total], payload)
		nw, err := w.Write(bufp[:total])
		if nw < 0 {
			nw = 0
		}
		if nw < reqLen {
			unsent := make([]byte, reqLen-nw)
			copy(unsent, bufp[nw:reqLen])
			coalescedReqBufPool.Put(bufp)
			return 0, unsent, err
		}
		coalescedReqBufPool.Put(bufp)
		return min(len(payload), nw-reqLen), nil, err
	}
	buf := make([]byte, total)
	putTCPRequest(buf[:reqLen], addr, paddingLen)
	copy(buf[reqLen:], payload)
	nw, err := w.Write(buf)
	if nw < 0 {
		nw = 0
	}
	if nw < reqLen {
		return 0, buf[nw:reqLen], err
	}
	return min(len(payload), nw-reqLen), nil, err
}

// TCPResponse format:
// Status (byte, 0=ok, 1=error)
// Message length (QUIC varint)
// Message (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

func ReadTCPResponse(r io.Reader) (bool, string, error) {
	bufp := tcpFrameBufPool.Get().(*[tcpFrameBufSize]byte)
	defer tcpFrameBufPool.Put(bufp)

	if _, err := io.ReadFull(r, bufp[:2]); err != nil {
		return false, "", err
	}
	ok := bufp[0] == 0
	msgLen, err := readVarintFromFirst(r, bufp[1], bufp[2:9])
	if err != nil {
		return false, "", err
	}
	if msgLen > MaxMessageLength {
		return false, "", errors.ProtocolError{Message: "invalid message length"}
	}
	nMsg := int(msgLen)
	if nMsg == 0 {
		paddingLen, err := readVarint(r, bufp[:8])
		if err != nil {
			return false, "", err
		}
		if paddingLen > MaxPaddingLength {
			return false, "", errors.ProtocolError{Message: "invalid padding length"}
		}
		if err := discardBytes(r, int(paddingLen), bufp[:]); err != nil {
			return false, "", err
		}
		return ok, "", nil
	}
	if nMsg+8 <= tcpFrameBufSize {
		msg, err := readPayloadAndPadding(r, nMsg, bufp[:])
		if err != nil {
			return false, "", err
		}
		return ok, msg, nil
	}
	if nMsg+8 <= coalescedReqBufSize {
		largep := coalescedReqBufPool.Get().(*[coalescedReqBufSize]byte)
		defer coalescedReqBufPool.Put(largep)
		msg, err := readPayloadAndPadding(r, nMsg, largep[:])
		if err != nil {
			return false, "", err
		}
		return ok, msg, nil
	}
	buf := make([]byte, nMsg+8)
	msg, err := readPayloadAndPadding(r, nMsg, buf)
	if err != nil {
		return false, "", err
	}
	return ok, msg, nil
}

func putTCPResponse(dst []byte, ok bool, msg string, paddingLen int) int {
	if ok {
		dst[0] = 0
	} else {
		dst[0] = 1
	}
	i := 1
	i += varintPut(dst[i:], uint64(len(msg)))
	i += copy(dst[i:], msg)
	i += varintPut(dst[i:], uint64(paddingLen))
	fillRandomPadding(dst[i : i+paddingLen])
	return i + paddingLen
}

func WriteTCPResponse(w io.Writer, ok bool, msg string) error {
	paddingLen := tcpResponsePadding.randLen()
	msgLen := len(msg)
	sz := 1 + int(quicvarint.Len(uint64(msgLen))) + msgLen +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
	if sz <= tcpFrameBufSize {
		bufp := tcpFrameBufPool.Get().(*[tcpFrameBufSize]byte)
		n := putTCPResponse(bufp[:sz], ok, msg, paddingLen)
		_, err := w.Write(bufp[:n])
		tcpFrameBufPool.Put(bufp)
		return err
	}
	buf := make([]byte, sz)
	n := putTCPResponse(buf, ok, msg, paddingLen)
	_, err := w.Write(buf[:n])
	return err
}

// UDPMessage format:
// Session ID (uint32 BE)
// Packet ID (uint16 BE)
// Fragment ID (uint8)
// Fragment count (uint8)
// Address length (QUIC varint)
// Address (bytes)
// Data...

type UDPMessage struct {
	SessionID uint32 // 4
	PacketID  uint16 // 2
	FragID    uint8  // 1
	FragCount uint8  // 1
	Addr      string // varint + bytes
	Data      []byte
}

func (m *UDPMessage) HeaderSize() int {
	lAddr := len(m.Addr)
	return 4 + 2 + 1 + 1 + int(quicvarint.Len(uint64(lAddr))) + lAddr
}

func (m *UDPMessage) Size() int {
	return m.HeaderSize() + len(m.Data)
}

func (m *UDPMessage) Serialize(buf []byte) int {
	// Make sure the buffer is big enough
	if len(buf) < m.Size() {
		return -1
	}
	binary.BigEndian.PutUint32(buf, m.SessionID)
	binary.BigEndian.PutUint16(buf[4:], m.PacketID)
	buf[6] = m.FragID
	buf[7] = m.FragCount
	i := varintPut(buf[8:], uint64(len(m.Addr)))
	i += copy(buf[8+i:], m.Addr)
	i += copy(buf[8+i:], m.Data)
	return 8 + i
}

func ParseUDPMessage(msg []byte) (*UDPMessage, error) {
	return ParseUDPMessageReuseAddr(msg, "")
}

// ParseUDPMessageReuseAddr is like ParseUDPMessage, but uses lastAddr as the
// address when the two are equal, instead of allocating a new string.
func ParseUDPMessageReuseAddr(msg []byte, lastAddr string) (*UDPMessage, error) {
	if len(msg) == 0 {
		return nil, io.EOF
	}
	if len(msg) < 8 {
		return nil, io.ErrUnexpectedEOF
	}
	lAddr, n, err := quicvarint.Parse(msg[8:])
	if err != nil {
		return nil, err
	}
	if lAddr == 0 || lAddr > MaxMessageLength {
		return nil, errors.ProtocolError{Message: "invalid address length"}
	}
	bs := msg[8+n:]
	if len(bs) <= int(lAddr) {
		// We use <= instead of < here as we expect at least one byte of data after the address
		return nil, errors.ProtocolError{Message: "invalid message length"}
	}
	m := &UDPMessage{
		SessionID: binary.BigEndian.Uint32(msg),
		PacketID:  binary.BigEndian.Uint16(msg[4:]),
		FragID:    msg[6],
		FragCount: msg[7],
		Data:      bs[lAddr:],
	}
	if string(bs[:lAddr]) == lastAddr {
		m.Addr = lastAddr
	} else {
		m.Addr = string(bs[:lAddr])
	}
	return m, nil
}

// varintPut is like quicvarint.Append, but instead of appending to a slice,
// it writes to a fixed-size buffer. Returns the number of bytes written.
func varintPut(b []byte, i uint64) int {
	if i <= maxVarInt1 {
		b[0] = uint8(i)
		return 1
	}
	if i <= maxVarInt2 {
		b[0] = uint8(i>>8) | 0x40
		b[1] = uint8(i)
		return 2
	}
	if i <= maxVarInt4 {
		b[0] = uint8(i>>24) | 0x80
		b[1] = uint8(i >> 16)
		b[2] = uint8(i >> 8)
		b[3] = uint8(i)
		return 4
	}
	if i <= maxVarInt8 {
		b[0] = uint8(i>>56) | 0xc0
		b[1] = uint8(i >> 48)
		b[2] = uint8(i >> 40)
		b[3] = uint8(i >> 32)
		b[4] = uint8(i >> 24)
		b[5] = uint8(i >> 16)
		b[6] = uint8(i >> 8)
		b[7] = uint8(i)
		return 8
	}
	panic(fmt.Sprintf("%#x doesn't fit into 62 bits", i))
}
