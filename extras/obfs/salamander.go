package obfs

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math/rand"
	randv2 "math/rand/v2"
	"net"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const (
	smPSKMinLen = 4
	smPSKMaxLen = 1024 // Bound the key copied at setup and hashed for every packet.
	smSaltLen   = 8
	smKeyLen    = blake2b.Size256

	smMaxPayload = udpBufferSize - smSaltLen
)

var _ obfuscator = (*salamanderObfuscator)(nil)

var (
	ErrPSKTooShort = fmt.Errorf("PSK must be at least %d bytes", smPSKMinLen)
	ErrPSKTooLong  = fmt.Errorf("PSK must be at most %d bytes", smPSKMaxLen)
)

// salamanderObfuscator is an obfuscator that obfuscates each packet with
// the BLAKE2b-256 hash of a pre-shared key combined with a random salt.
// Packet format: [8-byte salt][payload]
type salamanderObfuscator struct {
	PSK     []byte
	RandSrc *rand.Rand

	lk sync.Mutex
}

func newSalamanderObfuscator(psk []byte) (*salamanderObfuscator, error) {
	if len(psk) < smPSKMinLen {
		return nil, ErrPSKTooShort
	}
	if len(psk) > smPSKMaxLen {
		return nil, ErrPSKTooLong
	}
	pskCopy := make([]byte, len(psk))
	copy(pskCopy, psk)
	return &salamanderObfuscator{
		PSK: pskCopy,
	}, nil
}

// WrapPacketConnSalamander wraps conn with Salamander obfuscation: each
// outbound packet is XOR'd with BLAKE2b-256(PSK || random salt) and the
// 8-byte salt is prepended on the wire. The PSK must be 4 to 1024 bytes.
// Empty writes are ignored. Payloads larger than 2040 bytes return
// io.ErrShortBuffer. Reads discard frames that do not fit the caller's
// buffer, and an empty read buffer returns io.ErrShortBuffer immediately.
func WrapPacketConnSalamander(conn net.PacketConn, psk []byte) (net.PacketConn, error) {
	ob, err := newSalamanderObfuscator(psk)
	if err != nil {
		return nil, err
	}
	return wrapPacketConn(conn, ob), nil
}

func (o *salamanderObfuscator) Obfuscate(in, out []byte) int {
	if len(in) == 0 || len(in) > smMaxPayload || len(in) > len(out)-smSaltLen {
		return 0
	}
	outLen := len(in) + smSaltLen
	if o.RandSrc == nil {
		binary.LittleEndian.PutUint64(out[:smSaltLen], randv2.Uint64())
	} else {
		o.lk.Lock()
		_, _ = o.RandSrc.Read(out[:smSaltLen])
		o.lk.Unlock()
	}
	key := o.key(out[:smSaltLen])
	xorPacket(out[smSaltLen:outLen], in, &key)
	return outLen
}

func (o *salamanderObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - smSaltLen
	if outLen <= 0 || outLen > smMaxPayload || len(out) < outLen {
		return 0
	}
	key := o.key(in[:smSaltLen])
	xorPacket(out[:outLen], in[smSaltLen:], &key)
	return outLen
}

func (o *salamanderObfuscator) key(salt []byte) [smKeyLen]byte {
	pskLen := len(o.PSK)
	if pskLen <= smPSKMaxLen {
		var keyBuf [smPSKMaxLen + smSaltLen]byte
		copy(keyBuf[:pskLen], o.PSK)
		copy(keyBuf[pskLen:pskLen+smSaltLen], salt[:smSaltLen])
		return blake2b.Sum256(keyBuf[:pskLen+smSaltLen])
	}
	buf := make([]byte, pskLen+smSaltLen)
	copy(buf, o.PSK)
	copy(buf[pskLen:], salt[:smSaltLen])
	return blake2b.Sum256(buf)
}

// xorPacket expands the 32-byte digest 8x on the stack and XORs the packet in
// 256-byte SIMD chunks.
func xorPacket(out, in []byte, key *[smKeyLen]byte) {
	if len(in) <= smKeyLen {
		subtle.XORBytes(out, in, key[:len(in)])
		return
	}
	var key256 [256]byte
	copy(key256[0:32], key[:])
	copy(key256[32:64], key256[0:32])
	copy(key256[64:128], key256[0:64])
	copy(key256[128:256], key256[0:128])
	for len(in) >= len(key256) {
		subtle.XORBytes(out[:len(key256)], in[:len(key256)], key256[:])
		out, in = out[len(key256):], in[len(key256):]
	}
	if len(in) > 0 {
		subtle.XORBytes(out, in, key256[:len(in)])
	}
}
