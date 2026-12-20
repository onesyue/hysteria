package obfs

import (
	"crypto/subtle"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"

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
	RandSrc *rand.Rand

	lk       sync.Mutex
	keyInput []byte // owned PSK followed by smSaltLen bytes of scratch space
}

func newSalamanderObfuscator(psk []byte) (*salamanderObfuscator, error) {
	if len(psk) < smPSKMinLen {
		return nil, ErrPSKTooShort
	}
	if len(psk) > smPSKMaxLen {
		return nil, ErrPSKTooLong
	}
	keyInput := make([]byte, len(psk)+smSaltLen)
	copy(keyInput, psk)
	return &salamanderObfuscator{
		RandSrc:  rand.New(rand.NewSource(time.Now().UnixNano())),
		keyInput: keyInput,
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
	o.lk.Lock()
	_, _ = o.RandSrc.Read(out[:smSaltLen])
	key := o.keyLocked(out[:smSaltLen])
	o.lk.Unlock()
	xorPacket(out[smSaltLen:outLen], in, &key)
	return outLen
}

func (o *salamanderObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - smSaltLen
	if outLen <= 0 || outLen > smMaxPayload || len(out) < outLen {
		return 0
	}
	o.lk.Lock()
	key := o.keyLocked(in[:smSaltLen])
	o.lk.Unlock()
	xorPacket(out[:outLen], in[smSaltLen:], &key)
	return outLen
}

func (o *salamanderObfuscator) keyLocked(salt []byte) [smKeyLen]byte {
	copy(o.keyInput[len(o.keyInput)-smSaltLen:], salt)
	return blake2b.Sum256(o.keyInput)
}

// xorPacket applies the same digest to each consecutive block of the packet.
func xorPacket(out, in []byte, key *[smKeyLen]byte) {
	for len(in) >= smKeyLen {
		subtle.XORBytes(out[:smKeyLen], in[:smKeyLen], key[:])
		out, in = out[smKeyLen:], in[smKeyLen:]
	}
	subtle.XORBytes(out, in, key[:len(in)])
}
