package obfs

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/blake2b"
)

func TestSalamanderObfuscator(t *testing.T) {
	o, _ := newSalamanderObfuscator([]byte("average_password"))
	in := make([]byte, 1200)
	oOut := make([]byte, 2048)
	dOut := make([]byte, 2048)
	for i := 0; i < 1000; i++ {
		_, _ = rand.Read(in)
		n := o.Obfuscate(in, oOut)
		assert.Equal(t, len(in)+smSaltLen, n)
		n = o.Deobfuscate(oOut[:n], dOut)
		assert.Equal(t, len(in), n)
		assert.Equal(t, in, dOut[:n])
	}
}

func TestSalamanderPSKOwnership(t *testing.T) {
	for size := range smPSKMinLen {
		if conn, err := WrapPacketConnSalamander(fakePlainConn{}, make([]byte, size)); conn != nil || err != ErrPSKTooShort {
			t.Fatalf("PSK size %d: got (%v, %v)", size, conn, err)
		}
	}

	// The caller can reuse both the key and its spare capacity after construction.
	storage := bytes.Repeat([]byte{0xab}, smPSKMinLen+smSaltLen)
	o, err := newSalamanderObfuscator(storage[:smPSKMinLen])
	if err != nil {
		t.Fatal(err)
	}
	peer, err := newSalamanderObfuscator(bytes.Clone(storage[:smPSKMinLen]))
	if err != nil {
		t.Fatal(err)
	}
	clear(storage[:smPSKMinLen])
	before := bytes.Clone(storage)
	plain := []byte{1, 2, 3}
	wire := make([]byte, len(plain)+smSaltLen)
	out := make([]byte, len(plain))
	if o.Obfuscate(plain, wire) != len(wire) || peer.Deobfuscate(wire, out) != len(plain) || !bytes.Equal(out, plain) {
		t.Fatal("mutating caller storage changed the key")
	}
	if !bytes.Equal(storage, before) {
		t.Fatal("salt overwrote caller storage")
	}
}

func FuzzSalamanderBuffers(f *testing.F) {
	for _, size := range []int{0, 1, 31, 32, 33, 1200, udpBufferSize - smSaltLen} {
		f.Add(bytes.Repeat([]byte{0x5a}, size))
	}
	o, err := newSalamanderObfuscator([]byte{1, 2, 3, 4})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, plain []byte) {
		if len(plain) > udpBufferSize-smSaltLen {
			return
		}
		original := bytes.Clone(plain)
		size := len(plain) + smSaltLen
		wire := bytes.Repeat([]byte{0xaa}, size+1)
		before := bytes.Clone(wire)
		if n := o.Obfuscate(plain, wire[:size-1]); n != 0 || !bytes.Equal(wire, before) {
			t.Fatal("short encode buffer modified")
		}
		if n := o.Obfuscate(plain, wire[:size]); n != size || wire[size] != 0xaa || !bytes.Equal(plain, original) {
			t.Fatal("bad encode length, guard or input")
		}
		before = bytes.Clone(wire)
		out := bytes.Repeat([]byte{0xbb}, len(plain)+1)
		untouched := bytes.Clone(out)
		if len(plain) > 0 {
			if n := o.Deobfuscate(wire[:size], out[:len(plain)-1]); n != 0 || !bytes.Equal(out, untouched) {
				t.Fatal("short decode buffer modified")
			}
		}
		if n := o.Deobfuscate(wire[:size], out[:len(plain)]); n != len(plain) || !bytes.Equal(out[:n], original) ||
			out[n] != 0xbb || !bytes.Equal(wire, before) {
			t.Fatal("bad round trip, guard or wire input")
		}
	})
}

// Compare with the byte-wise wire definition independently of the optimized
// send and receive paths, especially where the digest repeats.
func TestSalamanderWireCompatibility(t *testing.T) {
	password := []byte("test password")
	o, err := newSalamanderObfuscator(password)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 1192, 1200, udpBufferSize - smSaltLen} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i)
		}
		wire := bytes.Repeat([]byte{0xaa}, size+smSaltLen+1)
		n := o.Obfuscate(plain, wire)
		if n != size+smSaltLen || wire[n] != 0xaa {
			t.Fatalf("size %d: unexpected output length or overwritten sentinel", size)
		}
		key := blake2b.Sum256(append(bytes.Clone(password), wire[:smSaltLen]...))
		for i, b := range plain {
			if wire[smSaltLen+i] != b^key[i%len(key)] {
				t.Fatalf("size %d: wire byte %d differs", size, i)
			}
		}
		decoded := bytes.Repeat([]byte{0xaa}, size+1)
		if o.Deobfuscate(wire[:n], decoded) != size || !bytes.Equal(decoded[:size], plain) || decoded[size] != 0xaa {
			t.Fatalf("size %d: unexpected decode result", size)
		}
	}
}
