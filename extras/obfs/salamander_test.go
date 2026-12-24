package obfs

import (
	"bytes"
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestObfsKeyBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
		want error
	}{
		{"nil", nil, ErrPSKTooShort},
		{"empty", []byte{}, ErrPSKTooShort},
		{"short", make([]byte, 3), ErrPSKTooShort},
		{"minimum", make([]byte, 4), nil},
		{"maximum", make([]byte, 1024), nil},
		{"too long", make([]byte, 1025), ErrPSKTooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := WrapPacketConnSalamander(fakePlainConn{}, tc.key)
			if s != nil {
				defer closeTestPacketConn(t, s)
			}
			if err != tc.want || (s == nil) != (tc.want != nil) {
				t.Errorf("Salamander returned conn=%t, err=%v, want %v", s != nil, err, tc.want)
			}
			g, err := WrapPacketConnGecko(fakePlainConn{}, GeckoOptions{Password: tc.key})
			if g != nil {
				defer closeTestPacketConn(t, g)
			}
			if err != tc.want || (g == nil) != (tc.want != nil) {
				t.Errorf("Gecko returned conn=%t, err=%v, want %v", g != nil, err, tc.want)
			}
		})
	}
}

func TestSalamanderObfuscator(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, smPSKMaxLen)
	sender, err := newSalamanderObfuscator(key)
	if err != nil {
		t.Fatal(err)
	}
	sender.RandSrc = rand.New(rand.NewSource(1))
	receiver, err := newSalamanderObfuscator(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 31, 32, 33, 1200, udpBufferSize - smSaltLen} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			plain := make([]byte, size)
			for i := range plain {
				plain[i] = byte(i + 1)
			}
			wire := make([]byte, size+smSaltLen)
			out := make([]byte, size)
			if n := sender.Obfuscate(plain, wire); n != len(wire) {
				t.Fatalf("encoded %d bytes, want %d", n, len(wire))
			}
			if n := receiver.Deobfuscate(wire, out); n != size || !bytes.Equal(out, plain) {
				t.Fatalf("bad round trip, decoded %d bytes", n)
			}
		})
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
	for _, size := range []int{0, 1, 31, 32, 33, 1200, udpBufferSize - smSaltLen, udpBufferSize - smSaltLen + 1} {
		f.Add(bytes.Repeat([]byte{0x5a}, size))
	}
	o, err := newSalamanderObfuscator([]byte{1, 2, 3, 4})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, plain []byte) {
		if len(plain) > udpBufferSize {
			return
		}
		original := bytes.Clone(plain)
		size := len(plain) + smSaltLen
		wire := bytes.Repeat([]byte{0xaa}, size+1)
		before := bytes.Clone(wire)
		if len(plain) == 0 || size > udpBufferSize {
			if n := o.Obfuscate(plain, wire); n != 0 || !bytes.Equal(wire, before) {
				t.Fatal("invalid payload encoded or output modified")
			}
			if n := o.Deobfuscate(wire[:size], original); n != 0 || !bytes.Equal(plain, original) {
				t.Fatal("invalid wire packet decoded or output modified")
			}
			return
		}
		if n := o.Obfuscate(plain, wire[:size-1]); n != 0 || !bytes.Equal(wire, before) {
			t.Fatal("short encode buffer modified")
		}
		if n := o.Obfuscate(plain, wire[:size]); n != size || wire[size] != 0xaa || !bytes.Equal(plain, original) {
			t.Fatal("bad encode length, guard or input")
		}
		before = bytes.Clone(wire)
		out := bytes.Repeat([]byte{0xbb}, len(plain)+1)
		untouched := bytes.Clone(out)
		if n := o.Deobfuscate(wire[:size], out[:len(plain)-1]); n != 0 || !bytes.Equal(out, untouched) {
			t.Fatal("short decode buffer modified")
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
	for _, size := range []int{1, 7, 8, 31, 32, 33, 63, 64, 65, 1192, 1200, udpBufferSize - smSaltLen} {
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

func TestSalamanderLockFreeDeterministicEquivalence(t *testing.T) {
	psk := []byte("thunderclap-wire-equivalence-psk")
	lockFree, err := newSalamanderObfuscator(psk)
	if err != nil {
		t.Fatal(err)
	}
	if lockFree.RandSrc != nil {
		t.Fatal("default salamanderObfuscator must use lock-free RandSrc == nil path")
	}
	detA, err := newSalamanderObfuscator(psk)
	if err != nil {
		t.Fatal(err)
	}
	detA.RandSrc = rand.New(rand.NewSource(42))
	detB, err := newSalamanderObfuscator(psk)
	if err != nil {
		t.Fatal(err)
	}
	detB.RandSrc = rand.New(rand.NewSource(42))

	for _, size := range []int{1, 7, 31, 32, 33, 64, 255, 256, 257, 512, 1200, 1350, smMaxPayload} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i*13 + 7)
		}
		wireA := make([]byte, size+smSaltLen)
		wireB := make([]byte, size+smSaltLen)
		if detA.Obfuscate(plain, wireA) != len(wireA) || detB.Obfuscate(plain, wireB) != len(wireB) {
			t.Fatalf("size %d: deterministic obfuscation failed", size)
		}
		if !bytes.Equal(wireA, wireB) {
			t.Fatalf("size %d: deterministic RandSrc frames diverged", size)
		}
		out := make([]byte, size)
		if lockFree.Deobfuscate(wireA, out) != size || !bytes.Equal(out, plain) {
			t.Fatalf("size %d: lock-free Deobfuscate failed on deterministic frame", size)
		}

		wireLF := make([]byte, size+smSaltLen)
		if lockFree.Obfuscate(plain, wireLF) != len(wireLF) {
			t.Fatalf("size %d: lock-free Obfuscate failed", size)
		}
		key := blake2b.Sum256(append(bytes.Clone(psk), wireLF[:smSaltLen]...))
		for i, b := range plain {
			if wireLF[smSaltLen+i] != b^key[i%smKeyLen] {
				t.Fatalf("size %d: lock-free wire byte %d mismatch", size, i)
			}
		}
		clear(out)
		if detA.Deobfuscate(wireLF, out) != size || !bytes.Equal(out, plain) {
			t.Fatalf("size %d: deterministic peer failed to decode lock-free frame", size)
		}
	}

	plain1350 := bytes.Repeat([]byte{0x5c}, 1350)
	wire1350 := make([]byte, 1350+smSaltLen)
	out1350 := make([]byte, 1350)
	if allocs := testing.AllocsPerRun(1000, func() {
		if lockFree.Obfuscate(plain1350, wire1350) != len(wire1350) {
			t.Fatal("Obfuscate failed")
		}
		if lockFree.Deobfuscate(wire1350, out1350) != len(out1350) {
			t.Fatal("Deobfuscate failed")
		}
	}); allocs != 0 {
		t.Fatalf("expected 0 allocs/op on lock-free path, got %v", allocs)
	}

	// Verify direct struct literal fallback when len(PSK) > smPSKMaxLen.
	oversized := &salamanderObfuscator{PSK: bytes.Repeat([]byte{0x7e}, smPSKMaxLen+64)}
	if oversized.Obfuscate(plain1350, wire1350) != len(wire1350) ||
		oversized.Deobfuscate(wire1350, out1350) != len(out1350) ||
		!bytes.Equal(out1350, plain1350) {
		t.Fatal("oversized PSK fallback round-trip failed")
	}
}

func TestSalamanderLockFreeConcurrentRace(t *testing.T) {
	shared, err := newSalamanderObfuscator([]byte("concurrent-lock-free-shared-psk"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			size := 31 + (g*97)%1350
			plain := make([]byte, size)
			for i := range plain {
				plain[i] = byte(g + i)
			}
			wire := make([]byte, size+smSaltLen)
			decoded := make([]byte, size)
			for range 500 {
				if n := shared.Obfuscate(plain, wire); n != len(wire) {
					t.Errorf("Obfuscate = %d, want %d", n, len(wire))
					return
				}
				if n := shared.Deobfuscate(wire, decoded); n != size || !bytes.Equal(decoded, plain) {
					t.Errorf("Deobfuscate mismatch at size %d", size)
					return
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkSalamanderObfuscatorParallel(b *testing.B) {
	o, err := newSalamanderObfuscator([]byte("parallel-benchmark-psk"))
	if err != nil {
		b.Fatal(err)
	}
	seedPlain := bytes.Repeat([]byte{0xa5}, 1350)
	seedWire := make([]byte, len(seedPlain)+smSaltLen)
	if o.Obfuscate(seedPlain, seedWire) != len(seedWire) {
		b.Fatal("seed obfuscate failed")
	}
	b.Run("Obfuscate_1350", func(b *testing.B) {
		b.SetBytes(int64(len(seedPlain)))
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			plain := bytes.Clone(seedPlain)
			wire := make([]byte, len(plain)+smSaltLen)
			for pb.Next() {
				if o.Obfuscate(plain, wire) != len(wire) {
					b.Fatal("Obfuscate failed")
				}
			}
		})
	})
	b.Run("Deobfuscate_1350", func(b *testing.B) {
		b.SetBytes(int64(len(seedPlain)))
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			wire := bytes.Clone(seedWire)
			plain := make([]byte, len(seedPlain))
			for pb.Next() {
				if o.Deobfuscate(wire, plain) != len(plain) {
					b.Fatal("Deobfuscate failed")
				}
			}
		})
	})
}
