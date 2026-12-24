package obfs

import (
	"fmt"
	"testing"
)

func BenchmarkSalamanderObfuscator_Obfuscate(b *testing.B) {
	benchmarkSalamander(b, false)
}

func BenchmarkSalamanderObfuscator_Deobfuscate(b *testing.B) {
	benchmarkSalamander(b, true)
}

func benchmarkSalamander(b *testing.B, decode bool) {
	for _, size := range []int{31, 32, 33, 1200, 1452, udpBufferSize - smSaltLen} {
		b.Run(fmt.Sprintf("payload=%d", size), func(b *testing.B) {
			o, err := newSalamanderObfuscator([]byte{1, 2, 3, 4})
			if err != nil {
				b.Fatal(err)
			}
			plain := make([]byte, size)
			wire := make([]byte, size+smSaltLen)
			if n := o.Obfuscate(plain, wire); n != len(wire) {
				b.Fatalf("invalid frame length %d", n)
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			if decode {
				for b.Loop() {
					if o.Deobfuscate(wire, plain) != size {
						b.Fatal("decode failed")
					}
				}
			} else {
				for b.Loop() {
					if o.Obfuscate(plain, wire) != len(wire) {
						b.Fatal("encode failed")
					}
				}
			}
		})
	}
}
