package sniff

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/apernet/quic-go"
)

func TestCheckPortBounds(t *testing.T) {
	s := &Sniffer{RewriteDomain: true}
	for _, p := range []string{"0", "-1", "65536", "65537"} {
		if s.Check(false, "example.test:"+p) || s.Check(true, "example.test:"+p) {
			t.Fatal("accepted invalid port")
		}
	}
	if !s.Check(true, "example.test:65535") {
		t.Fatal("maximum port rejected")
	}
}

func lengthPrefixed(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func helloBody(exts []byte) []byte {
	prefix := append(make([]byte, 34), 0, 0, 2, 0x13, 1, 1, 0)
	return append(prefix, lengthPrefixed(exts)...)
}

func sniExtension(names []byte) []byte {
	return append([]byte{0, 0}, lengthPrefixed(lengthPrefixed(names))...)
}

func TestServerNameRequiresCompleteHello(t *testing.T) {
	name := append([]byte{0}, lengthPrefixed([]byte("example.test"))...)
	ext := sniExtension(name)
	hello := helloBody(ext)
	if serverName(hello) != "example.test" {
		t.Fatal("valid server name rejected")
	}
	for i := range len(hello) {
		if serverName(hello[:i]) != "" {
			t.Fatal("accepted truncated hello")
		}
	}
	for _, invalid := range [][]byte{
		append(slices.Clone(hello), 0),
		helloBody(append(slices.Clone(ext), 0)),
		helloBody(append(slices.Clone(ext), ext...)),
		helloBody(sniExtension(append(slices.Clone(name), name...))),
		helloBody(sniExtension(append(slices.Clone(name), 0))),
		helloBody(sniExtension(append([]byte{0}, lengthPrefixed([]byte("example.test:80"))...))),
		helloBody([]byte{0, 0, 0, 3, 0, 0, 1}),
	} {
		if serverName(invalid) != "" {
			t.Fatal("malformed SNI accepted")
		}
	}
	for _, pos := range []int{34, 36, 39} {
		b := slices.Clone(hello)
		b[pos] = 0
		if pos == 34 {
			b[pos] = 33
		}
		if pos == 36 {
			b[pos] = 1
		}
		if serverName(b) != "" {
			t.Fatal("invalid hello vector accepted")
		}
	}
}

func TestTLSRecordBudget(t *testing.T) {
	for _, n := range []int{0, 1<<14 + 1, 65535} {
		b := binary.BigEndian.AppendUint16([]byte{0x16, 3, 3}, uint16(n))
		r := bytes.NewReader(append(b, 1, 0, 0, 0))
		if readClientHello(r) != nil || r.Len() != 4 {
			t.Fatal("read invalid record payload")
		}
	}
	// A large incomplete handshake consumes the entire wire budget in four
	// records. A fifth record must not be read, even by the standalone parser.
	input := make([]byte, sniffMaxTCPBytes)
	for i := 0; i < len(input); i += 1 << 14 {
		copy(input[i:], []byte{0x16, 3, 3, 0x3f, 0xfb})
	}
	copy(input[5:], []byte{1, 0xff, 0xff, 0xff})
	r := bytes.NewReader(append(input, 0x16, 3, 3, 0, 1, 1))
	if readClientHello(r) != nil || r.Len() != 6 {
		t.Fatal("exceeded the wire budget")
	}
}

func TestCryptoStreamOverlap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		offset     uint64
		data, want string
		valid      bool
	}{
		{"duplicate", 0, "abc", "abc", true},
		{"reordered overlap", 1, "bcd", "abcd", true},
		{"gap", 4, "e", "abc", true},
		{"large offset", 1<<62 - 1, "x", "abc", true},
		{"different prefix", 0, "xyz", "", false},
		{"partial conflict", 2, "de", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := quicCrypto{frames: []quicCryptoFrame{{tc.offset, []byte(tc.data)}, {0, []byte("abc")}}}
			got, ok := c.stream()
			if ok != tc.valid || string(got) != tc.want {
				t.Fatal("incorrect reassembly decision")
			}
		})
	}
	for _, payload := range [][]byte{{6, 0, 0}, {6, 0, 5, 1}, {6, 0, 255, 255, 255, 255, 255, 255, 255, 255}} {
		if len(appendCryptoFrames(nil, payload)) != 0 {
			t.Fatal("empty or incomplete frame retained")
		}
	}
}

func TestQUICPacketBudget(t *testing.T) {
	packets := quicGoFirstFlight(t, &quic.Config{}, "example.test", 2)
	held := slices.Repeat(packets[:1], sniffMaxUDPPackets)
	for _, batch := range [][][]byte{
		append(held, packets[1]),
		{append(slices.Clone(packets[0]), make([]byte, 65536)...), packets[1]},
	} {
		addr := "original.test:443"
		done, err := new(Sniffer).UDP(batch, &addr)
		if !done || err != nil || addr != "original.test:443" {
			t.Fatal("accepted over-budget flight")
		}
	}
}

func FuzzClientHello(f *testing.F) {
	hello := helloBody(sniExtension(append([]byte{0}, lengthPrefixed([]byte("example.test"))...)))
	f.Add(hello)
	f.Add([]byte{0x16, 3, 3, 0xff, 0xff})
	f.Add([]byte{0x16, 3, 3, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		serverName(readClientHello(r))
		if len(b)-r.Len() > sniffMaxTCPBytes {
			t.Fatal("read budget exceeded")
		}
		serverName(b)
	})
}

func FuzzQUICFrames(f *testing.F) {
	f.Add([]byte{6, 0, 3, 'a', 'b', 'c', 6, 1, 3, 'b', 'c', 'd'})
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65535 {
			return
		}
		original := slices.Clone(b)
		var c quicCrypto
		c.feed(b)
		c.frames = appendCryptoFrames(nil, b)
		stream, _ := c.stream()
		if len(stream) > len(b) || !bytes.Equal(original, b) {
			t.Fatal("invalid frame bounds or input mutation")
		}
	})
}
