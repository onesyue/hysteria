package sniff

import "testing"

func TestQUICTruncatedInput(t *testing.T) {
	// Long header, empty IDs and token, packet too short for a full sample.
	packet := append([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 19}, make([]byte, 19)...)
	for i := 0; i <= len(packet); i++ {
		var c quicCrypto
		if c.feed(packet[:i]) || len(c.stream()) != 0 {
			t.Fatalf("accepted short packet of length %d", i)
		}
	}
	// A partial second frame (including partial varints) cannot extend the first.
	first := []byte{6, 0, 1, 'a'}
	next := []byte{6, 0x40, 1, 0x40, 2, 'b', 'c'}
	for i := 0; i <= len(next); i++ {
		c := quicCrypto{frames: appendCryptoFrames(nil, append(first, next[:i]...))}
		want := "a"
		if i == len(next) {
			want = "abc"
		}
		if string(c.stream()) != want {
			t.Fatalf("incorrect reassembly at length %d", i)
		}
	}
}
