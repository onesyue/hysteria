package sniff

import (
	"encoding/binary"
	"slices"
	"testing"
)

func TestServerNameTruncation(t *testing.T) {
	vector := func(data []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	}
	// Version, random, empty session ID, one cipher and null compression.
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
	hello := func(exts []byte) []byte {
		return append(body, vector(exts)...)
	}
	sni := func(ext []byte) []byte {
		return append([]byte{0, 0}, vector(ext)...)
	}
	const host = "match.test"
	name := slices.Clip(append([]byte{0}, vector([]byte(host))...))
	valid := slices.Clip(sni(vector(name)))
	full := hello(valid)
	if serverName(full) != host {
		t.Fatal("complete name missed")
	}
	if serverName(append(full, 0)) != "" {
		t.Fatal("inconsistent extension list size")
	}
	for i := range full {
		if serverName(full[:i]) != "" {
			t.Fatalf("matched truncated body of length %d", i)
		}
	}
	for _, tc := range []struct {
		name string
		exts []byte
		want string
	}{
		{"complete later extension", append(valid, 0, 23, 0, 0), host},
		{"complete later name", sni(vector(append(name, 1, 0, 1, 'x'))), host},
		{"later SNI", append(valid, sni(vector([]byte{0, 0, 1, 'x'}))...), host},
		{"short later SNI", append(valid, 0, 0, 0, 1, 0), ""},
		{"short name header", sni(vector(append(name, 1))), ""},
		{"short name data", sni(vector(append(name, 1, 0, 2, 'x'))), ""},
		{"short extension header", append(valid, 0), ""},
		{"short extension data", append(valid, 0, 23, 0, 1), ""},
		{"inconsistent list size", sni(append(vector(name), 1)), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if serverName(hello(tc.exts)) != tc.want {
				t.Fatal("unexpected name selection")
			}
		})
	}
}
