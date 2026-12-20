package sniff

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestServerNameFraming(t *testing.T) {
	vector := func(data string) string {
		return string([]byte{byte(len(data) >> 8), byte(len(data))}) + data
	}
	sni := func(names string) string { return "\x00\x00" + vector(vector(names)) }
	name := "\x00" + vector("valid.test")
	// Version, random, empty session ID, one cipher suite and null compression.
	header := "\x03\x03" + strings.Repeat("\x00", 32)
	prefix := header + "\x00\x00\x02\x13\x01\x01\x00"
	for _, tc := range []struct {
		name, fields string
	}{
		{"oversize session ID", "\x21" + strings.Repeat("s", 33) + "\x00\x02\x13\x01\x01\x00"},
		{"empty cipher suites", "\x00\x00\x00\x01\x00"},
		{"partial cipher suite", "\x00\x00\x01\x13\x01\x00"},
		{"empty compression methods", "\x00\x00\x02\x13\x01\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Empty(t, serverName([]byte(header+tc.fields+vector(sni(name)))))
		})
	}
	for _, tc := range []struct {
		name, extensions, want string
	}{
		{"valid", vector(sni(name) + "\x00\x15\x00\x00"), "valid.test"},
		{"duplicate name", vector(sni(name + name)), ""},
		{"duplicate extension", vector(sni("\x01"+vector("unknown")) + sni(name)), ""},
		{"port in SNI", vector(sni("\x00" + vector("valid.test:443"))), ""},
		{"partial next name", vector(sni(name + "\x00")), ""},
		{"partial next extension", vector(sni(name) + "\x00"), ""},
		{"trailing SNI data", vector("\x00\x00" + vector(vector(name)+"x")), ""},
		{"trailing hello data", vector(sni(name)) + "x", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, serverName([]byte(prefix+tc.extensions)))
		})
	}
}
