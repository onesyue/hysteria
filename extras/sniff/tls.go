package sniff

import (
	"encoding/binary"
	"io"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

// readClientHello reads TLS records from r until it has a ClientHello, which can be
// fragmented across records, and returns its body.
func readClientHello(r io.Reader) []byte {
	var stream []byte
	var header [5]byte
	remaining := sniffMaxTCPBytes
	for remaining >= len(header) {
		if _, err := io.ReadFull(r, header[:]); err != nil || header[0] != 0x16 || header[1] != 0x03 {
			return nil
		}
		// Validate the plaintext record and the wire budget before allocating.
		n := int(binary.BigEndian.Uint16(header[3:]))
		remaining -= len(header) + n
		if n == 0 || n > 1<<14 || remaining < 0 {
			return nil
		}
		start := len(stream)
		stream = slices.Grow(stream, n)[:start+n]
		if _, err := io.ReadFull(r, stream[start:]); err != nil {
			return nil
		}
		if hello, more := clientHello(stream); !more {
			return hello
		}
	}
	return nil
}

// clientHello returns the body of the ClientHello message at the start of a TLS handshake stream.
// more reports that the stream is too short to tell.
func clientHello(stream []byte) (hello []byte, more bool) {
	if len(stream) < 4 {
		return nil, true
	}
	if stream[0] != 1 { // client_hello
		return nil, false
	}
	n := int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3])
	if len(stream) < 4+n {
		return nil, true
	}
	return stream[4 : 4+n], false
}

// serverName returns the host_name in the server_name extension of a ClientHello body.
func serverName(hello []byte) string {
	s := cryptobyte.String(hello)
	var skipped, exts cryptobyte.String
	if !s.Skip(2+32) || // legacy_version, random
		!s.ReadUint8LengthPrefixed(&skipped) || len(skipped) > 32 || // legacy_session_id
		!s.ReadUint16LengthPrefixed(&skipped) || skipped.Empty() || len(skipped)%2 != 0 || // cipher_suites
		!s.ReadUint8LengthPrefixed(&skipped) || skipped.Empty() || // legacy_compression_methods
		!s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return ""
	}
	var host string
	var seenSNI bool
	for !exts.Empty() {
		var typ uint16
		var ext, names cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&ext) {
			return ""
		}
		if typ != 0 { // server_name
			continue
		}
		if seenSNI || !ext.ReadUint16LengthPrefixed(&names) || !ext.Empty() {
			return ""
		}
		seenSNI = true
		for !names.Empty() {
			var nameType uint8
			var name cryptobyte.String
			if !names.ReadUint8(&nameType) || !names.ReadUint16LengthPrefixed(&name) {
				return ""
			}
			if nameType == 0 { // host_name
				if host != "" || !isDomain(string(name)) {
					return ""
				}
				host = string(name)
			}
		}
	}
	return host
}
