package sniff

import (
	"io"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// readClientHello reads TLS records from r until it has a ClientHello, which can be
// fragmented across records, and returns its body.
func readClientHello(r io.Reader) []byte {
	var stream []byte
	header := make([]byte, 5)
	for {
		if _, err := io.ReadFull(r, header); err != nil || header[0] != 0x16 || header[1] != 0x03 {
			return nil
		}
		n := int(header[3])<<8 | int(header[4])
		if n == 0 || n > 1<<14 { // TLSPlaintext handshake fragment
			return nil
		}
		fragment := make([]byte, n)
		if _, err := io.ReadFull(r, fragment); err != nil {
			return nil
		}
		stream = append(stream, fragment...)
		if hello, more := clientHello(stream); !more {
			return hello
		}
	}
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
	var sessionID, suites, compression, exts cryptobyte.String
	if !s.Skip(2+32) || // legacy_version, random
		!s.ReadUint8LengthPrefixed(&sessionID) || len(sessionID) > 32 ||
		!s.ReadUint16LengthPrefixed(&suites) || suites.Empty() || len(suites)%2 != 0 ||
		!s.ReadUint8LengthPrefixed(&compression) || compression.Empty() ||
		!s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return ""
	}
	// Validate the entire extension list before trusting any server name.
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
		if seenSNI || !ext.ReadUint16LengthPrefixed(&names) || !ext.Empty() || names.Empty() {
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
				if host != "" || name.Empty() || strings.Contains(string(name), ":") {
					return ""
				}
				host = string(name)
			}
		}
	}
	return host
}
