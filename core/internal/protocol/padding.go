package protocol

import (
	"math/rand/v2"
)

const (
	paddingChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// padding specifies a half-open range [Min, Max).
type padding struct {
	Min int
	Max int
}

func (p padding) randLen() int {
	return p.Min + rand.IntN(p.Max-p.Min)
}

// fillRandomPadding writes random printable ASCII bytes from paddingChars into
// dst using 8 bytes per rand.Uint64() sample with zero heap allocations.
func fillRandomPadding(dst []byte) {
	const nChars = uint16(len(paddingChars))
	i := 0
	for ; i+8 <= len(dst); i += 8 {
		v := rand.Uint64()
		dst[i] = paddingChars[(uint16(byte(v))*nChars)>>8]
		dst[i+1] = paddingChars[(uint16(byte(v>>8))*nChars)>>8]
		dst[i+2] = paddingChars[(uint16(byte(v>>16))*nChars)>>8]
		dst[i+3] = paddingChars[(uint16(byte(v>>24))*nChars)>>8]
		dst[i+4] = paddingChars[(uint16(byte(v>>32))*nChars)>>8]
		dst[i+5] = paddingChars[(uint16(byte(v>>40))*nChars)>>8]
		dst[i+6] = paddingChars[(uint16(byte(v>>48))*nChars)>>8]
		dst[i+7] = paddingChars[(uint16(byte(v>>56))*nChars)>>8]
	}
	if i < len(dst) {
		v := rand.Uint64()
		for ; i < len(dst); i++ {
			dst[i] = paddingChars[(uint16(byte(v))*nChars)>>8]
			v >>= 8
		}
	}
}

func (p padding) String() string {
	bs := make([]byte, p.randLen())
	fillRandomPadding(bs)
	return string(bs)
}

var (
	authRequestPadding  = padding{Min: 256, Max: 2048}
	authResponsePadding = padding{Min: 256, Max: 2048}
	tcpRequestPadding   = padding{Min: 64, Max: 512}
	tcpResponsePadding  = padding{Min: 128, Max: 1024}
)
