package obfs

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// yue-node relays QUIC packets of at most 1350 bytes. Salamander prepends an
// 8-byte salt, so that payload must occupy exactly 1358 bytes on the wire and
// round-trip. A wrong PSK must not recover the plaintext. Short, empty, and
// oversized frames return zero without panicking.
func TestSalamanderRelayBudgetAndWrongPSK(t *testing.T) {
	const relayPayload = 1350
	ob, err := newSalamanderObfuscator([]byte("relay-budget-psk"))
	require.NoError(t, err)

	plain := bytes.Repeat([]byte{0x5c}, relayPayload)
	wire := make([]byte, relayPayload+smSaltLen)
	n := ob.Obfuscate(plain, wire)
	require.Equal(t, relayPayload+smSaltLen, n)
	require.Equal(t, 1358, n)

	out := make([]byte, relayPayload)
	require.Equal(t, relayPayload, ob.Deobfuscate(wire[:n], out))
	require.Equal(t, plain, out)

	one := []byte{0x11}
	oneWire := make([]byte, 1+smSaltLen)
	require.Equal(t, 1+smSaltLen, ob.Obfuscate(one, oneWire))
	oneOut := make([]byte, 1)
	require.Equal(t, 1, ob.Deobfuscate(oneWire, oneOut))
	require.Equal(t, one, oneOut)

	scratch := make([]byte, smMaxPayload)
	for _, in := range [][]byte{
		nil,
		{},
		{1},
		make([]byte, smSaltLen-1),
		make([]byte, smSaltLen),
		make([]byte, smMaxPayload+1+smSaltLen),
	} {
		require.Equal(t, 0, ob.Deobfuscate(in, scratch), "len %d", len(in))
	}
	require.Equal(t, 0, ob.Obfuscate(nil, wire))
	require.Equal(t, 0, ob.Obfuscate(make([]byte, smMaxPayload+1), make([]byte, smMaxPayload+smSaltLen+8)))

	wrong, err := newSalamanderObfuscator([]byte("other-psk-value"))
	require.NoError(t, err)
	bad := make([]byte, relayPayload)
	require.Equal(t, relayPayload, wrong.Deobfuscate(wire[:n], bad))
	require.NotEqual(t, plain, bad)
}
