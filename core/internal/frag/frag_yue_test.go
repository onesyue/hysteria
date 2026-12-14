package frag

import (
	"testing"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/stretchr/testify/require"
)

func TestFragUDPMessageOverflowDoesNotPanic(t *testing.T) {
	base := &protocol.UDPMessage{
		SessionID: 1,
		PacketID:  42,
		Addr:      "example.com:443",
	}
	hdr := base.HeaderSize()
	maxSize := hdr + 100 // maxPayloadSize = 100

	// 255 fragments (max representable in uint8) succeeds.
	okMsg := *base
	okMsg.Data = make([]byte, 255*100)
	frags := FragUDPMessage(&okMsg, maxSize)
	require.Len(t, frags, 255)
	require.Equal(t, uint8(255), frags[0].FragCount)
	require.Equal(t, uint8(254), frags[254].FragID)

	// 256 fragments (previously wrapped uint8 to 0 and panicked) returns nil.
	for _, count := range []int{256, 257, 512} {
		oversized := *base
		oversized.Data = make([]byte, count*100)
		require.Nil(t, FragUDPMessage(&oversized, maxSize))
	}
}
