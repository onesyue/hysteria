package frag

import (
	"bytes"
	"math"
	"sync"
	"testing"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
	"github.com/stretchr/testify/require"
)

func fragment(id uint8, data string) *protocol.UDPMessage {
	return &protocol.UDPMessage{SessionID: 1, PacketID: 7, FragID: id, FragCount: 2, Addr: "test", Data: []byte(data)}
}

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

func TestFragUDPMessageInvalidSize(t *testing.T) {
	m := fragment(0, "ab")
	for _, size := range []int{math.MinInt, -1, 0, m.HeaderSize() - 1, m.HeaderSize()} {
		if FragUDPMessage(m, size) != nil {
			t.Fatalf("accepted a datagram size of %d", size)
		}
	}
	if FragUDPMessage(nil, 1) != nil || len(FragUDPMessage(m, m.HeaderSize()+1)) != 2 {
		t.Fatal("unexpected fragmentation result at size boundary")
	}
}

func TestDefraggerOwnershipAndBounds(t *testing.T) {
	var d Defragger
	last := fragment(1, "b")
	require.Nil(t, d.Feed(last))
	require.Nil(t, d.Feed(last))
	require.Nil(t, d.Feed(fragment(2, "x")))
	last.Data[0] = 'x'
	last.FragID = 0
	badSession, badAddr := fragment(0, "a"), fragment(0, "a")
	badSession.SessionID++
	badAddr.Addr = "other"
	for _, bad := range []*protocol.UDPMessage{nil, {}, fragment(0, ""), badSession, badAddr} {
		require.Nil(t, d.Feed(bad))
	}
	first := fragment(0, "a")
	got := d.Feed(first)
	require.NotNil(t, got)
	require.Equal(t, "ab", string(got.Data))
	require.Equal(t, uint8(1), got.FragCount)
	require.Equal(t, uint8(0), got.FragID)
	require.Equal(t, "a", string(first.Data))
	require.Nil(t, d.packet.parts)
	require.Empty(t, d.packet.addr)
	require.Nil(t, d.Feed(first))
	require.Nil(t, d.Feed(fragment(1, "b")))
}

func TestDefraggerSizeBound(t *testing.T) {
	var d Defragger
	m := fragment(1, "")
	m.Data = make([]byte, math.MaxUint16+1)
	d.Feed(m)
	require.Nil(t, d.packet.parts)
	m.Data = m.Data[:math.MaxUint16-1]
	d.Feed(m)
	require.Nil(t, d.Feed(fragment(0, "ab")))
	require.Nil(t, d.packet.parts)
	d.Feed(m)
	got := d.Feed(fragment(0, "a"))
	require.NotNil(t, got)
	require.Len(t, got.Data, math.MaxUint16)
	require.Equal(t, byte('a'), got.Data[0])
}

func TestDefraggerConcurrentFeed(t *testing.T) {
	var d Defragger
	m := fragment(0, "")
	m.Data = bytes.Repeat([]byte{'a'}, math.MaxUint8)
	frags := FragUDPMessage(m, m.HeaderSize()+1)
	var wg sync.WaitGroup
	var completed sync.Mutex
	completions := 0
	for i := range frags {
		wg.Go(func() {
			got := d.Feed(&frags[i])
			if got != nil {
				if !bytes.Equal(got.Data, m.Data) {
					t.Error("corrupt reassembly")
				}
				completed.Lock()
				completions++
				completed.Unlock()
			}
		})
	}
	wg.Wait()
	require.Equal(t, 1, completions)
}
