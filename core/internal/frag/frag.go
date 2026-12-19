package frag

import (
	"math"
	"sync"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func FragUDPMessage(m *protocol.UDPMessage, maxSize int) []protocol.UDPMessage {
	frags := fragUDPMessage(m, maxSize)
	if d := diagnostics.Load(); d != nil {
		if len(frags) == 0 {
			d.unsplittable.Add(1)
		} else if len(frags) > 1 {
			d.created.Add(uint64(len(frags)))
		}
	}
	return frags
}

func fragUDPMessage(m *protocol.UDPMessage, maxSize int) []protocol.UDPMessage {
	header := m.HeaderSize()
	if maxSize < header {
		return nil
	}
	maxPayloadSize := maxSize - header
	if len(m.Data) <= maxPayloadSize {
		return []protocol.UDPMessage{*m}
	}
	if maxPayloadSize == 0 {
		return nil
	}
	// Round up without adding to the payload length.
	fragCount := 1 + (len(m.Data)-1)/maxPayloadSize
	if fragCount > math.MaxUint8 {
		return nil
	}
	frags := make([]protocol.UDPMessage, fragCount)
	rest := m.Data
	for i := range frags {
		n := min(len(rest), maxPayloadSize)
		frags[i] = *m
		frags[i].FragID = uint8(i)
		frags[i].FragCount = uint8(fragCount)
		frags[i].Data = rest[:n:n]
		rest = rest[n:]
	}
	return frags
}

// Defragger holds one incomplete packet at a time. Fragments for a different
// packet replace that state. The zero value is ready for concurrent use.
type Defragger struct {
	mu      sync.Mutex
	pending packet
}

type packet struct {
	sessionID uint32
	pktID     uint16
	addr      string
	frags     [][]byte
	count     int
	size      int
}

// Feed returns unfragmented messages unchanged. For fragmented messages it
// owns the pending bytes so the caller can reuse its buffer after Feed returns.
func (d *Defragger) Feed(m *protocol.UDPMessage) *protocol.UDPMessage {
	if m.FragCount == 1 {
		return m
	}
	stats := diagnostics.Load()
	if m.FragID >= m.FragCount {
		if stats != nil {
			stats.dropped.Add(1)
		}
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	p := &d.pending
	if m.PacketID != p.pktID || int(m.FragCount) != len(p.frags) ||
		m.SessionID != p.sessionID || m.Addr != p.addr {
		if stats != nil && p.frags != nil {
			stats.evicted.Add(1)
		}
		*p = packet{
			sessionID: m.SessionID,
			pktID:     m.PacketID,
			addr:      m.Addr,
			frags:     make([][]byte, m.FragCount),
		}
	}
	if p.frags[m.FragID] != nil {
		if stats != nil {
			stats.dropped.Add(1)
		}
		return nil
	}
	if len(m.Data) > math.MaxInt-p.size {
		if stats != nil {
			stats.dropped.Add(1)
			stats.evicted.Add(1)
		}
		*p = packet{}
		return nil
	}
	if stats != nil {
		stats.accepted.Add(1)
	}
	p.size += len(m.Data)
	p.count++
	if p.count < len(p.frags) {
		// A non-nil slice marks a received slot even for an empty payload.
		p.frags[m.FragID] = append([]byte{}, m.Data...)
		return nil
	}

	// The last fragment is consumed synchronously. Release all packet
	// state on completion, including the address and fragment buffers.
	p.frags[m.FragID] = m.Data
	result := *m
	result.Data = make([]byte, 0, p.size)
	for _, part := range p.frags {
		result.Data = append(result.Data, part...)
	}
	*p = packet{}
	result.FragID = 0
	result.FragCount = 1
	if stats != nil {
		stats.completed.Add(1)
	}
	return &result
}
