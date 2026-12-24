package frag

import (
	"bytes"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func FragUDPMessage(m *protocol.UDPMessage, maxSize int) []protocol.UDPMessage {
	if m == nil || len(m.Data) > maxReassembledSize || maxSize < m.HeaderSize() {
		return nil
	}
	fullPayload := m.Data
	maxPayloadSize := maxSize - m.HeaderSize()
	if len(fullPayload) <= maxPayloadSize {
		return []protocol.UDPMessage{*m}
	}
	if maxPayloadSize == 0 {
		return nil
	}
	// UDPMessage.FragCount is a uint8 on the wire, so a message cannot be
	// split into more than 255 fragments. Compute the count with an int first
	// to avoid uint8 overflow producing a short (or empty) slice.
	fragCount := (len(fullPayload) + maxPayloadSize - 1) / maxPayloadSize // round up
	if fragCount > 255 {
		return nil
	}
	off := 0
	fragID := uint8(0)
	frags := make([]protocol.UDPMessage, fragCount)
	for off < len(fullPayload) {
		payloadSize := len(fullPayload) - off
		if payloadSize > maxPayloadSize {
			payloadSize = maxPayloadSize
		}
		frag := *m
		frag.FragID = fragID
		frag.FragCount = uint8(fragCount)
		frag.Data = fullPayload[off : off+payloadSize]
		frags[fragID] = frag
		off += payloadSize
		fragID++
	}
	return frags
}

// A single reassembled datagram must fit the UDP length field. Do not
// apply the smaller local serialization buffer size to inbound datagrams.
const maxReassembledSize = math.MaxUint16

// ValidMessage checks a decoded datagram before it can reserve a session or
// queue slot. Every missing fragment must contribute at least one byte.
func ValidMessage(m *protocol.UDPMessage) bool {
	return validHeader(m) && len(m.Data) <= maxReassembledSize-(int(m.FragCount)-1)
}

func validHeader(m *protocol.UDPMessage) bool {
	// The protocol ignores both IDs on an unfragmented packet.
	return m != nil && (m.FragCount == 1 || m.FragID < m.FragCount) &&
		len(m.Addr) > 0 && len(m.Addr) <= protocol.MaxMessageLength && len(m.Data) > 0
}

// Defragger tracks one fragmented packet at a time. The zero value is ready
// to use and has neither diagnostics nor an expiration policy.
type Defragger struct {
	mu          sync.Mutex
	packet      assembly
	diagnostics *diagnostics
}

type assembly struct {
	packetID  uint16
	fragCount uint8
	sessionID uint32
	addr      string
	parts     [][]byte
	count     int
	size      int
}

// Snapshot contains cumulative counts only. Invalid, Duplicate and Oversize
// count rejected fragments. Replaced and Timeouts count unfinished packets.
type Snapshot struct {
	Invalid, Duplicate, Oversize  uint64
	Replaced, Timeouts, Completed uint64
}

type diagnostics struct {
	stats    Snapshot
	timeout  time.Duration
	now      func() time.Time
	deadline time.Time
}

// NewDefraggerWithDiagnostics enables counters. A positive timeout expires
// incomplete packets on the first Feed at or after the deadline, measured
// from the first fragment. A nil clock selects time.Now. If Feed is called
// concurrently, the supplied clock must also support concurrent calls.
func NewDefraggerWithDiagnostics(timeout time.Duration, now func() time.Time) *Defragger {
	if now == nil {
		now = time.Now
	}
	return &Defragger{diagnostics: &diagnostics{timeout: timeout, now: now}}
}

// Snapshot returns a copy, or zero counts when disabled. It never expires packets.
func (d *Defragger) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.diagnostics == nil {
		return Snapshot{}
	}
	return d.diagnostics.stats
}

func (d *Defragger) Feed(m *protocol.UDPMessage) *protocol.UDPMessage {
	diag := d.diagnostics
	valid := ValidMessage(m)
	var now time.Time
	if diag != nil && diag.timeout > 0 {
		now = diag.now()
	} else if valid && m.FragCount == 1 {
		return m
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	p := &d.packet
	if diag != nil && diag.timeout > 0 && p.parts != nil && !now.Before(diag.deadline) {
		diag.stats.Timeouts++
		*p = assembly{}
	}
	if !valid {
		if diag != nil {
			if validHeader(m) {
				diag.stats.Oversize++
			} else {
				diag.stats.Invalid++
			}
		}
		return nil
	}
	if m.FragCount == 1 {
		return m
	}
	if p.parts != nil && m.PacketID == p.packetID && m.FragCount != p.fragCount {
		// A conflicting count must not replace an in-flight packet.
		if diag != nil {
			diag.stats.Invalid++
		}
		return nil
	}

	if m.PacketID != p.packetID || m.FragCount != p.fragCount {
		if diag != nil {
			if p.parts != nil {
				diag.stats.Replaced++
			}
			if diag.timeout > 0 {
				diag.deadline = now.Add(diag.timeout)
			}
		}
		*p = assembly{
			packetID: m.PacketID, fragCount: m.FragCount, sessionID: m.SessionID,
			addr: strings.Clone(m.Addr), parts: make([][]byte, m.FragCount),
		}
	} else if p.parts == nil || p.parts[m.FragID] != nil {
		if diag != nil {
			diag.stats.Duplicate++
		}
		return nil
	} else if p.sessionID != m.SessionID || p.addr != m.Addr {
		if diag != nil {
			diag.stats.Invalid++
		}
		return nil
	}
	missing := len(p.parts) - p.count - 1
	if len(m.Data) > maxReassembledSize-p.size-missing {
		if diag != nil {
			diag.stats.Oversize++
		}
		*p = assembly{}
		return nil
	}
	p.size += len(m.Data)
	p.count++
	if p.count < len(p.parts) {
		// Do not keep the caller's message or its backing buffer alive.
		p.parts[m.FragID] = bytes.Clone(m.Data)
		return nil
	}

	p.parts[m.FragID] = m.Data
	result := *m
	result.Data = make([]byte, 0, p.size)
	for _, part := range p.parts {
		result.Data = append(result.Data, part...)
	}
	result.FragID, result.FragCount = 0, 1
	// Preserve duplicate suppression without retaining the completed payload.
	*p = assembly{packetID: m.PacketID, fragCount: m.FragCount}
	if diag != nil {
		diag.stats.Completed++
	}
	return &result
}
