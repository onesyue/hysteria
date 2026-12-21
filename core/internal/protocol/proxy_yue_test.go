package protocol

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"strings"
	"testing"

	protocolerrors "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/quic-go/quicvarint"
)

func TestParseUDPMessageDirectDecoderMatchesWireFormat(t *testing.T) {
	for i := range 10_000 {
		want := UDPMessage{
			SessionID: rand.Uint32(),
			PacketID:  uint16(rand.Uint32()),
			FragID:    uint8(rand.Uint32()),
			FragCount: uint8(rand.Uint32()),
			Addr:      string(bytes.Repeat([]byte{byte(i)}, 1+rand.IntN(200))),
			Data:      bytes.Repeat([]byte{byte(i >> 8)}, 1+rand.IntN(1400)),
		}
		wire := make([]byte, want.Size())
		if n := want.Serialize(wire); n != len(wire) {
			t.Fatalf("Serialize() = %d, want %d", n, len(wire))
		}
		got, err := ParseUDPMessage(wire)
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if got.SessionID != want.SessionID || got.PacketID != want.PacketID ||
			got.FragID != want.FragID || got.FragCount != want.FragCount ||
			got.Addr != want.Addr || !bytes.Equal(got.Data, want.Data) {
			t.Fatalf("iteration %d: decoded message mismatch", i)
		}
	}
}

func TestParseUDPMessageMatchesLegacyAcceptance(t *testing.T) {
	for i := range 10_000 {
		wire := make([]byte, rand.IntN(256))
		for j := range wire {
			wire[j] = byte(rand.Uint32())
		}
		got, gotErr := ParseUDPMessage(wire)
		want, wantErr := parseUDPMessageLegacy(wire)
		if (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("iteration %d length %d: direct err=%v legacy err=%v", i, len(wire), gotErr, wantErr)
		}
		if gotErr == nil && (got.SessionID != want.SessionID || got.PacketID != want.PacketID ||
			got.FragID != want.FragID || got.FragCount != want.FragCount ||
			got.Addr != want.Addr || !bytes.Equal(got.Data, want.Data)) {
			t.Fatalf("iteration %d: direct and legacy decoders differ", i)
		}
	}
}

func parseUDPMessageLegacy(msg []byte) (*UDPMessage, error) {
	m := &UDPMessage{}
	buf := bytes.NewBuffer(msg)
	if err := binary.Read(buf, binary.BigEndian, &m.SessionID); err != nil {
		return nil, err
	}
	if err := binary.Read(buf, binary.BigEndian, &m.PacketID); err != nil {
		return nil, err
	}
	if err := binary.Read(buf, binary.BigEndian, &m.FragID); err != nil {
		return nil, err
	}
	if err := binary.Read(buf, binary.BigEndian, &m.FragCount); err != nil {
		return nil, err
	}
	lAddr, err := quicvarint.Read(buf)
	if err != nil {
		return nil, err
	}
	if lAddr == 0 || lAddr > MaxMessageLength {
		return nil, protocolerrors.ProtocolError{Message: "invalid address length"}
	}
	bs := buf.Bytes()
	if len(bs) <= int(lAddr) {
		return nil, protocolerrors.ProtocolError{Message: "invalid message length"}
	}
	m.Addr = string(bs[:lAddr])
	m.Data = bs[lAddr:]
	return m, nil
}

func BenchmarkParseUDPMessageDirect(b *testing.B) {
	want := UDPMessage{SessionID: 42, PacketID: 7, FragCount: 1, Addr: "dns.example:53", Data: bytes.Repeat([]byte{0x5a}, 1200)}
	wire := make([]byte, want.Size())
	want.Serialize(wire)
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		if _, err := ParseUDPMessage(wire); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseUDPMessageLegacy(b *testing.B) {
	want := UDPMessage{SessionID: 42, PacketID: 7, FragCount: 1, Addr: "dns.example:53", Data: bytes.Repeat([]byte{0x5a}, 1200)}
	wire := make([]byte, want.Size())
	want.Serialize(wire)
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		if _, err := parseUDPMessageLegacy(wire); err != nil {
			b.Fatal(err)
		}
	}
}

func TestZeroAllocTCPFramingAndPadding(t *testing.T) {
	for range 64 {
		s := tcpRequestPadding.String()
		if len(s) < tcpRequestPadding.Min || len(s) >= tcpRequestPadding.Max {
			t.Fatalf("padding.String() length %d out of [%d, %d)", len(s), tcpRequestPadding.Min, tcpRequestPadding.Max)
		}
		for i := range len(s) {
			if !strings.ContainsRune(paddingChars, rune(s[i])) {
				t.Fatalf("non-padding byte %#x in padding.String()", s[i])
			}
		}
	}

	allocsReq := testing.AllocsPerRun(1000, func() {
		if err := WriteTCPRequest(io.Discard, "example.com:443"); err != nil {
			t.Fatal(err)
		}
	})
	if allocsReq != 0 {
		t.Fatalf("WriteTCPRequest allocs = %v, want 0", allocsReq)
	}

	allocsResp := testing.AllocsPerRun(1000, func() {
		if err := WriteTCPResponse(io.Discard, true, "Connected"); err != nil {
			t.Fatal(err)
		}
	})
	if allocsResp != 0 {
		t.Fatalf("WriteTCPResponse allocs = %v, want 0", allocsResp)
	}

	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	allocsCoalesced := testing.AllocsPerRun(1000, func() {
		n, unsent, err := WriteTCPRequestCoalesced(io.Discard, "example.com:443", payload)
		if err != nil || n != len(payload) || len(unsent) != 0 {
			t.Fatalf("WriteTCPRequestCoalesced = (%d, %d, %v)", n, len(unsent), err)
		}
	})
	if allocsCoalesced != 0 {
		t.Fatalf("WriteTCPRequestCoalesced allocs = %v, want 0", allocsCoalesced)
	}

	var buf bytes.Buffer
	n, unsent, err := WriteTCPRequestCoalesced(&buf, "cdn.yue.to:443", payload)
	if err != nil || n != len(payload) || len(unsent) != 0 {
		t.Fatalf("WriteTCPRequestCoalesced round-trip = (%d, %d, %v)", n, len(unsent), err)
	}
	ft, err := quicvarint.Read(quicvarint.NewReader(&buf))
	if err != nil || ft != FrameTypeTCPRequest {
		t.Fatalf("frame type = (%#x, %v), want %#x", ft, err, FrameTypeTCPRequest)
	}
	gotAddr, err := ReadTCPRequest(&buf)
	if err != nil || gotAddr != "cdn.yue.to:443" {
		t.Fatalf("ReadTCPRequest = (%q, %v)", gotAddr, err)
	}
	if !bytes.Equal(buf.Bytes(), payload) {
		t.Fatalf("remaining payload = %q, want %q", buf.Bytes(), payload)
	}
}
