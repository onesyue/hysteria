package protocol

import (
	"bytes"
	"io"
	"testing"
)

type shortFrameWriter struct{ err error }

func (w shortFrameWriter) Write(p []byte) (int, error) { return len(p) - 1, w.err }

func TestTCPFrameShortWrite(t *testing.T) {
	for _, tt := range []struct {
		name  string
		write func(io.Writer) error
	}{
		{"request", func(w io.Writer) error { return WriteTCPRequest(w, "a") }},
		{"response", func(w io.Writer) error { return WriteTCPResponse(w, true, "") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.write(shortFrameWriter{}) != io.ErrShortWrite {
				t.Error("short write reported as success")
			}
			if tt.write(shortFrameWriter{io.ErrClosedPipe}) != io.ErrClosedPipe {
				t.Error("writer error was lost")
			}
		})
	}
}

func TestUDPMessageExactBuffer(t *testing.T) {
	m := UDPMessage{FragCount: 1, Addr: string(bytes.Repeat([]byte{'a'}, MaxAddressLength)), Data: []byte("ab")}
	buf := make([]byte, m.Size())
	if m.Serialize(buf[:len(buf)-1]) != -1 || !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatal("short payload buffer was accepted or partially overwritten")
	}
	if m.Serialize(buf) != len(buf) {
		t.Fatal("exact buffer rejected")
	}
	if got, err := ParseUDPMessage(buf); err != nil || got.Addr != m.Addr || !bytes.Equal(got.Data, m.Data) {
		t.Fatal("maximum address failed to round trip")
	}
	// One more byte of address still leaves a payload byte in this frame.
	varintPut(buf[8:], MaxAddressLength+1)
	if _, err := ParseUDPMessage(buf); err == nil {
		t.Fatal("oversized address accepted")
	}
}

func TestParseFrameLengthBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name   string
		length []byte
	}{
		{"missing", nil},
		{"short two", []byte{0x40}},
		{"short four", []byte{0x80, 0, 0}},
		{"short eight", []byte{0xc0, 0, 0, 0, 0, 0, 0}},
		{"maximum varint", bytes.Repeat([]byte{0xff}, 8)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ReadTCPRequest(bytes.NewReader(tt.length)); err == nil {
				t.Error("invalid request length accepted")
			}
			if _, _, err := ReadTCPResponse(bytes.NewReader(append([]byte{0}, tt.length...))); err == nil {
				t.Error("invalid response length accepted")
			}
			if _, err := ParseUDPMessage(append(make([]byte, 8), tt.length...)); err == nil {
				t.Error("invalid address length accepted")
			}
			if _, err := ReadTCPRequest(bytes.NewReader(append([]byte{1, 'a'}, tt.length...))); err == nil {
				t.Error("invalid request padding accepted")
			}
			if _, _, err := ReadTCPResponse(bytes.NewReader(append([]byte{0, 0}, tt.length...))); err == nil {
				t.Error("invalid response padding accepted")
			}
		})
	}
}
