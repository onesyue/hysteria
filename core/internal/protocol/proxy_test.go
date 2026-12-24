package protocol

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	hyerrors "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/quic-go/quicvarint"
)

func TestUDPMessage(t *testing.T) {
	t.Run("buffer too small", func(t *testing.T) {
		// Make sure Serialize returns -1 when the buffer is too small.
		tBuf := make([]byte, 20)
		if (&UDPMessage{
			SessionID: 66,
			PacketID:  77,
			FragID:    2,
			FragCount: 5,
			Addr:      "random_addr",
			Data:      []byte("random_data"),
		}).Serialize(tBuf) != -1 {
			t.Error("Serialize() did not return -1 when the buffer was too small")
		}
	})

	type fields struct {
		SessionID uint32
		PacketID  uint16
		FragID    uint8
		FragCount uint8
		Addr      string
		Data      []byte
	}
	tests := []struct {
		name   string
		fields fields
		want   []byte
	}{
		{
			name: "test 1",
			fields: fields{
				SessionID: 1,
				PacketID:  1,
				FragID:    0,
				FragCount: 1,
				Addr:      "example.com:80",
				Data:      []byte("GET /nothing HTTP/1.1\r\n"),
			},
			want: []byte{0x0, 0x0, 0x0, 0x1, 0x0, 0x1, 0x0, 0x1, 0xe, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x3a, 0x38, 0x30, 0x47, 0x45, 0x54, 0x20, 0x2f, 0x6e, 0x6f, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x31, 0x2e, 0x31, 0xd, 0xa},
		},
		{
			name: "test 2",
			fields: fields{
				SessionID: 1329655244,
				Addr:      "some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long_some_random_goofy_ahh_address_which_is_very_long:9000",
				PacketID:  62233,
				FragID:    8,
				FragCount: 19,
				Data:      []byte("God is great, beer is good, and people are crazy."),
			},
			want: []byte{0x4f, 0x40, 0xed, 0xcc, 0xf3, 0x19, 0x8, 0x13, 0x41, 0xee, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x5f, 0x73, 0x6f, 0x6d, 0x65, 0x5f, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x6f, 0x6f, 0x66, 0x79, 0x5f, 0x61, 0x68, 0x68, 0x5f, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x5f, 0x77, 0x68, 0x69, 0x63, 0x68, 0x5f, 0x69, 0x73, 0x5f, 0x76, 0x65, 0x72, 0x79, 0x5f, 0x6c, 0x6f, 0x6e, 0x67, 0x3a, 0x39, 0x30, 0x30, 0x30, 0x47, 0x6f, 0x64, 0x20, 0x69, 0x73, 0x20, 0x67, 0x72, 0x65, 0x61, 0x74, 0x2c, 0x20, 0x62, 0x65, 0x65, 0x72, 0x20, 0x69, 0x73, 0x20, 0x67, 0x6f, 0x6f, 0x64, 0x2c, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x70, 0x65, 0x6f, 0x70, 0x6c, 0x65, 0x20, 0x61, 0x72, 0x65, 0x20, 0x63, 0x72, 0x61, 0x7a, 0x79, 0x2e},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &UDPMessage{
				SessionID: tt.fields.SessionID,
				Addr:      tt.fields.Addr,
				PacketID:  tt.fields.PacketID,
				FragID:    tt.fields.FragID,
				FragCount: tt.fields.FragCount,
				Data:      tt.fields.Data,
			}
			// Serialize
			buf := make([]byte, MaxUDPSize)
			n := m.Serialize(buf)
			if got := buf[:n]; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Serialize() = %v, want %v", got, tt.want)
			}
			// Parse back
			if m2, err := ParseUDPMessage(tt.want); err != nil {
				t.Errorf("ParseUDPMessage() error = %v", err)
			} else {
				if !reflect.DeepEqual(m2, m) {
					t.Errorf("ParseUDPMessage() = %v, want %v", m2, m)
				}
			}
		})
	}
}

// TestUDPMessageMalformed is to make sure ParseUDPMessage() fails (but not panic) on malformed data.
func TestUDPMessageMalformed(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "empty",
			data: []byte{},
		},
		{
			name: "zeroes 1",
			data: []byte{0, 0, 0, 0},
		},
		{
			name: "zeroes 2",
			data: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			name: "incomplete 1",
			data: []byte{0x66, 0xCC, 0xFF, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x55},
		},
		{
			name: "incomplete 2",
			data: []byte{0x66, 0xCC, 0xFF, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x90, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseUDPMessage(tt.data); err == nil {
				t.Errorf("ParseUDPMessage() should fail")
			}
		})
	}
}

func TestParseUDPMessageReuseAddr(t *testing.T) {
	serialize := func(addr string) []byte {
		m := &UDPMessage{SessionID: 1, FragCount: 1, Addr: addr, Data: []byte("data")}
		buf := make([]byte, MaxUDPSize)
		return buf[:m.Serialize(buf)]
	}

	msg := serialize("example.com:443")
	first, err := ParseUDPMessageReuseAddr(msg, "")
	if err != nil {
		t.Fatalf("ParseUDPMessageReuseAddr() error = %v", err)
	}
	if first.Addr != "example.com:443" {
		t.Errorf("Addr = %q", first.Addr)
	}
	// Same address: lastAddr itself is returned
	second, err := ParseUDPMessageReuseAddr(serialize("example.com:443"), first.Addr)
	if err != nil {
		t.Fatalf("ParseUDPMessageReuseAddr() error = %v", err)
	}
	if unsafe.StringData(second.Addr) != unsafe.StringData(first.Addr) {
		t.Errorf("Addr should be the string passed in")
	}
	// Different address
	third, err := ParseUDPMessageReuseAddr(serialize("example.org:443"), second.Addr)
	if err != nil {
		t.Fatalf("ParseUDPMessageReuseAddr() error = %v", err)
	}
	if third.Addr != "example.org:443" {
		t.Errorf("Addr = %q", third.Addr)
	}
	// The address must not alias the message buffer
	copy(msg, make([]byte, len(msg)))
	if first.Addr != "example.com:443" {
		t.Errorf("Addr refers to the message buffer")
	}
}

func BenchmarkParseUDPMessage(b *testing.B) {
	m := &UDPMessage{SessionID: 1, FragCount: 1, Addr: "203.0.113.1:53", Data: make([]byte, 1200)}
	buf := make([]byte, MaxUDPSize)
	msg := buf[:m.Serialize(buf)]
	b.Run("new addr", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := ParseUDPMessage(msg); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("same addr", func(b *testing.B) {
		b.ReportAllocs()
		lastAddr := ""
		for b.Loop() {
			parsed, err := ParseUDPMessageReuseAddr(msg, lastAddr)
			if err != nil {
				b.Fatal(err)
			}
			lastAddr = parsed.Addr
		}
	})
}

func TestReadTCPRequest(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    string
		wantErr bool
	}{
		{
			name:    "normal no padding",
			data:    []byte("\x0egoogle.com:443\x00"),
			want:    "google.com:443",
			wantErr: false,
		},
		{
			name:    "normal with padding",
			data:    []byte("\x0bholy.cc:443\x02gg"),
			want:    "holy.cc:443",
			wantErr: false,
		},
		{
			name:    "incomplete 1",
			data:    []byte("\x0bhoho"),
			want:    "",
			wantErr: true,
		},
		{
			name:    "incomplete 2",
			data:    []byte("\x0bholy.cc:443\x05x"),
			want:    "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := bytes.NewReader(tt.data)
			got, err := ReadTCPRequest(r)
			if (err != nil) != tt.wantErr {
				t.Errorf("ReadTCPRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("ReadTCPRequest() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWriteTCPRequest(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantW   string // Just a prefix, we don't care about the padding
		wantErr bool
	}{
		{
			name:    "normal 1",
			addr:    "google.com:443",
			wantW:   "\x44\x01\x0egoogle.com:443",
			wantErr: false,
		},
		{
			name:    "normal 2",
			addr:    "client-api.arkoselabs.com:8080",
			wantW:   "\x44\x01\x1eclient-api.arkoselabs.com:8080",
			wantErr: false,
		},
		{
			name:    "empty",
			addr:    "",
			wantW:   "\x44\x01\x00",
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &bytes.Buffer{}
			err := WriteTCPRequest(w, tt.addr)
			if (err != nil) != tt.wantErr {
				t.Errorf("WriteTCPRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if gotW := w.String(); !(strings.HasPrefix(gotW, tt.wantW) && len(gotW) > len(tt.wantW)) {
				t.Errorf("WriteTCPRequest() gotW = %v, want %v", gotW, tt.wantW)
			}
		})
	}
}

func TestReadTCPResponse(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    bool
		want1   string
		wantErr bool
	}{
		{
			name:    "normal ok no padding",
			data:    []byte("\x00\x0bhello world\x00"),
			want:    true,
			want1:   "hello world",
			wantErr: false,
		},
		{
			name:    "normal error with padding",
			data:    []byte("\x01\x06stop!!\x05xxxxx"),
			want1:   "stop!!",
			wantErr: false,
		},
		{
			name:    "normal ok no message with padding",
			data:    []byte("\x01\x00\x05xxxxx"),
			want1:   "",
			wantErr: false,
		},
		{
			name:    "incomplete 1",
			data:    []byte("\x00\x0bhoho"),
			want1:   "",
			wantErr: true,
		},
		{
			name:    "incomplete 2",
			data:    []byte("\x01\x05jesus\x05x"),
			want1:   "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := bytes.NewReader(tt.data)
			got, got1, err := ReadTCPResponse(r)
			if (err != nil) != tt.wantErr {
				t.Errorf("ReadTCPResponse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("ReadTCPResponse() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("ReadTCPResponse() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestWriteTCPResponse(t *testing.T) {
	type args struct {
		ok  bool
		msg string
	}
	tests := []struct {
		name    string
		args    args
		wantW   string // Just a prefix, we don't care about the padding
		wantErr bool
	}{
		{
			name:    "normal ok",
			args:    args{ok: true, msg: "hello world"},
			wantW:   "\x00\x0bhello world",
			wantErr: false,
		},
		{
			name:    "normal error",
			args:    args{ok: false, msg: "stop!!"},
			wantW:   "\x01\x06stop!!",
			wantErr: false,
		},
		{
			name:    "empty",
			args:    args{ok: true, msg: ""},
			wantW:   "\x00\x00",
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &bytes.Buffer{}
			err := WriteTCPResponse(w, tt.args.ok, tt.args.msg)
			if (err != nil) != tt.wantErr {
				t.Errorf("WriteTCPResponse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if gotW := w.String(); !(strings.HasPrefix(gotW, tt.wantW) && len(gotW) > len(tt.wantW)) {
				t.Errorf("WriteTCPResponse() gotW = %v, want %v", gotW, tt.wantW)
			}
		})
	}
}

// streamOnlyReader hides io.ByteReader so tests and benchmarks exercise the
// exact *utils.QStream / *quic.Stream interface surface used in production.
type streamOnlyReader struct {
	data []byte
	pos  int
	step int // 0 means full read
}

func (s *streamOnlyReader) Reset(data []byte) {
	s.data = data
	s.pos = 0
}

func (s *streamOnlyReader) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	avail := s.data[s.pos:]
	if s.step > 0 && len(avail) > s.step {
		avail = avail[:s.step]
	}
	n := copy(p, avail)
	s.pos += n
	return n, nil
}

func encodeRawTCPRequestBody(addrLen uint64, addrLenWidth int, addr []byte, padLen uint64, padLenWidth int, pad []byte, tail []byte) []byte {
	var b []byte
	if addrLenWidth > 0 {
		b = quicvarint.AppendWithLen(b, addrLen, addrLenWidth)
	} else {
		b = quicvarint.Append(b, addrLen)
	}
	b = append(b, addr...)
	if padLenWidth > 0 {
		b = quicvarint.AppendWithLen(b, padLen, padLenWidth)
	} else {
		b = quicvarint.Append(b, padLen)
	}
	b = append(b, pad...)
	b = append(b, tail...)
	return b
}

func encodeRawTCPResponse(status byte, msgLen uint64, msgLenWidth int, msg []byte, padLen uint64, padLenWidth int, pad []byte, tail []byte) []byte {
	b := []byte{status}
	if msgLenWidth > 0 {
		b = quicvarint.AppendWithLen(b, msgLen, msgLenWidth)
	} else {
		b = quicvarint.Append(b, msgLen)
	}
	b = append(b, msg...)
	if padLenWidth > 0 {
		b = quicvarint.AppendWithLen(b, padLen, padLenWidth)
	} else {
		b = quicvarint.Append(b, padLen)
	}
	b = append(b, pad...)
	b = append(b, tail...)
	return b
}

func readTCPRequestReference(r io.Reader) (string, error) {
	bReader := quicvarint.NewReader(r)
	addrLen, err := quicvarint.Read(bReader)
	if err != nil {
		return "", err
	}
	if addrLen == 0 || addrLen > MaxAddressLength {
		return "", hyerrors.ProtocolError{Message: "invalid address length"}
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(r, addrBuf); err != nil {
		return "", err
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return "", err
	}
	if paddingLen > MaxPaddingLength {
		return "", hyerrors.ProtocolError{Message: "invalid padding length"}
	}
	if paddingLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(paddingLen)); err != nil {
			return "", err
		}
	}
	return string(addrBuf), nil
}

func readTCPResponseReference(r io.Reader) (bool, string, error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return false, "", err
	}
	bReader := quicvarint.NewReader(r)
	msgLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", err
	}
	if msgLen > MaxMessageLength {
		return false, "", hyerrors.ProtocolError{Message: "invalid message length"}
	}
	var msgBuf []byte
	if msgLen > 0 {
		msgBuf = make([]byte, msgLen)
		if _, err := io.ReadFull(r, msgBuf); err != nil {
			return false, "", err
		}
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return false, "", err
	}
	if paddingLen > MaxPaddingLength {
		return false, "", hyerrors.ProtocolError{Message: "invalid padding length"}
	}
	if paddingLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(paddingLen)); err != nil {
			return false, "", err
		}
	}
	return status[0] == 0, string(msgBuf), nil
}

func TestReadTCPRequestBoundariesAndZeroExtraAllocs(t *testing.T) {
	tail := []byte("COALESCED-HTTP-PAYLOAD")

	// Reject addrLen == 0 and addrLen > MaxAddressLength with ProtocolError.
	for _, badLen := range []uint64{0, MaxAddressLength + 1, 65535} {
		wire := quicvarint.Append(nil, badLen)
		_, err := ReadTCPRequest(&streamOnlyReader{data: wire})
		var protoErr hyerrors.ProtocolError
		if !errors.As(err, &protoErr) {
			t.Fatalf("addrLen=%d: err = %v, want ProtocolError", badLen, err)
		}
	}

	// Reject paddingLen > MaxPaddingLength with ProtocolError.
	overPad := encodeRawTCPRequestBody(11, 0, []byte("holy.cc:443"), MaxPaddingLength+1, 0, nil, nil)
	if _, err := ReadTCPRequest(&streamOnlyReader{data: overPad}); !errors.As(err, new(hyerrors.ProtocolError)) {
		t.Fatalf("paddingLen=MaxPaddingLength+1: err = %v, want ProtocolError", err)
	}

	// Exercise pool boundaries: 1, normal, 1528, 1529, 1536, and MaxAddressLength (2048),
	// combined with padding 0, 256, 1536, and MaxPaddingLength (4096), across both
	// io.ByteReader and chunked non-ByteReader streams, preserving trailing coalesced bytes.
	addrSizes := []int{1, 15, tcpFrameBufSize - 8, tcpFrameBufSize - 7, tcpFrameBufSize, MaxAddressLength}
	padSizes := []int{0, 63, 64, 512, tcpFrameBufSize, MaxPaddingLength}
	varintWidths := []int{0, 4, 8}

	for _, addrSz := range addrSizes {
		wantAddr := strings.Repeat("a", addrSz)
		for _, padSz := range padSizes {
			pad := bytes.Repeat([]byte{'p'}, padSz)
			for _, width := range varintWidths {
				if width > 0 && (quicvarint.Len(uint64(addrSz)) > width || quicvarint.Len(uint64(padSz)) > width) {
					continue
				}
				wire := encodeRawTCPRequestBody(uint64(addrSz), width, []byte(wantAddr), uint64(padSz), width, pad, tail)

				for _, step := range []int{0, 1, 7} {
					sr := &streamOnlyReader{data: wire, step: step}
					got, err := ReadTCPRequest(sr)
					if err != nil {
						t.Fatalf("addrSz=%d padSz=%d width=%d step=%d: err=%v", addrSz, padSz, width, step, err)
					}
					if got != wantAddr {
						t.Fatalf("addrSz=%d padSz=%d: got len %d, want %d", addrSz, padSz, len(got), len(wantAddr))
					}
					rem, _ := io.ReadAll(sr)
					if !bytes.Equal(rem, tail) {
						t.Fatalf("addrSz=%d padSz=%d: trailing bytes = %q, want %q", addrSz, padSz, rem, tail)
					}
				}

				br := bytes.NewReader(wire)
				got, err := ReadTCPRequest(br)
				if err != nil || got != wantAddr {
					t.Fatalf("ByteReader addrSz=%d padSz=%d: got=(%d, %v)", addrSz, padSz, len(got), err)
				}
				rem, _ := io.ReadAll(br)
				if !bytes.Equal(rem, tail) {
					t.Fatalf("ByteReader trailing bytes = %q, want %q", rem, tail)
				}
			}
		}
	}

	// Truncated EOF at every byte position of a max-sized frame must fail cleanly.
	full := encodeRawTCPRequestBody(MaxAddressLength, 4, bytes.Repeat([]byte{'z'}, MaxAddressLength), MaxPaddingLength, 4, bytes.Repeat([]byte{'x'}, MaxPaddingLength), nil)
	for cut := range len(full) {
		if _, err := ReadTCPRequest(&streamOnlyReader{data: full[:cut]}); err == nil {
			t.Fatalf("truncated ReadTCPRequest at %d/%d unexpectedly succeeded", cut, len(full))
		}
		if _, err := ReadTCPRequest(bytes.NewReader(full[:cut])); err == nil {
			t.Fatalf("truncated ByteReader ReadTCPRequest at %d/%d unexpectedly succeeded", cut, len(full))
		}
	}

	// Allocation contract on non-ByteReader stream: exactly 1 alloc (the returned string).
	normalWire := encodeRawTCPRequestBody(15, 0, []byte("example.com:443"), 256, 0, bytes.Repeat([]byte{'p'}, 256), nil)
	sr := &streamOnlyReader{}
	var sink string
	allocs := testing.AllocsPerRun(1000, func() {
		sr.Reset(normalWire)
		var err error
		sink, err = ReadTCPRequest(sr)
		if err != nil {
			t.Fatal(err)
		}
	})
	if sink != "example.com:443" {
		t.Fatalf("sink = %q", sink)
	}
	if allocs != 1 {
		t.Fatalf("ReadTCPRequest allocs = %v, want 1 (only returned string)", allocs)
	}
}

func TestReadTCPResponseBoundariesAndZeroExtraAllocs(t *testing.T) {
	tail := []byte("DOWNSTREAM-PAYLOAD")

	// Reject msgLen > MaxMessageLength and paddingLen > MaxPaddingLength.
	overMsg := append([]byte{0}, quicvarint.Append(nil, MaxMessageLength+1)...)
	if _, _, err := ReadTCPResponse(&streamOnlyReader{data: overMsg}); !errors.As(err, new(hyerrors.ProtocolError)) {
		t.Fatalf("msgLen=MaxMessageLength+1: err = %v, want ProtocolError", err)
	}
	overPad := encodeRawTCPResponse(0, 2, 0, []byte("ok"), MaxPaddingLength+1, 0, nil, nil)
	if _, _, err := ReadTCPResponse(&streamOnlyReader{data: overPad}); !errors.As(err, new(hyerrors.ProtocolError)) {
		t.Fatalf("paddingLen=MaxPaddingLength+1: err = %v, want ProtocolError", err)
	}

	msgSizes := []int{0, 1, 9, tcpFrameBufSize - 8, tcpFrameBufSize - 7, tcpFrameBufSize, MaxMessageLength}
	padSizes := []int{0, 63, 128, 768, tcpFrameBufSize, MaxPaddingLength}
	for _, status := range []byte{0, 1} {
		wantOK := status == 0
		for _, msgSz := range msgSizes {
			wantMsg := strings.Repeat("m", msgSz)
			for _, padSz := range padSizes {
				wire := encodeRawTCPResponse(status, uint64(msgSz), 0, []byte(wantMsg), uint64(padSz), 0, bytes.Repeat([]byte{'p'}, padSz), tail)
				for _, step := range []int{0, 1, 5} {
					sr := &streamOnlyReader{data: wire, step: step}
					ok, msg, err := ReadTCPResponse(sr)
					if err != nil || ok != wantOK || msg != wantMsg {
						t.Fatalf("status=%d msgSz=%d padSz=%d step=%d: got (%v, len=%d, %v)", status, msgSz, padSz, step, ok, len(msg), err)
					}
					rem, _ := io.ReadAll(sr)
					if !bytes.Equal(rem, tail) {
						t.Fatalf("trailing bytes = %q, want %q", rem, tail)
					}
				}
			}
		}
	}

	// Truncated EOF at every byte position of a response frame must fail cleanly.
	full := encodeRawTCPResponse(0, MaxMessageLength, 4, bytes.Repeat([]byte{'m'}, MaxMessageLength), MaxPaddingLength, 4, bytes.Repeat([]byte{'p'}, MaxPaddingLength), nil)
	for cut := range len(full) {
		if _, _, err := ReadTCPResponse(&streamOnlyReader{data: full[:cut]}); err == nil {
			t.Fatalf("truncated ReadTCPResponse at %d/%d unexpectedly succeeded", cut, len(full))
		}
	}

	// Allocation contract: 0 allocs when msgLen==0, 1 alloc when msgLen>0 on non-ByteReader stream.
	emptyMsgWire := encodeRawTCPResponse(0, 0, 0, nil, 512, 0, bytes.Repeat([]byte{'p'}, 512), nil)
	connMsgWire := encodeRawTCPResponse(0, 9, 0, []byte("Connected"), 512, 0, bytes.Repeat([]byte{'p'}, 512), nil)
	sr := &streamOnlyReader{}
	allocsEmpty := testing.AllocsPerRun(1000, func() {
		sr.Reset(emptyMsgWire)
		ok, msg, err := ReadTCPResponse(sr)
		if err != nil || !ok || msg != "" {
			t.Fatal(err)
		}
	})
	if allocsEmpty != 0 {
		t.Fatalf("ReadTCPResponse(empty msg) allocs = %v, want 0", allocsEmpty)
	}

	var sinkMsg string
	allocsMsg := testing.AllocsPerRun(1000, func() {
		sr.Reset(connMsgWire)
		var ok bool
		var err error
		ok, sinkMsg, err = ReadTCPResponse(sr)
		if err != nil || !ok {
			t.Fatal(err)
		}
	})
	if sinkMsg != "Connected" {
		t.Fatalf("sinkMsg = %q", sinkMsg)
	}
	if allocsMsg != 1 {
		t.Fatalf("ReadTCPResponse(Connected) allocs = %v, want 1 (only returned string)", allocsMsg)
	}
}

func TestReadTCPFramingDifferentialRandom(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261221, 7))
	for i := range 5000 {
		raw := make([]byte, rng.IntN(512))
		for j := range raw {
			raw[j] = byte(rng.Uint32())
		}

		srGot := &streamOnlyReader{data: raw}
		rRef := bytes.NewReader(raw)
		gotAddr, gotErr := ReadTCPRequest(srGot)
		wantAddr, wantErr := readTCPRequestReference(rRef)
		if (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("req iter %d: gotErr=%v wantErr=%v", i, gotErr, wantErr)
		}
		if gotErr == nil {
			if gotAddr != wantAddr {
				t.Fatalf("req iter %d: gotAddr=%q wantAddr=%q", i, gotAddr, wantAddr)
			}
			if len(raw)-srGot.pos != rRef.Len() {
				t.Fatalf("req iter %d: remaining bytes %d != %d", i, len(raw)-srGot.pos, rRef.Len())
			}
		}

		srResp := &streamOnlyReader{data: raw}
		rRespRef := bytes.NewReader(raw)
		gotOK, gotMsg, gotRErr := ReadTCPResponse(srResp)
		wantOK, wantMsg, wantRErr := readTCPResponseReference(rRespRef)
		if (gotRErr == nil) != (wantRErr == nil) {
			t.Fatalf("resp iter %d: gotErr=%v wantErr=%v", i, gotRErr, wantRErr)
		}
		if gotRErr == nil {
			if gotOK != wantOK || gotMsg != wantMsg {
				t.Fatalf("resp iter %d: got=(%v, %q) want=(%v, %q)", i, gotOK, gotMsg, wantOK, wantMsg)
			}
			if len(raw)-srResp.pos != rRespRef.Len() {
				t.Fatalf("resp iter %d: remaining bytes %d != %d", i, len(raw)-srResp.pos, rRespRef.Len())
			}
		}
	}
}

func BenchmarkReadTCPRequest(b *testing.B) {
	const addr = "www.googleapis.com:443"
	normalWire := encodeRawTCPRequestBody(uint64(len(addr)), 0, []byte(addr), 256, 0, bytes.Repeat([]byte{'p'}, 256), nil)
	maxWire := encodeRawTCPRequestBody(MaxAddressLength, 0, bytes.Repeat([]byte{'a'}, MaxAddressLength), MaxPaddingLength, 0, bytes.Repeat([]byte{'p'}, MaxPaddingLength), nil)

	b.Run("StreamReader_256Pad", func(b *testing.B) {
		sr := &streamOnlyReader{}
		b.ReportAllocs()
		for b.Loop() {
			sr.Reset(normalWire)
			if _, err := ReadTCPRequest(sr); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ByteReader_256Pad", func(b *testing.B) {
		var br bytes.Reader
		b.ReportAllocs()
		for b.Loop() {
			br.Reset(normalWire)
			if _, err := ReadTCPRequest(&br); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StreamReader_MaxAddrMaxPad", func(b *testing.B) {
		sr := &streamOnlyReader{}
		b.ReportAllocs()
		for b.Loop() {
			sr.Reset(maxWire)
			if _, err := ReadTCPRequest(sr); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Reference_StreamReader_256Pad", func(b *testing.B) {
		sr := &streamOnlyReader{}
		b.ReportAllocs()
		for b.Loop() {
			sr.Reset(normalWire)
			if _, err := readTCPRequestReference(sr); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkReadTCPResponse(b *testing.B) {
	emptyMsgWire := encodeRawTCPResponse(0, 0, 0, nil, 512, 0, bytes.Repeat([]byte{'p'}, 512), nil)
	connMsgWire := encodeRawTCPResponse(0, 9, 0, []byte("Connected"), 512, 0, bytes.Repeat([]byte{'p'}, 512), nil)
	maxWire := encodeRawTCPResponse(0, MaxMessageLength, 0, bytes.Repeat([]byte{'m'}, MaxMessageLength), MaxPaddingLength, 0, bytes.Repeat([]byte{'p'}, MaxPaddingLength), nil)

	b.Run("StreamReader_EmptyMsg_512Pad", func(b *testing.B) {
		sr := &streamOnlyReader{}
		b.ReportAllocs()
		for b.Loop() {
			sr.Reset(emptyMsgWire)
			if _, _, err := ReadTCPResponse(sr); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StreamReader_Connected_512Pad", func(b *testing.B) {
		sr := &streamOnlyReader{}
		b.ReportAllocs()
		for b.Loop() {
			sr.Reset(connMsgWire)
			if _, _, err := ReadTCPResponse(sr); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ByteReader_Connected_512Pad", func(b *testing.B) {
		var br bytes.Reader
		b.ReportAllocs()
		for b.Loop() {
			br.Reset(connMsgWire)
			if _, _, err := ReadTCPResponse(&br); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StreamReader_MaxMsgMaxPad", func(b *testing.B) {
		sr := &streamOnlyReader{}
		b.ReportAllocs()
		for b.Loop() {
			sr.Reset(maxWire)
			if _, _, err := ReadTCPResponse(sr); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Reference_StreamReader_Connected_512Pad", func(b *testing.B) {
		sr := &streamOnlyReader{}
		b.ReportAllocs()
		for b.Loop() {
			sr.Reset(connMsgWire)
			if _, _, err := readTCPResponseReference(sr); err != nil {
				b.Fatal(err)
			}
		}
	})
}
