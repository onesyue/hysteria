package sniff

import (
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

type syntheticStream struct {
	server.HyStream
	data        string
	readErr     error
	deadlineErr error
	deadlineSet bool
}

func (s *syntheticStream) SetReadDeadline(t time.Time) error {
	s.deadlineSet = !t.IsZero()
	return s.deadlineErr
}

func (s *syntheticStream) Read(p []byte) (int, error) {
	n := copy(p, s.data)
	s.data = s.data[n:]
	if len(s.data) != 0 {
		return n, nil
	}
	return n, s.readErr
}

func TestDiagnosticSnifferTCP(t *testing.T) {
	const request = "GET / HTTP/1.1\r\nHost: match.test:8080\r\n\r\n"
	const src = "src.test:80"
	const dst = "match.test:80"
	for _, tc := range []struct {
		name, data, addr, wantAddr string
		readErr                    error
		want                       Diagnostics
	}{
		{"match", request, src, dst, io.EOF, Diagnostics{Matches: 1}},
		{"same host", request, dst, dst, io.EOF, Diagnostics{Matches: 1}},
		{"complete with timeout", request, src, dst, os.ErrDeadlineExceeded, Diagnostics{Matches: 1}},
		{"wrapped timeout", "GET / HTTP/1.1\r\n", src, src, fmt.Errorf("read: %w", os.ErrDeadlineExceeded), Diagnostics{Timeouts: 1}},
		{"short TLS", "\x16\x03", src, src, io.EOF, Diagnostics{Misses: 1}},
		{"TLS timeout", "\x16\x03", src, src, os.ErrDeadlineExceeded, Diagnostics{Timeouts: 1}},
		{"unusable destination", request, "invalid", "invalid", io.EOF, Diagnostics{Misses: 1}},
		{"invalid host", "GET / HTTP/1.1\r\nHost: bad!name\r\n\r\n", src, src, io.EOF, Diagnostics{Misses: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d DiagnosticSniffer
			addr := tc.addr
			stream := &syntheticStream{data: tc.data, readErr: tc.readErr}
			putback, err := d.TCP(stream, &addr)
			if err != nil || string(putback) != tc.data || addr != tc.wantAddr || stream.deadlineSet {
				t.Fatal("unexpected TCP result, replay or deadline")
			}
			if got := d.Snapshot(); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestDiagnosticSnifferDeadlineError(t *testing.T) {
	var d DiagnosticSniffer
	addr := "src.test:80"
	for _, cause := range []error{io.ErrClosedPipe, os.ErrDeadlineExceeded} {
		buf, err := d.TCP(&syntheticStream{deadlineErr: cause}, &addr)
		if buf != nil || err != cause {
			t.Error("deadline error was not propagated")
		}
	}
	if d.Snapshot() != (Diagnostics{Misses: 1, Timeouts: 1}) {
		t.Error("deadline error counts")
	}
}

func TestDiagnosticSnifferUDP(t *testing.T) {
	var d DiagnosticSniffer
	addr := "src.test:443"
	d.Check(true, addr)
	if done, err := d.UDP(nil, &addr); done || err != nil || d.Snapshot() != (Diagnostics{}) {
		t.Fatal("pending UDP inspection counted")
	}
	if done, err := d.UDP([][]byte{{0xc0}}, &addr); !done || err != nil || addr != "src.test:443" {
		t.Fatal("unexpected short packet result")
	}
	got := d.Snapshot()
	if got != (Diagnostics{Misses: 1}) {
		t.Fatalf("got %+v", got)
	}
	got.Misses++
	if d.Snapshot().Misses != 1 || new(DiagnosticSniffer).Snapshot() != (Diagnostics{}) {
		t.Fatal("snapshot not isolated")
	}
}

func TestNilDiagnosticSniffer(t *testing.T) {
	var d *DiagnosticSniffer
	var hook server.RequestHook = d
	addr := "src.test:80"
	if hook.Check(false, addr) || d.Snapshot() != (Diagnostics{}) {
		t.Error("nil hook enabled")
	}
	if _, err := hook.TCP(&syntheticStream{readErr: io.EOF}, &addr); err == nil {
		t.Error("nil hook accepted TCP")
	}
	if done, err := hook.UDP(nil, &addr); !done || err == nil {
		t.Error("nil hook accepted UDP")
	}
}

func TestDiagnosticSnifferConcurrent(t *testing.T) {
	var d DiagnosticSniffer
	var wg sync.WaitGroup
	const n = 32
	for range n {
		wg.Go(func() {
			addr := "src.test:80"
			_, _ = d.TCP(&syntheticStream{data: "GET / HTTP/1.1\r\nHost: match.test\r\n\r\n", readErr: io.EOF}, &addr)
			_, _ = d.UDP([][]byte{nil}, &addr)
			_, _ = d.TCP(&syntheticStream{readErr: os.ErrDeadlineExceeded}, &addr)
			if got := d.Snapshot(); got.Matches < got.Misses || got.Misses < got.Timeouts {
				t.Error("inconsistent snapshot")
			}
		})
	}
	wg.Wait()
	if got := d.Snapshot(); got != (Diagnostics{Matches: n, Misses: n, Timeouts: n}) {
		t.Fatalf("got %+v", got)
	}
}
