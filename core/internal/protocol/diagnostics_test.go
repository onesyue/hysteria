package protocol

import (
	"bytes"
	"sync"
	"testing"
)

func TestParseDiagnostics(t *testing.T) {
	if diagnostics.Load() != nil {
		t.Fatal("diagnostics enabled by default")
	}
	var d Diagnostics
	SetDiagnostics(&d)
	t.Cleanup(func() { SetDiagnostics(nil) })

	// A valid request and a truncated padding varint.
	if addr, err := ReadTCPRequest(bytes.NewReader([]byte{1, 'a', 0})); err != nil || addr != "a" {
		t.Fatal("valid request rejected")
	}
	if _, err := ReadTCPRequest(bytes.NewReader([]byte{1, 'a', 0x40})); err == nil {
		t.Fatal("invalid request accepted")
	}
	// Both a successful and a rejected connection are valid response frames.
	for _, status := range []byte{0, 1} {
		if ok, _, err := ReadTCPResponse(bytes.NewReader([]byte{status, 0, 0})); err != nil || ok != (status == 0) {
			t.Fatal("response result changed")
		}
	}
	if _, _, err := ReadTCPResponse(bytes.NewReader([]byte{0, 0, 1})); err == nil {
		t.Fatal("missing padding accepted")
	}
	wire := []byte{0, 0, 0, 0, 0, 0, 0, 1, 1, 'a', 'b'}
	if _, err := ParseUDPMessage(wire); err != nil {
		t.Fatal("valid datagram rejected")
	}
	if _, err := ParseUDPMessageReuseAddr(wire, "a"); err != nil {
		t.Fatal("valid datagram with reused address rejected")
	}
	if _, err := ParseUDPMessage(nil); err == nil {
		t.Fatal("empty datagram accepted")
	}
	if _, err := ParseUDPMessageReuseAddr(wire[:10], "a"); err == nil {
		t.Fatal("empty payload accepted")
	}
	want := DiagnosticSnapshot{
		TCPRequestsParsed: 1, TCPRequestErrors: 1,
		TCPResponsesParsed: 2, TCPResponseErrors: 1,
		UDPParsed: 2, UDPErrors: 2,
	}
	if got := d.Snapshot(); got != want {
		t.Fatalf("parse counts = %+v, want %+v", got, want)
	}
	SetDiagnostics(nil)
	_, _ = ParseUDPMessage(wire)
	if d.Snapshot() != want {
		t.Fatal("disabled collector changed")
	}
}

func TestParseDiagnosticsConcurrent(t *testing.T) {
	var a, b Diagnostics
	SetDiagnostics(&a)
	t.Cleanup(func() { SetDiagnostics(nil) })
	var wg sync.WaitGroup
	for _, next := range []*Diagnostics{&a, &b} {
		wg.Go(func() {
			for range 500 {
				SetDiagnostics(next)
				_, _ = ParseUDPMessage(nil)
				_ = next.Snapshot()
			}
		})
	}
	wg.Wait()
	if total := a.Snapshot().UDPErrors + b.Snapshot().UDPErrors; total != 1000 {
		t.Fatalf("counted %d parse errors, want 1000", total)
	}
}
