//go:build unix || windows

package correctnet

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
)

func checkSocket(t *testing.T, d SocketDiagnostics, network string) {
	t.Helper()
	if d.Err != nil || d.Network != network || d.ReceiveBuffer <= 0 || d.SendBuffer <= 0 {
		t.Fatalf("unexpected %s socket diagnostics: %+v", network, d)
	}
}

func TestListenAndDialWithDiagnostics(t *testing.T) {
	t.Parallel()
	l, d, err := ListenWithDiagnostics("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	checkSocket(t, d, "tcp4")
	if _, ok := l.(*net.TCPListener); !ok {
		t.Fatalf("listener type = %T", l)
	}

	c, d, err := DialContextWithDiagnostics(t.Context(), nil, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	checkSocket(t, d, "tcp4")
	if _, ok := c.(*net.TCPConn); !ok {
		t.Fatalf("connection type = %T", c)
	}
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := c.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := peer.Read(b[:]); err != nil || b[0] != 42 {
		t.Fatalf("read = %v, %v", b, err)
	}
}

func TestDiagnosticsPreserveOperationErrors(t *testing.T) {
	t.Parallel()
	if l, d, err := ListenWithDiagnostics("tcp", "missing-port"); err == nil || l != nil || d != (SocketDiagnostics{}) {
		t.Fatalf("listen = %v, %+v, %v", l, d, err)
	}
	if c, d, err := ListenPacketWithDiagnostics("udp", "missing-port"); err == nil || c != nil || d != (SocketDiagnostics{}) {
		t.Fatalf("listen packet = %v, %+v, %v", c, d, err)
	}

	controlErr := errors.New("control failed")
	dialer := &net.Dialer{Control: func(string, string, syscall.RawConn) error {
		return controlErr
	}}
	c, d, err := DialContextWithDiagnostics(t.Context(), dialer, "tcp4", "127.0.0.1:1")
	if !errors.Is(err, controlErr) || c != nil || d != (SocketDiagnostics{}) {
		t.Fatalf("dial = %v, %+v, %v", c, d, err)
	}
}

func TestPacketDiagnosticsConcurrentClose(t *testing.T) {
	t.Parallel()
	c, d, err := ListenPacketWithDiagnostics("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	checkSocket(t, d, "udp4")
	if _, ok := c.(*net.UDPConn); !ok {
		t.Fatalf("packet connection type = %T", c)
	}
	checkSocket(t, inspectSocket(c, nil), "")
	addr := c.LocalAddr()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got := inspectSocket(c, addr)
			if got != d && !errors.Is(got.Err, net.ErrClosed) {
				t.Errorf("during close: %+v", got)
			}
		})
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	wg.Wait()
	if got := inspectSocket(c, addr); !errors.Is(got.Err, net.ErrClosed) {
		t.Errorf("after close: %+v", got)
	}
}
