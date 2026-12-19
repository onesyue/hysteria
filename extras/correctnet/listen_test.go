package correctnet

import (
	"errors"
	"net"
	"testing"
)

func TestListenFailureReturnsNil(t *testing.T) {
	t.Parallel()
	tcp, err := Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	var op *net.OpError
	if l, err := Listen("tcp", tcp.Addr().String()); l != nil || !errors.As(err, &op) {
		t.Errorf("second TCP listen = (%v, %v), want nil listener and *net.OpError", l, err)
	}

	udp, err := ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if c, err := ListenPacket("udp", udp.LocalAddr().String()); c != nil || !errors.As(err, &op) {
		t.Errorf("second UDP listen = (%v, %v), want nil connection and *net.OpError", c, err)
	}
}
