package sniff

import (
	"testing"

	"github.com/apernet/hysteria/extras/v2/utils"
)

func TestSnifferCheckPortRange(t *testing.T) {
	ports := utils.PortUnion{{Start: 80, End: 80}}
	h := &Sniffer{RewriteDomain: true, TCPPorts: ports, UDPPorts: ports}
	for _, udp := range []bool{false, true} {
		if !h.Check(udp, "src.test:80") || h.Check(udp, "src.test:65616") || h.Check(udp, "src.test:-65456") {
			t.Error("invalid port selection")
		}
	}
	all := &Sniffer{RewriteDomain: true}
	if !all.Check(true, "src.test:65535") || !all.Check(false, "src.test:0") || all.Check(false, "src.test:65536") {
		t.Error("unexpected port boundary")
	}
}

func TestSnifferNilInputs(t *testing.T) {
	h := &Sniffer{}
	addr := "src.test:80"
	if (*Sniffer)(nil).Check(false, addr) {
		t.Error("nil sniffer accepted request")
	}
	if _, err := h.TCP(nil, &addr); err == nil {
		t.Error("nil stream accepted")
	}
	if done, err := h.UDP(nil, nil); !done || err == nil {
		t.Error("nil address did not stop sniffing")
	}
}

func TestSnifferNilStreamAndAddress(t *testing.T) {
	h := &Sniffer{}
	addr := "src.test:80"
	if _, err := h.TCP((*syntheticStream)(nil), &addr); err == nil {
		t.Error("typed nil stream accepted")
	}
	stream := &syntheticStream{data: "untouched"}
	if _, err := h.TCP(stream, nil); err == nil || stream.data != "untouched" {
		t.Error("nil address did not stop reading")
	}
}
