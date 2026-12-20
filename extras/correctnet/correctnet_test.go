package correctnet

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
)

func TestListenIPRejectsInvalidProtocol(t *testing.T) {
	conn, err := ListenPacket("ip:65536", "")
	var op *net.OpError
	if conn != nil || !errors.As(err, &op) || op.Op != "listen" {
		t.Fatal("无效的协议应在监听阶段失败并返回空连接")
	}
}

func TestFamilyDiagnostics(t *testing.T) {
	if tcpAddrNetwork(nil) != "tcp" || Diagnostics() != (DiagnosticSnapshot{}) {
		t.Fatal("默认应关闭计数")
	}
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	if udpAddrNetwork(nil) != "udp" || tcpAddrNetwork(&net.TCPAddr{IP: net.IPv4zero}) != "tcp4" ||
		ipAddrNetwork(&net.IPAddr{IP: net.IPv6loopback}) != "ip6" || udpAddrNetwork(&net.UDPAddr{IP: net.IPv4zero.To16()}) != "udp4" {
		t.Fatal("地址族不匹配")
	}
	if Diagnostics() != (DiagnosticSnapshot{Wildcard: 1, IPv4: 2, IPv6: 1}) {
		t.Fatal("地址族计数不匹配")
	}
}

func TestListenResolutionErrors(t *testing.T) {
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	for _, network := range []string{"tcp", "udp", "ip:icmp"} {
		t.Run(network, func(t *testing.T) {
			var err error
			if network == "tcp" {
				var l net.Listener
				l, err = Listen(network, "127.0.0.1")
				if l != nil {
					_ = l.Close()
					t.Fatal("failed listen returned a listener")
				}
			} else {
				address := "127.0.0.1"
				if network == "ip:icmp" {
					address = "invalid\x00address"
				}
				var c net.PacketConn
				c, err = ListenPacket(network, address)
				if c != nil {
					_ = c.Close()
					t.Fatal("failed listen returned a packet connection")
				}
			}
			var op *net.OpError
			if !errors.As(err, &op) || op.Op != "listen" || op.Net != network || errors.Unwrap(op) == nil {
				t.Fatalf("missing listen error context: %v", err)
			}
			var addr *net.AddrError
			if network != "ip:icmp" && !errors.As(err, &addr) {
				t.Fatalf("lost original address error: %v", err)
			}
		})
	}
	var op *net.OpError
	if err := HTTPListenAndServe("127.0.0.1", nil); !errors.As(err, &op) || op.Net != "tcp" {
		t.Fatalf("HTTP listener did not propagate the listen error: %v", err)
	}
	if got := Diagnostics(); got != (DiagnosticSnapshot{}) {
		t.Fatalf("resolution errors selected an address family: %+v", got)
	}
}

func TestMalformedListenAddresses(t *testing.T) {
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	for _, tc := range []struct {
		name string
		ip   net.IP
		port int
	}{
		{"short IP", net.IP{127, 1}, 0},
		{"long IP", make(net.IP, 17), 0},
		{"negative port", net.IPv4zero, -1},
		{"oversized port", net.IPv4zero, 65536},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := ListenTCP("tcp", &net.TCPAddr{IP: tc.ip, Port: tc.port})
			var addr *net.AddrError
			if l != nil || !errors.As(err, &addr) {
				t.Fatalf("TCP listener %v, error %v", l, err)
			}
			c, err := ListenUDP("udp", &net.UDPAddr{IP: tc.ip, Port: tc.port})
			if c != nil || !errors.As(err, &addr) {
				t.Fatalf("UDP listener %v, error %v", c, err)
			}
		})
	}
	if got := Diagnostics(); got != (DiagnosticSnapshot{}) {
		t.Fatalf("invalid addresses counted as usable families: %+v", got)
	}
}

func closeListener(t *testing.T, listener io.Closer) {
	t.Helper()
	if err := listener.Close(); err != nil {
		t.Error(err)
	}
}

func TestListenBindFailureReturnsNil(t *testing.T) {
	l, err := Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, l)
	other, err := Listen("tcp", l.Addr().String())
	var op *net.OpError
	if other != nil || !errors.As(err, &op) || op.Op != "listen" {
		t.Fatalf("duplicate TCP bind: %v, %v", other, err)
	}

	c, err := ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, c)
	duplicate, err := ListenPacket("udp", c.LocalAddr().String())
	if duplicate != nil || !errors.As(err, &op) || op.Op != "listen" {
		t.Fatalf("duplicate UDP bind: %v, %v", duplicate, err)
	}
}

func TestConcurrentListenDiagnostics(t *testing.T) {
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	const workers = 16
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			l, err := Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Error(err)
				return
			}
			defer closeListener(t, l)
			_ = Diagnostics()
			c, err := ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Error(err)
				return
			}
			defer closeListener(t, c)
			if _, err := Listen("tcp", "127.0.0.1"); err == nil {
				t.Error("missing port accepted")
			}
		})
	}
	wg.Wait()
	if got := Diagnostics(); got != (DiagnosticSnapshot{IPv4: 2 * workers}) {
		t.Fatalf("unexpected family counts: %+v", got)
	}
}
