package correctnet

import (
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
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
			for _, suffix := range []string{"", "4", "6"} {
				tcp := &net.TCPAddr{IP: tc.ip, Port: tc.port}
				l, err := ListenTCP("tcp"+suffix, tcp)
				if l != nil {
					closeListener(t, l)
					t.Fatalf("tcp%s returned a listener for %v", suffix, tcp)
				}
				checkListenAddrError(t, "tcp"+suffix, tcp, err)

				udp := &net.UDPAddr{IP: tc.ip, Port: tc.port}
				c, err := ListenUDP("udp"+suffix, udp)
				if c != nil {
					closeListener(t, c)
					t.Fatalf("udp%s returned a connection for %v", suffix, udp)
				}
				checkListenAddrError(t, "udp"+suffix, udp, err)
			}
		})
	}
	if got := Diagnostics(); got != (DiagnosticSnapshot{}) {
		t.Fatalf("invalid addresses counted as usable families: %+v", got)
	}
}

func checkListenAddrError(t *testing.T, network string, addr net.Addr, err error) {
	t.Helper()
	var op *net.OpError
	var cause *net.AddrError
	if !errors.As(err, &op) || op.Op != "listen" || op.Net != network || op.Addr != addr ||
		!errors.As(err, &cause) || cause.Addr != addr.String() {
		t.Errorf("%s %v: expected listen error wrapping the address error, got %v", network, addr, err)
	}
}

func TestUnknownNetworkBeforeAddress(t *testing.T) {
	l, tcpErr := ListenTCP("tcp5", &net.TCPAddr{Port: -1})
	c, udpErr := ListenUDP("udp5", &net.UDPAddr{Port: -1})
	var unknown net.UnknownNetworkError
	if l != nil || !errors.As(tcpErr, &unknown) || unknown != "tcp5" {
		t.Errorf("unexpected TCP result: %v, %v", l, tcpErr)
	}
	if c != nil || !errors.As(udpErr, &unknown) || unknown != "udp5" {
		t.Errorf("unexpected UDP result: %v, %v", c, udpErr)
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

func TestUDPDatagramBoundaries(t *testing.T) {
	SetDiagnosticsEnabled(true)
	defer SetDiagnosticsEnabled(false)
	receiver, err := ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, receiver)
	sender, err := ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, sender)
	if got := Diagnostics(); got != (DiagnosticSnapshot{IPv4: 1}) {
		t.Fatalf("only automatic family selection should count: %+v", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	if err := receiver.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := sender.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	// A short read discards the tail. The empty datagram is a separate message.
	buf := make([]byte, 4)
	for _, tc := range []struct{ send, want string }{
		{"head-tail", "head"}, {"next", "next"}, {"", ""}, {"end", "end"},
	} {
		if n, err := sender.WriteTo([]byte(tc.send), receiver.LocalAddr()); err != nil || n != len(tc.send) {
			t.Fatalf("sending %q: n=%d, err=%v", tc.send, n, err)
		}
		n, from, err := receiver.ReadFrom(buf)
		// Winsock also reports a size error for a truncated datagram.
		if err != nil && (runtime.GOOS != "windows" || len(tc.send) <= len(buf)) {
			t.Fatal(err)
		}
		if n != len(tc.want) || string(buf[:n]) != tc.want {
			t.Fatalf("sent %q, got %d bytes in %q, want %q", tc.send, n, buf, tc.want)
		}
		if err == nil && (from == nil || from.String() != sender.LocalAddr().String()) {
			t.Fatalf("unexpected sender: %v", from)
		}
	}
}

func TestTCPHalfClose(t *testing.T) {
	l, err := ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, l)
	const timeout = 5 * time.Second
	deadline := time.Now().Add(timeout)
	if err := l.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialTimeout("tcp4", l.Addr().String(), timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, client)
	server, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, server)
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"ab", "cd"} {
		if _, err := server.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(client); err != nil || string(got) != "abcd" {
		t.Fatalf("read through EOF: %q, %v", got, err)
	}
	if _, err := client.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(server, reply); err != nil || string(reply) != "ok" {
		t.Fatalf("read after CloseWrite: %q, %v", reply, err)
	}
}
