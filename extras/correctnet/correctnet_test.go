package correctnet

import (
	"errors"
	"net"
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
