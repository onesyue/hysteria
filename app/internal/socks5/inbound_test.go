package socks5

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/txthinking/socks5"

	"github.com/apernet/hysteria/core/v2/client"
)

type memoryConn struct {
	net.Conn
	input     *bytes.Reader
	reply     bytes.Buffer
	failWrite bool
	closed    bool
}

func (c *memoryConn) Read(p []byte) (int, error) { return c.input.Read(p) }

func (c *memoryConn) Write(p []byte) (int, error) {
	if c.failWrite {
		return 0, io.ErrClosedPipe
	}
	return c.reply.Write(p)
}

func (c *memoryConn) Close() error         { c.closed = true; return nil }
func (c *memoryConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv6loopback, Port: 1} }
func (c *memoryConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv6loopback, Port: 2} }

func TestDispatchRejectsInvalidRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request []byte
		want    byte
	}{
		{"address type", []byte{5, 1, 0, 9}, socks5.RepAddressNotSupported},
		{"empty domain", []byte{5, 1, 0, 3, 0}, socks5.RepAddressNotSupported},
		{"reserved", []byte{5, 1, 1, 3, 1, 'x', 0, 1}, socks5.RepServerFailure},
		{"unsupported command", []byte{5, 2, 0, 3, 1, 'x', 0, 1}, socks5.RepCommandNotSupported},
		{"udp disabled", []byte{5, 3, 0, 3, 1, 'x', 0, 1}, socks5.RepCommandNotSupported},
		{"truncated", []byte{5, 1, 0, 3, 7, 'x'}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &memoryConn{input: bytes.NewReader(append([]byte{5, 1, 0}, tc.request...))}
			(&Server{DisableUDP: true}).dispatch(conn)
			got := conn.reply.Bytes()
			if !conn.closed || len(got) < 2 || got[1] != 0 {
				t.Fatal("negotiation or shutdown failed")
			}
			if tc.want == 0 {
				if len(got) != 2 {
					t.Fatal("replied to truncated request")
				}
			} else if len(got) != 12 || got[3] != tc.want {
				t.Fatal("wrong failure reply")
			}
		})
	}
}

func TestSOCKSAuth(t *testing.T) {
	for _, tc := range []struct {
		name           string
		input          []byte
		called, accept bool
		want           []byte
	}{
		{"no matching method", []byte{5, 1, 0}, false, false, []byte{5, 255}},
		{"empty username", []byte{5, 1, 2, 1, 0}, false, false, []byte{5, 2, 1, 1}},
		{"empty password", []byte{5, 1, 2, 1, 1, 'a', 0}, false, false, []byte{5, 2, 1, 1}},
		{"truncated", []byte{5, 1, 2, 1, 1, 'a', 2, 'b'}, false, false, []byte{5, 2}},
		{"denied", []byte{5, 1, 2, 1, 1, 'a', 1, 'b'}, true, false, []byte{5, 2, 1, 1}},
		{"accepted", []byte{5, 1, 2, 1, 1, 'a', 1, 'b'}, true, true, []byte{5, 2, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			s := &Server{AuthFunc: func(a, b string) bool { called = true; return a == "a" && b == "b" && tc.accept }}
			conn := &memoryConn{input: bytes.NewReader(tc.input)}
			ok, _ := s.negotiate(conn)
			if ok != tc.accept || called != tc.called || !bytes.Equal(conn.reply.Bytes(), tc.want) {
				t.Fatal("unexpected authentication decision or reply")
			}
		})
	}
}

type proxyClient struct {
	client.Client
	remote *memoryConn
	udp    *testUDPConn
}

func (c proxyClient) TCP(string) (net.Conn, error) { return c.remote, nil }

func TestTCPReplyFailureStopsRelay(t *testing.T) {
	local, remote := &memoryConn{failWrite: true}, &memoryConn{}
	s := &Server{HyClient: proxyClient{remote: remote}}
	s.handleTCP(local, socks5.NewRequest(1, socks5.ATYPDomain, []byte("example.test"), []byte{0, 80}))
	if !local.closed || !remote.closed {
		t.Fatal("failed reply left connections open")
	}
}

type testUDPConn struct {
	client.HyUDPConn
	closed bool
}

func (c *testUDPConn) Close() error { c.closed = true; return nil }

func (c proxyClient) UDP() (client.HyUDPConn, error) { return c.udp, nil }

func TestUDPReplyFailureStopsRelay(t *testing.T) {
	local, remote := &memoryConn{failWrite: true}, &testUDPConn{}
	s := &Server{HyClient: proxyClient{udp: remote}}
	s.handleUDP(local)
	if !local.closed || !remote.closed {
		t.Fatal("failed reply left association open")
	}
}

func TestUDPAssociation(t *testing.T) {
	peer := netip.IPv6Loopback()
	src := netip.AddrPortFrom(peer, 42)
	data := []byte{0, 0, 0, 3, 1, 'x', 0, 80, 1}
	full := make([]byte, udpBufferSize)
	copy(full, data)
	if parseDatagram(data, src, peer, 0) == nil || parseDatagram(full, src, peer, 42) == nil {
		t.Fatal("valid packet rejected")
	}
	if parseDatagram(data, src, netip.IPv6Unspecified(), 0) != nil || parseDatagram(data, src, peer, 43) != nil ||
		parseDatagram(data, netip.AddrPortFrom(peer, 0), peer, 0) != nil {
		t.Fatal("unrelated sender admitted")
	}
	for _, invalid := range [][]byte{nil, data[:3], data[:6], append(full, 1)} {
		if parseDatagram(invalid, src, peer, 0) != nil {
			t.Fatal("bad length accepted")
		}
	}
	for i := range 3 {
		b := bytes.Clone(data)
		b[i] = 1
		if parseDatagram(b, src, peer, 0) != nil {
			t.Fatal("reserved field or fragment accepted")
		}
	}
}

func FuzzSOCKSDatagram(f *testing.F) {
	f.Add([]byte{0, 0, 0, 3, 1, 'x', 0, 80, 1})
	f.Add([]byte{0, 0, 0, 3, 255})
	peer := netip.IPv6Loopback()
	src := netip.AddrPortFrom(peer, 1)
	f.Fuzz(func(t *testing.T, data []byte) {
		if d := parseDatagram(data, src, peer, 0); d != nil {
			if len(data) > udpBufferSize || d.Frag != 0 || d.Address() == "" || len(d.Data) > len(data) {
				t.Fatal("invalid parsed datagram")
			}
		}
	})
}
