package socks5

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/txthinking/socks5"

	"github.com/apernet/hysteria/app/v2/internal/proxymux/diagnostics"
	"github.com/apernet/hysteria/core/v2/client"
)

type handshakeConn struct {
	net.Conn
	input          *bytes.Reader
	writes, failAt int
	closed         bool
}

func (c *handshakeConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}
func (c *handshakeConn) Read(p []byte) (int, error) { return c.input.Read(p) }
func (c *handshakeConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == c.failAt {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}
func (c *handshakeConn) Close() error { c.closed = true; return nil }

type handshakeClient struct {
	client.Client
	tcp   net.Conn
	udp   client.HyUDPConn
	err   error
	calls int
}

func (c *handshakeClient) TCP(string) (net.Conn, error) {
	c.calls++
	return c.tcp, c.err
}

func (c *handshakeClient) UDP() (client.HyUDPConn, error) {
	c.calls++
	return c.udp, c.err
}

type udpSession struct {
	client.HyUDPConn
	closed bool
}

func (c *udpSession) Close() error { c.closed = true; return nil }

func requestBytes(cmd byte) []byte {
	return []byte{5, 1, 0, 5, cmd, 0, socks5.ATYPDomain, 1, 'x', 0, 80}
}

func TestServerDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name   string
		data   []byte
		auth   bool
		failAt int
		want   diagnostics.Snapshot
	}{
		{"empty greeting", nil, false, 0, diagnostics.Snapshot{Malformed: 1}},
		{"truncated methods", []byte{5, 255, 0}, false, 0, diagnostics.Snapshot{Malformed: 1}},
		{"unsupported method", []byte{5, 1, 2}, false, 0, diagnostics.Snapshot{UnsupportedMethods: 1}},
		{"method write error", []byte{5, 1, 0}, false, 1, diagnostics.Snapshot{ReplyErrors: 1}},
		{"truncated auth", []byte{5, 1, 2, 1, 255}, true, 0, diagnostics.Snapshot{Malformed: 1}},
		{"rejected auth", []byte{5, 1, 2, 1, 1, 0, 1, 0}, true, 0, diagnostics.Snapshot{AuthRejected: 1}},
		{"empty domain", []byte{5, 1, 0, 5, 1, 0, 3, 0}, false, 0, diagnostics.Snapshot{Malformed: 1}},
		{"truncated domain", []byte{5, 1, 0, 5, 1, 0, 3, 255, 'x'}, false, 0, diagnostics.Snapshot{Malformed: 1}},
		{"truncated port", requestBytes(socks5.CmdConnect)[:10], false, 0, diagnostics.Snapshot{Malformed: 1}},
		{"bind", requestBytes(socks5.CmdBind), false, 0, diagnostics.Snapshot{UnsupportedCommands: 1}},
		{"disabled UDP", requestBytes(socks5.CmdUDP), false, 0, diagnostics.Snapshot{UnsupportedCommands: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hy := &handshakeClient{}
			s := &Server{HyClient: hy, DisableUDP: true}
			if tc.auth {
				s.AuthFunc = func(string, string) bool { return false }
			}
			for _, enabled := range []bool{false, true} {
				if enabled {
					s.EnableDiagnostics()
				}
				conn := &handshakeConn{input: bytes.NewReader(tc.data), failAt: tc.failAt}
				s.dispatch(conn)
				require.True(t, conn.closed)
				require.Zero(t, hy.calls)
				if enabled {
					require.Equal(t, tc.want, s.Snapshot())
				} else {
					require.Equal(t, diagnostics.Snapshot{}, s.Snapshot())
				}
			}
		})
	}
}

func TestServerDialAndReplyFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cmd     byte
		dialErr error
	}{
		{"tcp dial", socks5.CmdConnect, context.DeadlineExceeded},
		{"udp dial", socks5.CmdUDP, context.DeadlineExceeded},
		{"tcp reply", socks5.CmdConnect, nil},
		{"udp reply", socks5.CmdUDP, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hy := &handshakeClient{err: tc.dialErr}
			s := &Server{HyClient: hy}
			s.EnableDiagnostics()
			conn := &handshakeConn{input: bytes.NewReader(requestBytes(tc.cmd))}
			want := diagnostics.Snapshot{Accepted: 1}
			if tc.dialErr != nil {
				want.DialErrors.Timeout = 1
			} else {
				conn.failAt = 2
				want.ReplyErrors = 1
				if tc.cmd == socks5.CmdConnect {
					hy.tcp = &handshakeConn{input: bytes.NewReader(nil)}
				} else {
					hy.udp = &udpSession{}
				}
			}
			s.dispatch(conn)
			require.True(t, conn.closed)
			require.Equal(t, 1, hy.calls)
			require.Equal(t, want, s.Snapshot())
			if hy.tcp != nil {
				require.True(t, hy.tcp.(*handshakeConn).closed)
			}
			if hy.udp != nil {
				require.True(t, hy.udp.(*udpSession).closed)
			}
		})
	}
}
