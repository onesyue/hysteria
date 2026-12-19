package server

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/apernet/quic-go"

	"github.com/apernet/hysteria/core/v2/client"
	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type rejectAuth struct{}

func (rejectAuth) Authenticate(net.Addr, string, uint64) (bool, string) { return false, "" }

type rejectRegistration struct{ meterLogger }

func (*rejectRegistration) TrackConnection(string, func() error) (func(), bool) { return nil, false }

// Exercise the real handshake and close hooks on loopback with the repository's
// test certificate. No application data or peer addresses enter the snapshot.
func TestLifecycleQUIC(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	if err != nil {
		t.Fatal("test certificate unavailable")
	}
	for _, name := range []string{"handshake", "auth", "registration", "success", "callback_close"} {
		t.Run(name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "localhost:0")
			if err != nil {
				t.Fatal("loopback socket unavailable")
			}
			t.Cleanup(func() { _ = pc.Close() })
			l := new(Lifecycle)
			cl := new(client.Lifecycle)
			var notified atomic.Int32
			cfg := &Config{
				Conn: pc, Lifecycle: l, Authenticator: sessionLimitAuth{},
				TLSConfig:  TLSConfig{Certificates: []tls.Certificate{cert}},
				QUICConfig: QUICConfig{PreAuthReceiveLimit: 65536, NotifyConnectionClosed: func(*quic.Conn) { notified.Add(1) }},
			}
			var want LifecycleSnapshot
			var wantClient client.LifecycleSnapshot
			var destination net.Conn
			switch name {
			case "handshake":
				cfg.TLSConfig = TLSConfig{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("synthetic refusal") }}
				want.HandshakeFailures = 1
				wantClient.HandshakeFailures = 1
			case "auth":
				cfg.Authenticator = rejectAuth{}
				want.AuthRejections = 1
				wantClient.AuthRejections = 1
			case "registration":
				cfg.TrafficLogger = new(rejectRegistration)
				want.RegistrationRejections = 1
				wantClient.AuthRejections = 1
			default:
				a, b := net.Pipe()
				destination = b
				t.Cleanup(func() { _ = a.Close() })
				t.Cleanup(func() { _ = b.Close() })
				cfg.Outbound = &staticTCPOutbound{conn: a}
				wantClient.LocalCloses = 1
			}
			server, err := NewServer(cfg)
			if err != nil {
				t.Fatal("test server creation failed")
			}
			t.Cleanup(func() { _ = server.Close() })
			go server.Serve()
			cc := &client.Config{ServerAddr: pc.LocalAddr(), Lifecycle: cl, TLSConfig: client.TLSConfig{ServerName: "localhost", InsecureSkipVerify: true}}
			if name == "callback_close" {
				called := false
				rc, err := client.NewReconnectableClient(func() (*client.Config, error) { return cc, nil }, func(c client.Client, _ *client.HandshakeInfo, _ int) {
					called = true
					_ = c.Close()
				}, true)
				if err != nil {
					t.Fatal("lazy client initialization failed")
				}
				if _, err = rc.UDP(); !called || err == nil {
					t.Fatal("callback could not close client")
				}
			} else {
				c, _, err := client.NewClient(cc)
				if c != nil {
					t.Cleanup(func() { _ = c.Close() })
				}
				var auth coreErrs.AuthError
				var connect coreErrs.ConnectError
				switch name {
				case "handshake":
					if !errors.As(err, &connect) {
						t.Fatal("missing handshake error")
					}
				case "auth", "registration":
					if !errors.As(err, &auth) {
						t.Fatal("missing authentication error")
					}
				case "success":
					if err != nil {
						t.Fatal("test handshake failed")
					}
					tcp, err := c.TCP("synthetic")
					if err != nil {
						t.Fatal("TCP setup failed")
					}
					udp, err := c.UDP()
					if err != nil {
						t.Fatal("UDP setup failed")
					}
					if cl.Snapshot() != (client.LifecycleSnapshot{ActiveSessions: 1, ActiveTCP: 1, ActiveUDP: 1}) ||
						l.Snapshot() != (LifecycleSnapshot{ActiveSessions: 1, AuthenticatedSessions: 1, ActiveTCP: 1}) {
						t.Fatal("inconsistent live connection counts")
					}
					_ = destination.Close()
					if _, err := tcp.Read(make([]byte, 1)); err != io.EOF {
						t.Fatal("expected clean EOF from target")
					}
					_ = c.Close()
					_ = tcp.Close()
					_ = udp.Close()
				}
			}
			_ = server.Close()
			if notified.Load() != 1 || cl.Snapshot() != wantClient {
				t.Fatalf("close hooks=%d, client counters=%+v", notified.Load(), cl.Snapshot())
			}
			got := l.Snapshot()
			// Server shutdown can win the race against the peer's close frame.
			if name != "handshake" {
				if got.LocalCloses+got.RemoteCloses != 1 {
					t.Fatal("missing connection close")
				}
				got.LocalCloses, got.RemoteCloses = 0, 0
			}
			if got != want {
				t.Fatalf("server counters=%+v", got)
			}
		})
	}
}
