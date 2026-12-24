package outbounds

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMissingOutbound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		adapter *PluggableOutboundAdapter
	}{
		{"nil adapter", nil},
		{"empty adapter", &PluggableOutboundAdapter{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const target = "example.test:443"
			tcp, err := tc.adapter.TCP(nil, target)
			require.ErrorIs(t, err, errMissingOutbound)
			require.Nil(t, tcp)
			udp, err := tc.adapter.UDP(nil, target)
			require.ErrorIs(t, err, errMissingOutbound)
			require.Nil(t, udp)
			require.ErrorIs(t, tc.adapter.CheckUDP(nil, target), errMissingOutbound)
		})
	}
	ob := newMockPluggableOutbound(t)
	ob.EXPECT().UDP(&AddrEx{Host: "example.test", Port: 443}).Return(nil, nil).Once()
	conn, err := (&PluggableOutboundAdapter{ob}).UDP(nil, "example.test:443")
	require.Error(t, err)
	require.Nil(t, conn)
}

func TestMissingDialer(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  PluggableOutbound
		host string
	}{
		{"IPv4", &directOutbound{}, "192.0.2.1"},
		{"IPv6", &directOutbound{}, "2001:db8::1"},
		{"HTTP", &httpOutbound{}, "example.test"},
		{"SOCKS5", &socks5Outbound{}, "example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := tc.out.TCP(&AddrEx{Host: tc.host, Port: 443})
			require.ErrorIs(t, err, errMissingDialer)
			require.Nil(t, conn)
			_, err = tc.out.TCP(nil)
			require.ErrorIs(t, err, errMissingAddress)
		})
	}
	_, err := newFastOpenDialer(nil).Dial("tcp", "example.test:80")
	require.ErrorIs(t, err, errMissingDialer)
	_, err = (&socks5Outbound{}).UDP(nil)
	require.ErrorIs(t, err, errMissingDialer)
	_, err = (&directOutbound{BindIP4: net.IPv4zero}).UDP(nil)
	require.ErrorIs(t, err, errMissingAddress)
	for _, u := range []UDPConn{&directOutboundUDPConn{}, &socks5UDPConn{}} {
		_, err = u.WriteTo(nil, nil)
		require.ErrorIs(t, err, errMissingAddress)
	}
}

func TestResolverConfig(t *testing.T) {
	const target = "192.0.2.1"
	for _, tc := range []struct {
		name        string
		newResolver func(PluggableOutbound) PluggableOutbound
	}{
		{"system", NewSystemResolver},
		{"standard", func(next PluggableOutbound) PluggableOutbound {
			return NewStandardResolverUDP(target, 0, next)
		}},
		{"HTTPS", func(next PluggableOutbound) PluggableOutbound {
			return NewDoHResolver(target, 0, "", false, next)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.newResolver(nil)
			addr := &AddrEx{Host: target, Port: 443}
			_, err := r.TCP(addr)
			require.ErrorIs(t, err, errMissingOutbound)
			_, err = r.UDP(addr)
			require.ErrorIs(t, err, errMissingOutbound)
			require.ErrorIs(t, r.CheckUDP(addr), errMissingOutbound)
			require.Nil(t, addr.ResolveInfo)
			r = tc.newResolver(newMockPluggableOutbound(t))
			require.ErrorIs(t, r.CheckUDP(nil), errMissingAddress)
		})
	}
}

func TestResolverTimeout(t *testing.T) {
	for _, tc := range []struct {
		name          string
		timeout, want time.Duration
	}{
		{"negative", -time.Second, resolverDefaultTimeout},
		{"zero", 0, resolverDefaultTimeout},
		{"positive", time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := NewStandardResolverUDP("192.0.2.1", tc.timeout, nil).(*standardResolver)
			doh := NewDoHResolver("192.0.2.1", tc.timeout, "", false, nil).(*dohResolver)
			require.Equal(t, tc.want, dns.Client.Timeout)
			require.Equal(t, tc.want, doh.Resolver.HTTPClient.Timeout)
		})
	}
}

func TestHTTPProxyAddress(t *testing.T) {
	for _, tc := range []struct {
		name, proxy, want string
	}{
		{"empty", "http://", ""},
		{"missing host", "https://:443", ""},
		{"IPv6", "http://[::1]", "[::1]:80"},
		{"IPv6 HTTPS", "https://[::1]", "[::1]:443"},
		{"explicit", "https://[::1]:8443", "[::1]:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := NewHTTPOutbound(tc.proxy, false)
			if tc.want == "" {
				require.ErrorIs(t, err, errMissingAddress)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, out.(*httpOutbound).Addr)
		})
	}
}

func TestHTTPConnectWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer peer.Close()
		defer client.Close()
		req, err := (&httpOutbound{}).addrExToRequest(&AddrEx{Host: "example.test", Port: 443})
		require.NoError(t, err)
		start := time.Now()
		_, err = httpConnect(client, req)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, httpRequestTimeout, time.Since(start))
		_, err = peer.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	})
}

func TestHTTPConnectConcurrentReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer peer.Close()
		req, err := (&httpOutbound{}).addrExToRequest(&AddrEx{Host: "example.test", Port: 443})
		require.NoError(t, err)
		go func() {
			defer peer.Close()
			if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
				return
			}
			_, _ = io.WriteString(peer, "HTTP/1.1 200 OK\r\n\r\nabcd")
			time.Sleep(2 * httpRequestTimeout)
			_, _ = io.WriteString(peer, "e")
		}()
		conn, err := httpConnect(client, req)
		require.NoError(t, err)
		defer conn.Close()
		got := make([]byte, 4)
		results := make(chan error, len(got))
		for i := range got {
			go func() {
				_, err := io.ReadFull(conn, got[i:i+1])
				results <- err
			}()
		}
		for range got {
			require.NoError(t, <-results)
		}
		require.ElementsMatch(t, []byte("abcd"), got)
		// The CONNECT deadline must not apply to the tunnel.
		_, err = io.ReadFull(conn, got[:1])
		require.NoError(t, err)
		require.Equal(t, byte('e'), got[0])
	})
}

func TestSOCKS5RelayDialFailureClosesControl(t *testing.T) {
	control, peer := net.Pipe()
	defer peer.Close()
	defer control.Close()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	relay, err := newSOCKS5UDPConn(control, "missing-port")
	require.Error(t, err)
	require.Nil(t, relay)
	_, err = peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}
