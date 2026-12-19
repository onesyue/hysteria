package forwarding

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/internal/utils_test"
)

func TestUDPTunnel(t *testing.T) {
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	tunnel := &UDPTunnel{HyClient: &utils_test.MockEchoHyClient{}, Remote: "echo.test:53"}
	done := make(chan error, 1)
	go func() { done <- tunnel.Serve(l) }()
	t.Cleanup(func() { stopTunnel(t, l, done) })
	testEcho(t, l.LocalAddr())
}

func TestSessionKey(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
	b := &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 1234}
	assert.NotEqual(t, newSessionKey(a), newSessionKey(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1235}))
	assert.NotEqual(t, newSessionKey(a), newSessionKey(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 1234}))
	assert.NotEqual(t, newSessionKey(a), newSessionKey(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234}))
	assert.Equal(t, newSessionKey(a), newSessionKey(b))
	// Other kinds of addresses, and invalid ones, are keyed by their string
	assert.Equal(t, newSessionKey(&net.UnixAddr{Name: "a"}), newSessionKey(&net.UnixAddr{Name: "a"}))
	assert.NotEqual(t, newSessionKey(&net.UnixAddr{Name: "a"}), newSessionKey(&net.UnixAddr{Name: "b"}))
	assert.NotEqual(t, newSessionKey(&net.UDPAddr{Port: 1}), newSessionKey(&net.UDPAddr{Port: 2}))
}

func TestAtomicTime(t *testing.T) {
	now := time.Now()
	at := newAtomicTime(now)
	assert.True(t, at.Get().Equal(now))
	later := now.Add(42 * time.Second)
	at.Set(later)
	assert.True(t, at.Get().Equal(later))
	assert.Equal(t, 42*time.Second, at.Get().Sub(now))
}
