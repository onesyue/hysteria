package udphop

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A single remote port is the only address. Hopping still rotates the local
// socket, and a failed listen must leave that socket in place.
func TestHopSingleRemoteStaysWhileLocalSocketRotates(t *testing.T) {
	remote := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 443}
	current := &stubPacketConn{}
	conn := testHopConn(current)
	conn.Addrs = []net.Addr{remote}
	conn.addrIndex = 0

	next := &stubPacketConn{}
	conn.ListenUDPFunc = func() (net.PacketConn, error) { return next, nil }
	conn.hop(30 * time.Second)

	require.Equal(t, 0, conn.addrIndex)
	require.Same(t, remote, conn.Addrs[conn.addrIndex])
	require.Same(t, next, conn.currentConn)
	require.Same(t, current, conn.prevConn)
	require.False(t, current.closed)

	conn.ListenUDPFunc = func() (net.PacketConn, error) {
		return nil, errors.New("listen failed")
	}
	conn.hop(30 * time.Second)
	require.Same(t, next, conn.currentConn)
	require.Equal(t, 0, conn.addrIndex)
	require.Same(t, remote, conn.Addrs[0])
	require.NoError(t, conn.Close())
}
