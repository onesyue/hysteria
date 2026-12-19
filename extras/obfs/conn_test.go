package obfs

import (
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeUDPLikeConn satisfies udpLikePacketConn without being a *net.UDPConn,
// representing wrappers like realm.PunchPacketConn that proxy SyscallConn /
// Set{Read,Write}Buffer through to a real UDP socket.
type fakeUDPLikeConn struct{}

func (fakeUDPLikeConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, nil }
func (fakeUDPLikeConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, nil }
func (fakeUDPLikeConn) Close() error                           { return nil }
func (fakeUDPLikeConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (fakeUDPLikeConn) SetDeadline(time.Time) error            { return nil }
func (fakeUDPLikeConn) SetReadDeadline(time.Time) error        { return nil }
func (fakeUDPLikeConn) SetWriteDeadline(time.Time) error       { return nil }
func (fakeUDPLikeConn) SyscallConn() (syscall.RawConn, error)  { return nil, nil }
func (fakeUDPLikeConn) SetReadBuffer(int) error                { return nil }
func (fakeUDPLikeConn) SetWriteBuffer(int) error               { return nil }

type fakePlainConn struct{}

func (fakePlainConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, nil }
func (fakePlainConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, nil }
func (fakePlainConn) Close() error                           { return nil }
func (fakePlainConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (fakePlainConn) SetDeadline(time.Time) error            { return nil }
func (fakePlainConn) SetReadDeadline(time.Time) error        { return nil }
func (fakePlainConn) SetWriteDeadline(time.Time) error       { return nil }

type noopObfs struct{}

func (noopObfs) Obfuscate(in, out []byte) int   { return copy(out, in) }
func (noopObfs) Deobfuscate(in, out []byte) int { return copy(out, in) }

func TestWrapPacketConnUsesUDPVariantForUDPConn(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{})
	require.NoError(t, err)
	defer udp.Close()

	wrapped := wrapPacketConn(udp, noopObfs{})
	_, ok := wrapped.(*obfsPacketConnUDP)
	assert.True(t, ok, "wrapping a *net.UDPConn should return *obfsPacketConnUDP")
}

func TestWrapPacketConnUsesUDPVariantForUDPLikeWrapper(t *testing.T) {
	wrapped := wrapPacketConn(fakeUDPLikeConn{}, noopObfs{})
	_, ok := wrapped.(*obfsPacketConnUDP)
	assert.True(t, ok, "wrapping a udpLikePacketConn should return *obfsPacketConnUDP")
}

func TestWrapPacketConnFallsBackForPlainPacketConn(t *testing.T) {
	wrapped := wrapPacketConn(fakePlainConn{}, noopObfs{})
	_, isUDP := wrapped.(*obfsPacketConnUDP)
	assert.False(t, isUDP, "wrapping a plain net.PacketConn should not return *obfsPacketConnUDP")
}

type writeSpy struct {
	fakePlainConn
	calls int
	short bool
	err   error
}

func (c *writeSpy) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.calls++
	if c.short {
		return len(p) - 1, c.err
	}
	return len(p), c.err
}

func TestSalamanderWriteBoundaries(t *testing.T) {
	spy := &writeSpy{}
	c, err := WrapPacketConnSalamander(spy, make([]byte, smPSKMinLen))
	require.NoError(t, err)
	const limit = udpBufferSize - smSaltLen
	n, err := c.WriteTo(make([]byte, limit+1), nil)
	require.ErrorIs(t, err, io.ErrShortBuffer)
	require.Zero(t, n)
	require.Zero(t, spy.calls)
	spy.short = true
	n, err = c.WriteTo([]byte{1}, nil)
	require.ErrorIs(t, err, io.ErrShortWrite)
	require.Zero(t, n)
	spy.err = net.ErrClosed
	n, err = c.WriteTo([]byte{1}, nil)
	require.ErrorIs(t, err, net.ErrClosed)
	require.Zero(t, n)
	spy.short, spy.err = false, nil
	n, err = c.WriteTo(make([]byte, limit), nil)
	require.NoError(t, err)
	require.Equal(t, limit, n)
	require.Equal(t, 3, spy.calls)
}

func TestWrapRejectsNilConnection(t *testing.T) {
	key := make([]byte, smPSKMinLen)
	_, err := WrapPacketConnSalamander(nil, key)
	require.Error(t, err)
	_, err = WrapPacketConnGecko(nil, GeckoOptions{Password: key})
	require.Error(t, err)
	_, err = WrapPacketConnSalamander(nil, nil)
	require.ErrorIs(t, err, ErrPSKTooShort)
}

func TestGeckoRejectsStaleAndUnattributedChunks(t *testing.T) {
	g := &geckoPacketConn{
		reassembly: make(map[reassemblyKey]*reassemblyEntry),
		perSource:  make(map[string]int),
	}
	h := frameHeader{totalChunks: 2}
	_, ready := g.acceptChunk(nil, h, []byte{1})
	require.False(t, ready)
	require.Empty(t, g.reassembly)

	addr := &net.UDPAddr{}
	key := reassemblyKey{addr: addr.String()}
	_, ready = g.acceptChunk(addr, h, []byte{1})
	require.False(t, ready)
	g.reassembly[key].deadline = time.Time{}
	h.chunkIdx = 1
	_, ready = g.acceptChunk(addr, h, []byte{2})
	require.False(t, ready)
	require.Equal(t, 1, g.perSource[key.addr])
	h.chunkIdx = 0
	out, ready := g.acceptChunk(addr, h, []byte{3})
	require.True(t, ready)
	require.Equal(t, []byte{3, 2}, out)
	require.Empty(t, g.perSource)
	require.Empty(t, g.reassembly)
}
