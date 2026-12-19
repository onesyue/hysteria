package proxymux

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

type halfConn struct {
	net.Conn
	in       *bytes.Reader
	out      bytes.Buffer
	wrote    chan struct{}
	wait     bool
	writeErr error
}

func (c *halfConn) Read(p []byte) (int, error) {
	if c.wait {
		<-c.wrote
	}
	return c.in.Read(p)
}

func (c *halfConn) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *halfConn) CloseWrite() error {
	close(c.wrote)
	return c.writeErr
}

func TestRelayHalfClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := &halfConn{in: bytes.NewReader([]byte("end")), wrote: make(chan struct{})}
		upstream := &halfConn{in: bytes.NewReader([]byte("response")), wrote: make(chan struct{}), wait: true}
		muxed := &connWithOneByte{Conn: local, b: 's'}
		require.NoError(t, Relay(muxed, upstream, muxed))
		select {
		case <-local.wrote:
		default:
			t.Fatal("本地写端未关闭")
		}
		require.Equal(t, "send", upstream.out.String())
		require.Equal(t, "response", local.out.String())
	})
}

func TestRelayHalfCloseError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := &halfConn{in: bytes.NewReader(nil), wrote: make(chan struct{})}
		upstream := &halfConn{in: bytes.NewReader(nil), wrote: make(chan struct{}), wait: true, writeErr: io.ErrClosedPipe}
		require.ErrorIs(t, Relay(local, upstream, local), io.ErrClosedPipe)
	})
}

func TestRelayNoHalfClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, client := net.Pipe()
		defer local.Close()
		_ = client.Close()
		upstream, peer := net.Pipe()
		defer upstream.Close()
		defer peer.Close()
		require.NoError(t, Relay(local, upstream, local))
	})
}
