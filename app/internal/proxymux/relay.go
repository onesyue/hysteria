package proxymux

import (
	"io"
	"net"
)

type closeWriter interface {
	CloseWrite() error
}

func writeHalf(c net.Conn) closeWriter {
	if muxed, ok := c.(*connWithOneByte); ok {
		c = muxed.Conn
	}
	w, _ := c.(closeWriter)
	return w
}

// Relay copies a local tunnel in both directions. localReader includes any
// bytes buffered during the handshake. The caller owns and closes both ends.
// Only wait for the reverse stream if both ends support TCP half-close.
func Relay(local, upstream net.Conn, localReader io.Reader) error {
	localWrite, upstreamWrite := writeHalf(local), writeHalf(upstream)
	halfClose := localWrite != nil && upstreamWrite != nil
	done := make(chan error, 2)
	copyStream := func(dst net.Conn, src io.Reader, w closeWriter) {
		_, err := io.Copy(dst, src)
		if err == nil && halfClose {
			err = w.CloseWrite()
		}
		done <- err
	}
	go copyStream(upstream, localReader, upstreamWrite)
	go copyStream(local, upstream, localWrite)
	if err := <-done; err != nil || !halfClose {
		return err
	}
	return <-done
}
