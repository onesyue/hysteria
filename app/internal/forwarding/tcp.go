package forwarding

import (
	"io"
	"net"
	"sync/atomic"

	"github.com/apernet/hysteria/core/v2/client"
)

type TCPTunnel struct {
	HyClient    client.Client
	Remote      string
	EventLogger TCPEventLogger

	counters
}

type TCPEventLogger interface {
	Connect(addr net.Addr)
	Error(addr net.Addr, err error)
}

func (t *TCPTunnel) Serve(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go t.handle(conn)
	}
}

func (t *TCPTunnel) handle(conn net.Conn) {
	if t.EventLogger != nil {
		t.EventLogger.Connect(conn.RemoteAddr())
	}
	var closeErr error
	defer func() {
		if closeErr != nil {
			t.failures.Add(1)
		}
		if t.EventLogger != nil {
			t.EventLogger.Error(conn.RemoteAddr(), closeErr)
		}
	}()

	rc, err := t.HyClient.TCP(t.Remote)
	if err != nil {
		_ = conn.Close()
		closeErr = err
		return
	}
	t.active.Add(1)
	defer t.active.Add(-1)
	closeErr = t.relay(conn, rc)
}

type countingWriter struct {
	io.Writer
	bytes *atomic.Uint64
}

func (w countingWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.bytes.Add(uint64(n))
	return n, err
}

// relay owns both connections. On clean EOF, propagate a FIN if possible
// and allow the other direction to drain. Otherwise unblock both copies.
func (t *TCPTunnel) relay(local, remote net.Conn) error {
	type result struct {
		dst net.Conn
		err error
	}
	done := make(chan result, 2)
	copyTo := func(dst, src net.Conn, count *atomic.Uint64) {
		_, err := io.Copy(countingWriter{dst, count}, src)
		done <- result{dst, err}
	}
	go copyTo(remote, local, &t.sent)
	go copyTo(local, remote, &t.received)

	first := <-done
	if cw, ok := first.dst.(interface{ CloseWrite() error }); ok && first.err == nil {
		first.err = cw.CloseWrite()
		if first.err == nil {
			defer local.Close()
			defer remote.Close()
			return (<-done).err
		}
	}
	_ = local.Close()
	_ = remote.Close()
	<-done
	return first.err
}
