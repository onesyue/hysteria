package forwarding

import (
	"io"
	"net"
	"sync"

	"github.com/apernet/hysteria/core/v2/client"
)

type TCPTunnel struct {
	HyClient    client.Client
	Remote      string
	EventLogger TCPEventLogger
}

type TCPEventLogger interface {
	Connect(addr net.Addr)
	Error(addr net.Addr, err error)
}

func (t *TCPTunnel) Serve(listener net.Listener) error {
	if t == nil || isNil(t.HyClient) {
		return errNilClient
	}
	if isNil(listener) {
		return errNilConn
	}
	if t.Summary().RemotePort == 0 {
		return errInvalidRemote
	}

	var workers sync.WaitGroup
	stop := make(chan struct{})
	defer func() {
		close(stop)
		workers.Wait()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		if isNil(conn) {
			return errNilConn
		}
		workers.Go(func() { t.handle(conn, stop) })
	}
}

type dialResult struct {
	conn net.Conn
	err  error
}

// TCP has no cancellation parameter. If shutdown wins the handoff, the
// outstanding dial owns its eventual result, never the shared client.
func dialTCP(c client.Client, remote string, stop <-chan struct{}, result chan<- dialResult) {
	select {
	case <-stop:
		return
	default:
	}
	rc, err := c.TCP(remote)
	if err == nil && isNil(rc) {
		err = errNilConn
	}
	select {
	case result <- dialResult{rc, err}:
	case <-stop:
		if !isNil(rc) {
			_ = rc.Close()
		}
	}
}

func (t *TCPTunnel) handle(conn net.Conn, stop <-chan struct{}) {
	var closeErr error
	if logger := t.EventLogger; !isNil(logger) {
		addr := conn.RemoteAddr()
		logger.Connect(addr)
		defer func() { logger.Error(addr, closeErr) }()
	}

	result := make(chan dialResult)
	go dialTCP(t.HyClient, t.Remote, stop, result)
	var rc net.Conn
	select {
	case <-stop:
		_ = conn.Close()
		return
	case r := <-result:
		if r.err != nil {
			_ = conn.Close()
			closeErr = r.err
			return
		}
		rc = r.conn
	}

	// Either copy finishing or the listener stopping ends the relay.
	copyErrChan := make(chan error, 2)
	go func() {
		_, copyErr := io.Copy(rc, conn)
		copyErrChan <- copyErr
	}()
	go func() {
		_, copyErr := io.Copy(conn, rc)
		copyErrChan <- copyErr
	}()
	pending := 2
	select {
	case closeErr = <-copyErrChan:
		pending--
	case <-stop:
	}
	_ = rc.Close()
	_ = conn.Close()
	for range pending {
		<-copyErrChan
	}
}
