package correctnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// SocketDiagnostics describes one successfully opened socket. Buffer sizes
// are in bytes as reported by the kernel. Err reports inspection failures
// separately from the listen or dial error. Other fields may still be valid.
type SocketDiagnostics struct {
	Network       string // Local network including the IP family, e.g. tcp4
	ReceiveBuffer int
	SendBuffer    int
	Err           error
}

// ListenWithDiagnostics calls Listen and reads the resulting socket's options.
// The caller owns the original listener even if inspection fails.
func ListenWithDiagnostics(network, address string) (net.Listener, SocketDiagnostics, error) {
	l, err := Listen(network, address)
	if err != nil {
		return nil, SocketDiagnostics{}, err
	}
	return l, inspectSocket(l, l.Addr()), nil
}

// ListenPacketWithDiagnostics is the packet equivalent of ListenWithDiagnostics.
func ListenPacketWithDiagnostics(network, address string) (net.PacketConn, SocketDiagnostics, error) {
	c, err := ListenPacket(network, address)
	if err != nil {
		return nil, SocketDiagnostics{}, err
	}
	return c, inspectSocket(c, c.LocalAddr()), nil
}

// DialContextWithDiagnostics calls dialer.DialContext and inspects the original
// connection without changing its options or deadlines. A nil dialer uses
// the zero-value net.Dialer.
func DialContextWithDiagnostics(ctx context.Context, dialer *net.Dialer, network, address string) (net.Conn, SocketDiagnostics, error) {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	c, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, SocketDiagnostics{}, err
	}
	return c, inspectSocket(c, c.LocalAddr()), nil
}

func inspectSocket(socket any, local net.Addr) SocketDiagnostics {
	var d SocketDiagnostics
	switch addr := local.(type) {
	case *net.TCPAddr:
		d.Network = tcpAddrNetwork(addr)
	case *net.UDPAddr:
		d.Network = udpAddrNetwork(addr)
	case *net.IPAddr:
		d.Network = ipAddrNetwork(addr)
	default:
		if local != nil {
			d.Network = local.Network()
		}
	}

	conn, ok := socket.(syscall.Conn)
	if !ok {
		d.Err = errors.ErrUnsupported
		return d
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		d.Err = fmt.Errorf("access socket: %w", err)
		return d
	}
	err = raw.Control(func(fd uintptr) {
		d.ReceiveBuffer, d.SendBuffer, d.Err = socketBuffers(fd)
	})
	if err != nil {
		d.Err = errors.Join(d.Err, fmt.Errorf("control socket: %w", err))
	}
	return d
}
