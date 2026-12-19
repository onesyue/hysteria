package correctnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"syscall"
)

// SocketCapabilities lists methods exposed by a socket or wrapper. A method
// may still return an error, for example when its underlying socket is closed.
type SocketCapabilities struct {
	SyscallConn    bool
	SetReadBuffer  bool
	SetWriteBuffer bool
}

// InspectCapabilities checks method availability without calling any methods
// or making system calls. Nil sockets have no capabilities.
func InspectCapabilities(socket any) SocketCapabilities {
	var caps SocketCapabilities
	if !isNil(socket) {
		_, caps.SyscallConn = socket.(syscall.Conn)
		_, caps.SetReadBuffer = socket.(interface{ SetReadBuffer(int) error })
		_, caps.SetWriteBuffer = socket.(interface{ SetWriteBuffer(int) error })
	}
	return caps
}

func isNil(v any) bool {
	rv := reflect.ValueOf(v)
	return v == nil || (rv.Kind() == reflect.Pointer && rv.IsNil())
}

// SocketDiagnostics describes one socket. Buffer sizes are positive byte
// counts reported by the kernel, or zero when unavailable. Err reports
// inspection failures separately from the listen or dial error. Other fields
// may still be valid.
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
	return l, InspectSocket(l), nil
}

// ListenPacketWithDiagnostics is the packet equivalent of ListenWithDiagnostics.
func ListenPacketWithDiagnostics(network, address string) (net.PacketConn, SocketDiagnostics, error) {
	c, err := ListenPacket(network, address)
	if err != nil {
		return nil, SocketDiagnostics{}, err
	}
	return c, InspectSocket(c), nil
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
	return c, InspectSocket(c), nil
}

// InspectSocket reads the local network and buffer sizes of an existing
// connection or listener. It never changes options or takes ownership.
// Nil sockets and sockets without raw access report errors.ErrUnsupported.
func InspectSocket(socket any) SocketDiagnostics {
	var d SocketDiagnostics
	if isNil(socket) {
		d.Err = errors.ErrUnsupported
		return d
	}

	// Check raw access before Addr, which requires an initialized listener.
	var raw syscall.RawConn
	if conn, ok := socket.(syscall.Conn); ok {
		var err error
		raw, err = conn.SyscallConn()
		if err != nil {
			d.Err = fmt.Errorf("access socket: %w", err)
			return d
		}
	}
	d.Network = localNetwork(socket)
	if isNil(raw) {
		d.Err = errors.ErrUnsupported
		return d
	}
	err := raw.Control(func(fd uintptr) {
		d.ReceiveBuffer, d.SendBuffer, d.Err = socketBuffers(fd)
	})
	if err != nil {
		d.Err = errors.Join(d.Err, fmt.Errorf("control socket: %w", err))
	}
	return d
}

func localNetwork(socket any) string {
	var local net.Addr
	switch s := socket.(type) {
	case interface{ LocalAddr() net.Addr }:
		local = s.LocalAddr()
	case net.Listener:
		local = s.Addr()
	}
	if isNil(local) {
		return ""
	}
	switch addr := local.(type) {
	case *net.TCPAddr:
		return tcpAddrNetwork(addr)
	case *net.UDPAddr:
		return udpAddrNetwork(addr)
	case *net.IPAddr:
		return ipAddrNetwork(addr)
	default:
		return local.Network()
	}
}
