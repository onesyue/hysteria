package redirect

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"syscall"
	"unsafe"

	"github.com/apernet/hysteria/core/v2/client"
)

const (
	soOriginalDst   = 80
	soOriginalDstV6 = 80
)

var errMissingClient = errors.New("TCP 重定向缺少客户端")

type TCPRedirect struct {
	HyClient    client.Client
	EventLogger TCPEventLogger
}

type TCPEventLogger interface {
	Connect(addr, reqAddr net.Addr)
	Error(addr, reqAddr net.Addr, err error)
}

func (r *TCPRedirect) ListenAndServe(laddr *net.TCPAddr) error {
	if r == nil || r.HyClient == nil {
		return errMissingClient
	}
	listener, err := net.ListenTCP("tcp", laddr)
	if err != nil {
		return err
	}
	defer listener.Close()
	for {
		c, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		go r.handle(c)
	}
}

func (r *TCPRedirect) handle(conn *net.TCPConn) {
	defer conn.Close()
	dstAddr, err := getDstAddr(conn)
	if err != nil {
		// Fail silently if we can't get the original destination.
		// Maybe we should print something to the log?
		return
	}
	if r.EventLogger != nil {
		r.EventLogger.Connect(conn.RemoteAddr(), dstAddr)
	}
	var closeErr error
	defer func() {
		if r.EventLogger != nil {
			r.EventLogger.Error(conn.RemoteAddr(), dstAddr, closeErr)
		}
	}()

	rc, err := r.HyClient.TCP(dstAddr.String())
	if err != nil {
		closeErr = err
		return
	}
	defer rc.Close()

	// Start forwarding
	copyErrChan := make(chan error, 2)
	go func() {
		_, copyErr := io.Copy(rc, conn)
		copyErrChan <- copyErr
	}()
	go func() {
		_, copyErr := io.Copy(conn, rc)
		copyErrChan <- copyErr
	}()
	closeErr = <-copyErrChan
}

type sockAddr struct {
	family uint16
	port   [2]byte  // always big endian regardless of platform
	data   [24]byte // sockaddr_in or sockaddr_in6
}

type getOption func(s, level, name uintptr, val unsafe.Pointer, size *uint32) error

func getOriginalDst(fd uintptr, get getOption) (*net.TCPAddr, error) {
	var addr sockAddr
	addrSize := uint32(syscall.SizeofSockaddrInet6)
	if err := get(fd, syscall.SOL_IPV6, soOriginalDstV6, unsafe.Pointer(&addr), &addrSize); err != nil {
		// A successful lookup may leave the supplied length unchanged.
		// Reset both outputs and request exactly the IPv4 structure.
		addr = sockAddr{}
		addrSize = syscall.SizeofSockaddrInet4
		if err4 := get(fd, syscall.SOL_IP, soOriginalDst, unsafe.Pointer(&addr), &addrSize); err4 != nil {
			return nil, errors.Join(err, err4)
		}
	}
	port := int(binary.BigEndian.Uint16(addr.port[:]))
	switch {
	case port == 0:
		return nil, errors.New("原目标端口无效")
	case addr.family == syscall.AF_INET && addrSize == syscall.SizeofSockaddrInet4:
		return &net.TCPAddr{IP: addr.data[:4], Port: port}, nil
	case addr.family == syscall.AF_INET6 && addrSize == syscall.SizeofSockaddrInet6:
		return &net.TCPAddr{IP: addr.data[4:20], Port: port}, nil
	default:
		return nil, errors.New("原目标地址族或长度无效")
	}
}

// getDstAddr returns the original destination of a redirected TCP connection.
func getDstAddr(conn *net.TCPConn) (*net.TCPAddr, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var addr *net.TCPAddr
	var err2 error
	err = rc.Control(func(fd uintptr) {
		addr, err2 = getOriginalDst(fd, getsockopt)
	})
	if err != nil {
		return nil, err
	}
	return addr, err2
}
