package outbounds

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"

	"github.com/apernet/hysteria/core/v2/server"
)

// The PluggableOutbound system is designed to function in a chain-like manner.
// Not every outbound is an actual outbound; some are just wrappers around other
// outbounds, such as custom resolvers, ACL engine, etc. It is a pipeline where
// each stage can check (and optionally modify) the request before passing it
// on to the next stage. The last stage in the pipeline is always a real outbound
// that actually implements the logic of connecting to the remote server.
// There can also be instances of branching, where requests can be sent to
// different outbound sub-pipelines based on some criteria.

// PluggableOutbound differs from the built-in Outbound interface from Hysteria core
// in that it uses an AddrEx struct for addresses instead of a string. Because of this
// difference, we need a special PluggableOutboundAdapter to convert between the two
// for use in Hysteria core config.
type PluggableOutbound interface {
	TCP(reqAddr *AddrEx) (net.Conn, error)
	UDP(reqAddr *AddrEx) (UDPConn, error)
	CheckUDP(reqAddr *AddrEx) error
}

type UDPConn interface {
	ReadFrom(b []byte) (int, *AddrEx, error)
	WriteTo(b []byte, addr *AddrEx) (int, error)
	Close() error
}

// AddrEx keeps both the original string representation of the address and
// the resolved IP addresses from the resolver, if any.
// The actual outbound implementations can choose to use either the string
// representation or the resolved IP addresses, depending on their capabilities.
// A SOCKS5 outbound, for example, should prefer the string representation
// because SOCKS5 protocol supports sending the hostname to the proxy server
// and let the proxy server do the DNS resolution.
type AddrEx struct {
	Host        string // String representation of the host, can be an IP or a domain name
	Port        uint16
	ResolveInfo *ResolveInfo // Only set if there's a resolver in the pipeline
	Info        *server.RequestInfo
	// Context carries an optional request/stream cancellation context across
	// PluggableOutbound pipeline stages without side-table synchronization.
	Context context.Context
	// UserID carries an optional numeric authenticated user identifier across
	// PluggableOutbound pipeline stages without interface boxing or sync.Map locks.
	UserID int
}

func (a *AddrEx) String() string {
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

// ResolveInfo contains the resolved IP addresses from the resolver, and any
// error that occurred during the resolution.
// Note that there could be no error but also no resolved IP addresses,
// or there could be an error but also some resolved IP addresses.
// It's up to the actual outbound implementation to decide how to handle
// these cases.
type ResolveInfo struct {
	IPv4 net.IP
	IPv6 net.IP
	Err  error
}

var (
	_ server.Outbound        = (*PluggableOutboundAdapter)(nil)
	_ server.ContextOutbound = (*PluggableOutboundAdapter)(nil)
)

type PluggableOutboundAdapter struct {
	PluggableOutbound
}

var (
	errMissingOutbound = errors.New("outbound is not configured")
	errMissingDialer   = errors.New("outbound dialer is not configured")
	errMissingAddress  = errors.New("missing outbound address")
)

func parsePortUint16(port string) (uint16, error) {
	portUint, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid port: %w", err)
	}
	return uint16(portUint), nil
}

func (a *PluggableOutboundAdapter) requestAddr(ctx context.Context, info *server.RequestInfo, reqAddr string) (*AddrEx, error) {
	if a == nil || a.PluggableOutbound == nil {
		return nil, errMissingOutbound
	}
	host, port, err := net.SplitHostPort(reqAddr)
	if err != nil {
		return nil, err
	}
	portUint, err := parsePortUint16(port)
	if err != nil {
		return nil, err
	}
	return &AddrEx{Host: host, Port: portUint, Info: info, Context: ctx}, nil
}

func (a *PluggableOutboundAdapter) TCP(info *server.RequestInfo, reqAddr string) (net.Conn, error) {
	return a.TCPContext(nil, info, reqAddr)
}

func (a *PluggableOutboundAdapter) TCPContext(ctx context.Context, info *server.RequestInfo, reqAddr string) (net.Conn, error) {
	addr, err := a.requestAddr(ctx, info, reqAddr)
	if err != nil {
		return nil, err
	}
	return a.PluggableOutbound.TCP(addr)
}

func (a *PluggableOutboundAdapter) UDP(info *server.RequestInfo, reqAddr string) (server.UDPConn, error) {
	addr, err := a.requestAddr(nil, info, reqAddr)
	if err != nil {
		return nil, err
	}
	conn, err := a.PluggableOutbound.UDP(addr)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("outbound returned no UDP connection")
	}
	return &udpConnAdapter{UDPConn: conn}, nil
}

func (a *PluggableOutboundAdapter) CheckUDP(info *server.RequestInfo, reqAddr string) error {
	addr, err := a.requestAddr(nil, info, reqAddr)
	if err != nil {
		return err
	}
	return a.PluggableOutbound.CheckUDP(addr)
}

type udpConnAdapter struct {
	UDPConn

	// The last address converted in each direction, as it rarely changes between packets
	lastRead  atomic.Pointer[udpConnAdapterAddr]
	lastWrite atomic.Pointer[udpConnAdapterAddr]
}

type udpConnAdapterAddr struct {
	String string
	Host   string
	Port   uint16
}

func (u *udpConnAdapter) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := u.UDPConn.ReadFrom(b)
	if addr == nil {
		return n, "", err
	}
	last := u.lastRead.Load()
	if last == nil || last.Host != addr.Host || last.Port != addr.Port {
		last = &udpConnAdapterAddr{String: addr.String(), Host: addr.Host, Port: addr.Port}
		u.lastRead.Store(last)
	}
	return n, last.String, err
}

func (u *udpConnAdapter) WriteTo(b []byte, addr string) (int, error) {
	last := u.lastWrite.Load()
	if last == nil || last.String != addr {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return 0, err
		}
		portUint, err := parsePortUint16(port)
		if err != nil {
			return 0, err
		}
		last = &udpConnAdapterAddr{String: addr, Host: host, Port: portUint}
		u.lastWrite.Store(last)
	}
	return u.UDPConn.WriteTo(b, &AddrEx{
		Host: last.Host,
		Port: last.Port,
	})
}

func (u *udpConnAdapter) Close() error {
	return u.UDPConn.Close()
}

// SyscallConn forwards raw socket access when the underlying outbound UDPConn
// is backed by an OS socket (e.g. *net.UDPConn) so server.udpSessionEntry's
// receiveLoop can wait in the netpoller with zero idle buffer retention.
func (u *udpConnAdapter) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := u.UDPConn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.ErrUnsupported
}
