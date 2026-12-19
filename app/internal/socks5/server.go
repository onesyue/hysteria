package socks5

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/txthinking/socks5"

	"github.com/apernet/hysteria/core/v2/client"
)

const udpBufferSize = 4096

// Server is a SOCKS5 server using a Hysteria client as outbound.
type Server struct {
	HyClient    client.Client
	AuthFunc    func(username, password string) bool // nil = no authentication
	DisableUDP  bool
	EventLogger EventLogger
}

type EventLogger interface {
	TCPRequest(addr net.Addr, reqAddr string)
	TCPError(addr net.Addr, reqAddr string, err error)
	UDPRequest(addr net.Addr)
	UDPError(addr net.Addr, err error)
}

func (s *Server) Serve(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go s.dispatch(conn)
	}
}

func (s *Server) dispatch(conn net.Conn) {
	ok, _ := s.negotiate(conn)
	if !ok {
		_ = conn.Close()
		return
	}
	// Negotiation ok, get and handle the request
	req, err := socks5.NewRequestFrom(conn)
	if err == socks5.ErrBadRequest {
		_ = sendSimpleReply(conn, socks5.RepAddressNotSupported)
	}
	if err != nil {
		_ = conn.Close()
		return
	}
	if req.Rsv != 0 {
		_ = sendSimpleReply(conn, socks5.RepServerFailure)
		_ = conn.Close()
		return
	}
	switch req.Cmd {
	case socks5.CmdConnect: // TCP
		s.handleTCP(conn, req)
	case socks5.CmdUDP: // UDP
		if s.DisableUDP {
			_ = sendSimpleReply(conn, socks5.RepCommandNotSupported)
			_ = conn.Close()
			return
		}
		s.handleUDP(conn)
	default:
		_ = sendSimpleReply(conn, socks5.RepCommandNotSupported)
		_ = conn.Close()
	}
}

func (s *Server) negotiate(conn net.Conn) (bool, error) {
	req, err := socks5.NewNegotiationRequestFrom(conn)
	if err != nil {
		return false, err
	}
	var serverMethod byte
	if s.AuthFunc != nil {
		serverMethod = socks5.MethodUsernamePassword
	} else {
		serverMethod = socks5.MethodNone
	}
	// Look for the supported method in the client request
	supported := false
	for _, m := range req.Methods {
		if m == serverMethod {
			supported = true
			break
		}
	}
	if !supported {
		// No supported method found, reject the client
		rep := socks5.NewNegotiationReply(socks5.MethodUnsupportAll)
		_, err := rep.WriteTo(conn)
		return false, err
	}
	// OK, send the method we chose
	rep := socks5.NewNegotiationReply(serverMethod)
	_, err = rep.WriteTo(conn)
	if err != nil {
		return false, err
	}
	// If we chose the username/password method, authenticate the client
	if serverMethod == socks5.MethodUsernamePassword {
		req, err := socks5.NewUserPassNegotiationRequestFrom(conn)
		if err != nil {
			if err == socks5.ErrBadRequest {
				_, _ = socks5.NewUserPassNegotiationReply(socks5.UserPassStatusFailure).WriteTo(conn)
			}
			return false, err
		}
		ok := s.AuthFunc(string(req.Uname), string(req.Passwd))
		if ok {
			rep := socks5.NewUserPassNegotiationReply(socks5.UserPassStatusSuccess)
			_, err := rep.WriteTo(conn)
			if err != nil {
				return false, err
			}
		} else {
			rep := socks5.NewUserPassNegotiationReply(socks5.UserPassStatusFailure)
			_, err := rep.WriteTo(conn)
			return false, err
		}
	}
	return true, nil
}

func (s *Server) handleTCP(conn net.Conn, req *socks5.Request) {
	defer conn.Close()

	addr := req.Address()

	// TCP request & error log
	if s.EventLogger != nil {
		s.EventLogger.TCPRequest(conn.RemoteAddr(), addr)
	}
	var closeErr error
	defer func() {
		if s.EventLogger != nil {
			s.EventLogger.TCPError(conn.RemoteAddr(), addr, closeErr)
		}
	}()

	// Dial
	rConn, err := s.HyClient.TCP(addr)
	if err != nil {
		_ = sendSimpleReply(conn, socks5.RepHostUnreachable)
		closeErr = err
		return
	}
	defer rConn.Close()

	// Send reply and start relaying
	if err := sendSimpleReply(conn, socks5.RepSuccess); err != nil {
		closeErr = err
		return
	}
	copyErrChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(rConn, conn)
		copyErrChan <- err
	}()
	go func() {
		_, err := io.Copy(conn, rConn)
		copyErrChan <- err
	}()
	closeErr = <-copyErrChan
}

func (s *Server) handleUDP(conn net.Conn) {
	// UDP request & error log
	if s.EventLogger != nil {
		s.EventLogger.UDPRequest(conn.RemoteAddr())
	}
	var closeErr error
	defer func() {
		if s.EventLogger != nil {
			s.EventLogger.UDPError(conn.RemoteAddr(), closeErr)
		}
	}()

	var workers sync.WaitGroup
	defer workers.Wait()
	defer conn.Close()

	// The association is bound to the TCP peer (RFC 1928, section 7).
	peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		_ = sendSimpleReply(conn, socks5.RepServerFailure)
		closeErr = err
		return
	}

	// Start UDP relay server
	// SOCKS5 UDP requires the server to return the UDP bind address and port in the reply.
	// We bind to the same address that our TCP server listens on (but a different port).
	host, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		// Is this even possible?
		_ = sendSimpleReply(conn, socks5.RepServerFailure)
		closeErr = err
		return
	}
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		_ = sendSimpleReply(conn, socks5.RepServerFailure)
		closeErr = err
		return
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		_ = sendSimpleReply(conn, socks5.RepServerFailure)
		closeErr = err
		return
	}
	defer udpConn.Close()

	hyUDP, err := s.HyClient.UDP()
	if err != nil {
		_ = sendSimpleReply(conn, socks5.RepServerFailure)
		closeErr = err
		return
	}
	defer hyUDP.Close()

	if err := sendUDPReply(conn, udpConn.LocalAddr().(*net.UDPAddr)); err != nil {
		closeErr = err
		return
	}

	// Each direction sends at most one result. Closing the three endpoints
	// unblocks all workers before we return.
	errChan := make(chan error, 3)
	workers.Go(func() {
		_, err := io.Copy(io.Discard, conn)
		errChan <- err
	})
	workers.Go(func() {
		errChan <- udpServer(udpConn, hyUDP, peer.Addr().Unmap(), &workers, errChan)
	})
	closeErr = <-errChan
}

// Only a valid, unfragmented packet from the TCP peer can pin the UDP port.
func parseDatagram(data []byte, src netip.AddrPort, peer netip.Addr, port uint16) *socks5.Datagram {
	if src.Addr().Unmap() != peer || src.Port() == 0 || (port != 0 && src.Port() != port) ||
		len(data) < 4 || len(data) > udpBufferSize || data[0] != 0 || data[1] != 0 || data[2] != 0 {
		return nil
	}
	d, err := socks5.NewDatagramFromBytes(data)
	if err != nil {
		return nil
	}
	return d
}

func udpServer(conn *net.UDPConn, hyUDP client.HyUDPConn, peer netip.Addr, workers *sync.WaitGroup, results chan<- error) error {
	var port uint16
	buf := make([]byte, udpBufferSize+1)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		d := parseDatagram(buf[:n], src, peer, port)
		if d == nil {
			continue
		}
		if port == 0 {
			port = src.Port()
			workers.Go(func() { results <- relayReplies(conn, hyUDP, src) })
		}
		if err := hyUDP.Send(d.Data, d.Address()); err != nil {
			return err
		}
	}
}

func relayReplies(conn *net.UDPConn, hyUDP client.HyUDPConn, dst netip.AddrPort) error {
	for {
		bs, from, err := hyUDP.Receive()
		if err != nil {
			return err
		}
		atyp, addr, port, err := socks5.ParseAddress(from)
		if err != nil {
			continue
		}
		if atyp == socks5.ATYPDomain {
			// ParseAddress prefixes the length, NewDatagram expects a raw domain.
			addr = addr[1:]
		}
		d := socks5.NewDatagram(atyp, addr, port, bs)
		if _, err := conn.WriteToUDPAddrPort(d.Bytes(), dst); err != nil {
			return err
		}
	}
}

// sendSimpleReply sends a SOCKS5 reply with the given reply code.
// It does not contain bind address or port, so it's not suitable for successful UDP requests.
func sendSimpleReply(conn net.Conn, rep byte) error {
	p := socks5.NewReply(rep, socks5.ATYPIPv4, []byte{0x00, 0x00, 0x00, 0x00}, []byte{0x00, 0x00})
	_, err := p.WriteTo(conn)
	return err
}

// sendUDPReply sends a SOCKS5 reply with the given reply code and bind address/port.
func sendUDPReply(conn net.Conn, addr *net.UDPAddr) error {
	var atyp byte
	var bndAddr, bndPort []byte
	if ip4 := addr.IP.To4(); ip4 != nil {
		atyp = socks5.ATYPIPv4
		bndAddr = ip4
	} else {
		atyp = socks5.ATYPIPv6
		bndAddr = addr.IP
	}
	bndPort = make([]byte, 2)
	binary.BigEndian.PutUint16(bndPort, uint16(addr.Port))
	p := socks5.NewReply(socks5.RepSuccess, atyp, bndAddr, bndPort)
	_, err := p.WriteTo(conn)
	return err
}
