//go:build unix

package server

import (
	"net/netip"
	"syscall"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type udpRawReadState struct {
	lastAP   netip.AddrPort
	lastAddr string
	woke     bool
}

// readUDPRaw blocks in Go's netpoller via rawConn.Read while holding 0 B of
// pooled receive buffers across idle intervals, borrowing a pooled 64 KiB
// buffer only for the non-blocking recvfrom read.
func readUDPRaw(_ UDPConn, rawConn syscall.RawConn, state *udpRawReadState) (*[protocol.MaxUDPSize]byte, int, string, error) {
	var (
		udpBufPtr *[protocol.MaxUDPSize]byte
		udpN      int
		rAddr     string
		recvErr   error
	)
	rawErr := rawConn.Read(func(fd uintptr) bool {
		if !state.woke {
			// Newly opened sessions almost always enter receiveLoop before the
			// remote peer's reply arrives. Probe readiness with a 1-byte stack
			// MSG_PEEK first so idle/write-only sessions never even warm a
			// 64 KiB buffer in udpMsgBufPool before parking in waitRead.
			var peek [1]byte
			for {
				_, _, err := syscall.Recvfrom(int(fd), peek[:], syscall.MSG_PEEK)
				if err == syscall.EINTR {
					continue
				}
				if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
					state.woke = true
					return false
				}
				break
			}
			state.woke = true
		}

		bufPtr := borrowUDPMsgBuf()
		for {
			n, sa, err := syscall.Recvfrom(int(fd), bufPtr[:], 0)
			if err == syscall.EINTR {
				continue
			}
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
				returnUDPMsgBuf(bufPtr)
				return false
			}
			if err != nil {
				returnUDPMsgBuf(bufPtr)
				recvErr = err
				return true
			}
			udpBufPtr = bufPtr
			udpN = n
			rAddr = formatUDPSockaddr(sa, &state.lastAP, &state.lastAddr)
			return true
		}
	})
	if rawErr != nil {
		if udpBufPtr != nil {
			returnUDPMsgBuf(udpBufPtr)
		}
		return nil, 0, "", rawErr
	}
	if recvErr != nil {
		return nil, 0, "", recvErr
	}
	return udpBufPtr, udpN, rAddr, nil
}

func formatUDPSockaddr(sa syscall.Sockaddr, lastAP *netip.AddrPort, lastStr *string) string {
	var ap netip.AddrPort
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		ap = netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *syscall.SockaddrInet6:
		ap = netip.AddrPortFrom(netip.AddrFrom16(a.Addr).Unmap(), uint16(a.Port))
	default:
		return ""
	}
	if !ap.IsValid() {
		return ""
	}
	if ap != *lastAP || *lastStr == "" {
		*lastAP = ap
		*lastStr = ap.String()
	}
	return *lastStr
}
