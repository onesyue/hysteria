//go:build !unix

package server

import (
	"syscall"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type udpRawReadState struct{}

func readUDPRaw(conn UDPConn, rawConn syscall.RawConn, _ *udpRawReadState) (*[protocol.MaxUDPSize]byte, int, string, error) {
	waited := false
	if err := rawConn.Read(func(uintptr) bool {
		if !waited {
			waited = true
			return false
		}
		return true
	}); err != nil {
		return nil, 0, "", err
	}
	bufPtr := borrowUDPMsgBuf()
	n, rAddr, err := conn.ReadFrom(bufPtr[:])
	if err != nil {
		returnUDPMsgBuf(bufPtr)
		return nil, 0, "", err
	}
	return bufPtr, n, rAddr, nil
}
