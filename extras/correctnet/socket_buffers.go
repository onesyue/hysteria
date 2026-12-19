//go:build unix || windows

package correctnet

import (
	"errors"
	"fmt"
	"syscall"
)

func socketBuffers(fd uintptr) (int, int, error) {
	return readBuffers(fd, syscall.GetsockoptInt)
}

// GetsockoptInt takes an int on Unix and a syscall.Handle on Windows.
func readBuffers[FD ~int | ~uintptr](fd uintptr, get func(FD, int, int) (int, error)) (int, int, error) {
	receive, rerr := get(FD(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if rerr != nil {
		receive = 0
		rerr = fmt.Errorf("get SO_RCVBUF: %w", rerr)
	}
	send, serr := get(FD(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	if serr != nil {
		send = 0
		serr = fmt.Errorf("get SO_SNDBUF: %w", serr)
	}
	return receive, send, errors.Join(rerr, serr)
}
