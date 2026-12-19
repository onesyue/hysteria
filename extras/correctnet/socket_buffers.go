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
	read := func(opt int, name string) (int, error) {
		size, err := get(FD(fd), syscall.SOL_SOCKET, opt)
		if err != nil {
			return 0, fmt.Errorf("get %s: %w", name, err)
		}
		if size <= 0 {
			return 0, fmt.Errorf("get %s: invalid buffer size %d", name, size)
		}
		return size, nil
	}
	receive, rerr := read(syscall.SO_RCVBUF, "SO_RCVBUF")
	send, serr := read(syscall.SO_SNDBUF, "SO_SNDBUF")
	return receive, send, errors.Join(rerr, serr)
}
