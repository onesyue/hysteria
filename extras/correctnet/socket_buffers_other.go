//go:build !unix && !windows

package correctnet

import "errors"

func socketBuffers(uintptr) (int, int, error) {
	return 0, 0, errors.ErrUnsupported
}
