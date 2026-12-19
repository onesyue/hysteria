//go:build unix || windows

package correctnet

import (
	"errors"
	"math"
	"syscall"
	"testing"
)

func TestReadBuffers(t *testing.T) {
	t.Parallel()
	receiveErr := errors.New("receive unavailable")
	sendErr := errors.New("send unavailable")
	for _, tt := range []struct {
		name          string
		rerr, serr    error
		receive, send int
	}{
		{"both available", nil, nil, 1234, 5678},
		{"receive unavailable", receiveErr, nil, 0, 5678},
		{"send unavailable", nil, sendErr, 1234, 0},
		{"both unavailable", receiveErr, sendErr, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			receive, send, err := readBuffers(42, func(fd int, level, opt int) (int, error) {
				if fd != 42 || level != syscall.SOL_SOCKET {
					t.Fatalf("fd = %d, level = %d", fd, level)
				}
				switch opt {
				case syscall.SO_RCVBUF:
					return 1234, tt.rerr
				case syscall.SO_SNDBUF:
					return 5678, tt.serr
				default:
					t.Fatalf("unexpected option %d", opt)
					return 0, nil
				}
			})
			if receive != tt.receive || send != tt.send ||
				errors.Is(err, receiveErr) != (tt.rerr != nil) || errors.Is(err, sendErr) != (tt.serr != nil) {
				t.Errorf("readBuffers = %d, %d, %v", receive, send, err)
			}
		})
	}
}

func TestBufferSizeBounds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name          string
		receive, send int
		wantR, wantS  int
	}{
		{"zero receive", 0, 1, 0, 1},
		{"negative send", 1, -1, 1, 0},
		{"both invalid", math.MinInt, 0, 0, 0},
		{"positive limits", math.MaxInt, 1, math.MaxInt, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, s, err := readBuffers(0, func(_ uintptr, _, opt int) (int, error) {
				if opt == syscall.SO_RCVBUF {
					return tt.receive, nil
				}
				return tt.send, nil
			})
			wantErr := tt.receive <= 0 || tt.send <= 0
			if r != tt.wantR || s != tt.wantS || (err != nil) != wantErr {
				t.Errorf("readBuffers = %d, %d, %v", r, s, err)
			}
		})
	}
}
