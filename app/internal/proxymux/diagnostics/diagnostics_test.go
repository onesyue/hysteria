package diagnostics

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDialError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want DialErrors
	}{
		{"none", nil, DialErrors{}},
		{"canceled", context.Canceled, DialErrors{Canceled: 1}},
		{"deadline", context.DeadlineExceeded, DialErrors{Timeout: 1}},
		{"dns timeout", &net.DNSError{IsTimeout: true}, DialErrors{Timeout: 1}},
		{"dns", &net.DNSError{}, DialErrors{DNS: 1}},
		{"refused", &net.OpError{Err: syscall.ECONNREFUSED}, DialErrors{Refused: 1}},
		{"other", io.EOF, DialErrors{Other: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r Recorder
			r.DialError(tc.err)
			require.Equal(t, Snapshot{}, r.Snapshot())
			r.Enable()
			if tc.err != nil {
				r.DialError(fmt.Errorf("dial: %w", tc.err))
			} else {
				r.DialError(nil)
			}
			require.Equal(t, Snapshot{DialErrors: tc.want}, r.Snapshot())
		})
	}
}

func TestConcurrentSnapshot(t *testing.T) {
	var r Recorder
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			r.Enable()
			r.Accepted()
			r.DialError(context.Canceled)
			_ = r.Snapshot()
		})
	}
	wg.Wait()
	want := Snapshot{Accepted: 32, DialErrors: DialErrors{Canceled: 32}}
	got := r.Snapshot()
	require.Equal(t, want, got)
	got.Accepted = 0
	require.Equal(t, want, r.Snapshot())
}
