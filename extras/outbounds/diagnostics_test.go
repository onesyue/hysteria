package outbounds

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestClassifyDialError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want DialErrorClass
	}{
		{nil, DialErrorNone},
		{resolveError{context.Canceled}, DialErrorCanceled},
		{context.DeadlineExceeded, DialErrorTimeout},
		{&net.DNSError{IsTimeout: true}, DialErrorTimeout},
		{errRejected, DialErrorRejected},
		{resolveError{}, DialErrorResolve},
		{noAddressError{IPv6: true}, DialErrorResolve},
		{&net.DNSError{}, DialErrorResolve},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, DialErrorRefused},
		{errSOCKS5AuthFailed, DialErrorProxy},
		{errSOCKS5UnsupportedAuthMethod{}, DialErrorProxy},
		{errSOCKS5RequestFailed{}, DialErrorProxy},
		{errHTTPRequestFailed{Status: 502}, DialErrorProxy},
		{errors.New("timeout"), DialErrorOther},
	} {
		err := tc.err
		if err != nil {
			err = fmt.Errorf("wrapped: %w", err)
		}
		if got := ClassifyDialError(err); got != tc.want {
			t.Errorf("%T: got %q, want %q", tc.err, got, tc.want)
		}
	}
}
