package outbounds

import (
	"context"
	"errors"
	"net"
	"syscall"
)

// DialErrorClass is a bounded diagnostic label. It never includes addresses
// or text supplied by a remote endpoint.
type DialErrorClass string

const (
	DialErrorNone     DialErrorClass = "none"
	DialErrorCanceled DialErrorClass = "canceled"
	DialErrorTimeout  DialErrorClass = "timeout"
	DialErrorRejected DialErrorClass = "rejected"
	DialErrorResolve  DialErrorClass = "resolve"
	DialErrorRefused  DialErrorClass = "refused"
	DialErrorProxy    DialErrorClass = "proxy"
	DialErrorOther    DialErrorClass = "other"
)

// ClassifyDialError inspects wrapped errors without parsing error strings.
// Cancellation and timeouts take precedence over the failing stage.
func ClassifyDialError(err error) DialErrorClass {
	var netErr net.Error
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		return DialErrorNone
	case errors.Is(err, context.Canceled):
		return DialErrorCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return DialErrorTimeout
	case errors.Is(err, errRejected):
		return DialErrorRejected
	case errors.As(err, &dnsErr), errors.As(err, new(resolveError)), errors.As(err, new(noAddressError)):
		return DialErrorResolve
	case errors.Is(err, syscall.ECONNREFUSED):
		return DialErrorRefused
	case errors.Is(err, errSOCKS5AuthFailed), errors.As(err, new(errSOCKS5UnsupportedAuthMethod)),
		errors.As(err, new(errSOCKS5RequestFailed)), errors.As(err, new(errHTTPRequestFailed)):
		return DialErrorProxy
	default:
		return DialErrorOther
	}
}
