package errors

import "errors"

// Kind identifies an error without matching its message.
type Kind string

const (
	KindNone     Kind = ""
	KindUnknown  Kind = "unknown"
	KindConfig   Kind = "config"
	KindConnect  Kind = "connect"
	KindAuth     Kind = "auth"
	KindDial     Kind = "dial"
	KindClosed   Kind = "closed"
	KindProtocol Kind = "protocol"
)

// Classification omits error text and underlying causes.
type Classification struct {
	Kind       Kind
	Field      string // ConfigError only
	StatusCode int    // AuthError only
}

// Classify returns the first core error in depth-first order, so an outer
// core error takes precedence over its cause. Nil pointers are treated as
// absent. A non-nil error with no core error has KindUnknown.
func Classify(err error) Classification {
	if nonNil(err) == nil {
		return Classification{}
	}
	for ; nonNil(err) != nil; err = errors.Unwrap(err) {
		switch e := err.(type) {
		case ConfigError:
			return Classification{Kind: KindConfig, Field: e.Field}
		case *ConfigError:
			return Classification{Kind: KindConfig, Field: e.Field}
		case ConnectError, *ConnectError:
			return Classification{Kind: KindConnect}
		case AuthError:
			return Classification{Kind: KindAuth, StatusCode: e.StatusCode}
		case *AuthError:
			return Classification{Kind: KindAuth, StatusCode: e.StatusCode}
		case DialError, *DialError:
			return Classification{Kind: KindDial}
		case ClosedError, *ClosedError:
			return Classification{Kind: KindClosed}
		case ProtocolError, *ProtocolError:
			return Classification{Kind: KindProtocol}
		case interface{ Unwrap() []error }:
			for _, child := range e.Unwrap() {
				if c := Classify(child); c.Kind != KindNone && c.Kind != KindUnknown {
					return c
				}
			}
		}
	}
	return Classification{Kind: KindUnknown}
}
