package errors

import "reflect"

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

// Classification omits all caller-supplied strings, including field names.
type Classification struct {
	Kind       Kind
	StatusCode int // AuthError only
}

// Classify returns the first core error in depth-first order, so an outer
// core error takes precedence over its cause. Nil pointers are treated as
// absent. A non-nil error with no match has KindUnknown. Inspection skips
// repeated pointers and branches whose Unwrap panics. It stops after 4096
// nodes, even for malformed chains that keep producing new errors.
func Classify(err error) Classification {
	if nonNil(err) == nil {
		return Classification{}
	}
	c := classifier{seen: make(map[error]bool), remaining: 4096}
	return c.first(err)
}

type classifier struct {
	seen      map[error]bool
	remaining int
}

func (c *classifier) first(err error) Classification {
	for c.remaining > 0 {
		c.remaining--
		if nonNil(err) == nil {
			break
		}
		// Value errors can contain slices or other non-comparable data.
		if reflect.TypeOf(err).Kind() == reflect.Pointer {
			if c.seen[err] {
				break
			}
			c.seen[err] = true
		}
		switch e := err.(type) {
		case ConfigError, *ConfigError:
			return Classification{Kind: KindConfig}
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
		case interface{ Unwrap() error }:
			err = unwrapSafely(e)
			continue
		case interface{ Unwrap() []error }:
			for _, child := range unwrapSafely(e) {
				if c.remaining == 0 {
					break
				}
				if match := c.first(child); match.Kind != KindUnknown {
					return match
				}
			}
		}
		break
	}
	return Classification{Kind: KindUnknown}
}

// A wrapper can promote Unwrap from a nil embedded pointer. Treat a panic
// from either form of Unwrap as no children and keep inspecting siblings.
func unwrapSafely[T any](wrapper interface{ Unwrap() T }) (children T) {
	defer func() { recover() }()
	return wrapper.Unwrap()
}
