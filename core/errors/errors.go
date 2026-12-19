package errors

import (
	"fmt"
	"reflect"
	"strconv"
)

// A nil pointer stored in an error interface is non-nil. Calling a value
// receiver through such a pointer panics before the method is entered.
func nonNil(err error) error {
	if v := reflect.ValueOf(err); v.Kind() == reflect.Pointer && v.IsNil() {
		return nil
	}
	return err
}

// ConfigError is returned when a configuration field is invalid.
type ConfigError struct {
	Field  string
	Reason string
}

func (c ConfigError) Error() string {
	return fmt.Sprintf("invalid config: %s: %s", c.Field, c.Reason)
}

// ConnectError is returned when the client fails to connect to the server.
type ConnectError struct {
	Err error
}

func (c ConnectError) Error() string {
	if err := c.Unwrap(); err != nil {
		return "connect error: " + err.Error()
	}
	return "connect error"
}

func (c ConnectError) Unwrap() error {
	return nonNil(c.Err)
}

// AuthError is returned when the client fails to authenticate with the server.
type AuthError struct {
	StatusCode int
}

func (a AuthError) Error() string {
	return "authentication error, HTTP status code: " + strconv.Itoa(a.StatusCode)
}

// DialError is returned when the server rejects the client's dial request.
// This applies to both TCP and UDP.
type DialError struct {
	Message string
}

func (c DialError) Error() string {
	return "dial error: " + c.Message
}

// ClosedError is returned when the client attempts to use a closed connection.
type ClosedError struct {
	Err error // Can be nil
}

func (c ClosedError) Error() string {
	if err := c.Unwrap(); err != nil {
		return "connection closed: " + err.Error()
	}
	return "connection closed"
}

func (c ClosedError) Unwrap() error {
	return nonNil(c.Err)
}

// ProtocolError is returned when the server/client runs into an unexpected
// or malformed request/response/message.
type ProtocolError struct {
	Message string
}

func (p ProtocolError) Error() string {
	return "protocol error: " + p.Message
}
