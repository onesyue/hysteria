package errors

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorSemantics(t *testing.T) {
	t.Parallel()
	cause := errors.New("timeout")
	checkError(t, ConfigError{Field: "port", Reason: "empty"}, "invalid config: port: empty", nil)
	checkError(t, ConnectError{Err: cause}, "connect error: timeout", cause)
	checkError(t, AuthError{StatusCode: 401}, "authentication error, HTTP status code: 401", nil)
	checkError(t, DialError{}, "dial error: ", nil)
	checkError(t, ClosedError{Err: cause}, "connection closed: timeout", cause)
	checkError(t, ProtocolError{Message: "malformed"}, "protocol error: malformed", nil)
}

func checkError[T interface {
	error
	comparable
}](t *testing.T, err T, message string, cause error) {
	t.Helper()
	t.Run(fmt.Sprintf("%T", err), func(t *testing.T) {
		if got := err.Error(); got != message {
			t.Errorf("Error() = %q, want %q", got, message)
		}
		if got := errors.Unwrap(err); got != cause {
			t.Errorf("Unwrap() = %v, want %v", got, cause)
		}
		wrapped := fmt.Errorf("outer: %w", err)
		if !errors.Is(wrapped, err) {
			t.Error("errors.Is lost the wrapped error")
		}
		var target T
		if !errors.As(wrapped, &target) || target != err {
			t.Errorf("errors.As returned %v, want %v", target, err)
		}
	})
}

func TestNestedCauses(t *testing.T) {
	t.Parallel()
	auth := &AuthError{StatusCode: 403}
	closed := &ClosedError{Err: errors.Join(errors.New("other"), auth)}
	err := ConnectError{Err: fmt.Errorf("retry: %w", closed)}
	var got *AuthError
	if !errors.Is(err, auth) || !errors.As(err, &got) || got != auth {
		t.Error("nested pointer cause lost")
	}
	if errors.Is(err, &AuthError{StatusCode: 403}) || errors.As(err, new(AuthError)) {
		t.Error("pointer matched a different instance or a value target")
	}
	if c := Classify(err); c != (Classification{Kind: KindConnect}) {
		t.Errorf("outer classification = %+v", c)
	}
}

func TestWrappedErrors(t *testing.T) {
	t.Parallel()
	cause := errors.New("refused")
	wrapped := fmt.Errorf("dial: %w", cause)
	var absent *ConnectError
	joined := errors.Join(cause, absent)
	for _, tt := range []struct {
		name    string
		err     error
		message string
		want    error
	}{
		{"empty connect", ConnectError{}, "连接失败", nil},
		{"empty closed", ClosedError{}, "connection closed", nil},
		{"typed nil connect", ConnectError{Err: absent}, "连接失败", nil},
		{"typed nil closed", ClosedError{Err: absent}, "connection closed", nil},
		{"joined typed nil connect", ConnectError{Err: joined}, "连接失败", joined},
		{"joined typed nil closed", ClosedError{Err: joined}, "connection closed", joined},
		{"connect", ConnectError{Err: wrapped}, "connect error: dial: refused", wrapped},
		{"closed", ClosedError{Err: wrapped}, "connection closed: dial: refused", wrapped},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.message {
				t.Errorf("Error() = %q, want %q", got, tt.message)
			}
			if got := errors.Unwrap(tt.err); got != tt.want {
				t.Errorf("Unwrap() = %v, want %v", got, tt.want)
			}
			if errors.Is(tt.err, cause) != (tt.want != nil) {
				t.Error("unexpected cause in error chain")
			}
		})
	}
}
