package errors

import (
	"errors"
	"fmt"
	"testing"
)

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
		{"empty connect", ConnectError{}, "connect error", nil},
		{"empty closed", ClosedError{}, "connection closed", nil},
		{"typed nil connect", ConnectError{Err: absent}, "connect error", nil},
		{"typed nil closed", ClosedError{Err: absent}, "connection closed", nil},
		{"joined typed nil connect", ConnectError{Err: joined}, "connect error", joined},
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
