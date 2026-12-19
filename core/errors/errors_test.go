package errors

import (
	"errors"
	"fmt"
	"testing"
)

func TestConnectionErrorChain(t *testing.T) {
	if (ConnectError{}).Error() != "connect error" || (ClosedError{}).Error() != "connection closed" {
		t.Fatal("empty connection error changed")
	}
	root := errors.New("synthetic failure")
	err := fmt.Errorf("outer: %w", ClosedError{Err: ConnectError{Err: root}})
	var connect ConnectError
	var closed ClosedError
	if !errors.Is(err, root) || !errors.As(err, &closed) || !errors.As(err, &connect) {
		t.Fatal("lost nested connection cause")
	}
	if err.Error() != "outer: connection closed: connect error: synthetic failure" {
		t.Fatal("changed wrapped error text")
	}
}
