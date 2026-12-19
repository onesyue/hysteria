package client

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/apernet/quic-go"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type countedClient struct {
	Client
	closes atomic.Int32
}

func (c *countedClient) Close() error {
	c.closes.Add(1)
	return nil
}

func TestReconnectCloseDuringConfig(t *testing.T) {
	rc := new(reconnectableClientImpl)
	rc.configFunc = func() (*Config, error) {
		_ = rc.Close()
		return &Config{}, nil
	}
	var closed coreErrs.ClosedError
	if _, err := rc.getClient(); !errors.As(err, &closed) {
		t.Fatal("dial started after permanent close")
	}
}

func TestReconnectReleasesOnlyFailedGeneration(t *testing.T) {
	old, next := &countedClient{}, &countedClient{}
	rc := &reconnectableClientImpl{client: old}
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	failure := fmt.Errorf("wrapped: %w", coreErrs.ClosedError{Err: net.ErrClosed})
	go func() {
		defer close(done)
		_, _ = rc.clientDo(func(Client) (any, error) {
			close(entered)
			<-resume
			return nil, failure
		})
	}()
	<-entered
	_, err := rc.clientDo(func(Client) (any, error) { return nil, failure })
	if err != failure || old.closes.Load() != 1 || rc.client != nil {
		t.Error("wrapped failure did not release old client")
	}
	rc.client = next
	close(resume)
	<-done
	if rc.client != next || next.closes.Load() != 0 || old.closes.Load() != 1 {
		t.Fatal("late failure invalidated another generation")
	}
	_ = rc.Close()
	_ = rc.Close()
	if _, err := rc.getClient(); err == nil || next.closes.Load() != 1 {
		t.Fatal("permanent close was not idempotent")
	}
}

func TestStreamFailurePreservesConnection(t *testing.T) {
	c := &countedClient{}
	rc := &reconnectableClientImpl{client: c}
	for _, err := range []error{io.EOF, &quic.StreamError{}, quic.StreamLimitReachedError{}, coreErrs.DialError{}, coreErrs.ProtocolError{}} {
		_, got := rc.clientDo(func(Client) (any, error) { return nil, wrapIfConnectionClosed(err) })
		if got != err || rc.client != c || c.closes.Load() != 0 {
			t.Fatal("stream-local failure evicted connection")
		}
	}
	cause := &quic.ApplicationError{Remote: true}
	var closed coreErrs.ClosedError
	err := wrapIfConnectionClosed(cause)
	if !errors.As(err, &closed) || !errors.Is(err, cause) {
		t.Fatal("connection-level failure lost its cause")
	}
}
