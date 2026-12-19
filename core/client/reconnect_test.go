package client

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

func TestReconnectNilConfig(t *testing.T) {
	for _, lazy := range []bool{true, false} {
		c, err := NewReconnectableClient(nil, nil, lazy)
		require.ErrorAs(t, err, &coreErrs.ConfigError{})
		require.Nil(t, c)
	}
	c, err := NewReconnectableClient(func() (*Config, error) { return nil, nil }, nil, true)
	require.NoError(t, err)
	defer c.Close()
	_, err = c.UDP()
	require.ErrorAs(t, err, &coreErrs.ConfigError{})
}

type countedClient struct {
	Client
	closes int
}

func (c *countedClient) Close() error {
	c.closes++
	return nil
}

func unusedConfig() (*Config, error) {
	panic("unexpected configuration lookup")
}

func TestCloseDuringReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := NewReconnectableClient(unusedConfig, func(Client, *HandshakeInfo, int) {
			t.Error("published a connection after Close")
		}, true)
		require.NoError(t, err)
		rc := c.(*reconnectableClientImpl)
		late := &countedClient{}
		release := make(chan struct{})
		attempts := 0
		rc.dial = func(context.Context) (Client, *HandshakeInfo, error) {
			attempts++
			<-release
			return late, nil, nil
		}
		const callers = 16
		results := make(chan error, callers)
		for range callers {
			go func() {
				_, err := c.UDP()
				results <- err
			}()
		}
		synctest.Wait()
		require.Equal(t, 1, attempts)
		require.Equal(t, ClientStats{Connecting: true}, rc.Stats())
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() { _ = c.Close() })
		}
		wg.Wait()
		synctest.Wait()
		require.Len(t, results, callers-1)
		close(release)
		for range callers {
			require.ErrorAs(t, <-results, &coreErrs.ClosedError{})
		}
		require.Equal(t, 1, late.closes)
		require.Equal(t, ClientStats{Closed: true}, rc.Stats())
		_, err = c.TCP("example:80")
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
	})
}

func TestStaleClosePreservesReplacement(t *testing.T) {
	first, next := &countedClient{}, &countedClient{}
	c, err := NewReconnectableClient(unusedConfig, nil, true)
	require.NoError(t, err)
	rc := c.(*reconnectableClientImpl)
	rc.client = first
	rc.dial = func(context.Context) (Client, *HandshakeInfo, error) { return next, nil, nil }
	_, err = rc.clientDo(func(Client) (any, error) {
		_, err := rc.clientDo(func(Client) (any, error) { return nil, fmt.Errorf("lost: %w", &coreErrs.ClosedError{}) })
		require.ErrorAs(t, err, new(*coreErrs.ClosedError))
		_, err = rc.acquire()
		require.NoError(t, err)
		return nil, coreErrs.ClosedError{}
	})
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	require.Same(t, next, rc.client)
	require.Equal(t, 1, first.closes)
	require.Zero(t, next.closes)
	require.NoError(t, c.Close())
	require.Equal(t, 1, next.closes)
}

func TestReconnectFailureSharedAndRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("offline")
		release := make(chan struct{})
		attempts := 0
		c, err := NewReconnectableClient(func() (*Config, error) {
			attempts++
			<-release
			return nil, failure
		}, nil, true)
		require.NoError(t, err)
		defer c.Close()
		require.Zero(t, c.(StatsProvider).Stats())
		require.Zero(t, attempts)
		const callers = 12
		results := make(chan error, callers)
		for range callers {
			go func() {
				_, err := c.TCP("test:80")
				results <- err
			}()
		}
		synctest.Wait()
		require.Equal(t, 1, attempts)
		close(release)
		for range callers {
			require.ErrorIs(t, <-results, failure)
		}
		require.Zero(t, c.(StatsProvider).Stats())
		_, err = c.UDP()
		require.ErrorIs(t, err, failure)
		require.Equal(t, 2, attempts)
	})
}

func TestCloseInConnectedCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := NewReconnectableClient(unusedConfig, func(c Client, _ *HandshakeInfo, count int) {
			require.Equal(t, 1, count)
			require.Equal(t, 1, c.(StatsProvider).Stats().Connections)
			require.NoError(t, c.Close())
		}, true)
		require.NoError(t, err)
		first := &countedClient{}
		rc := c.(*reconnectableClientImpl)
		rc.dial = func(context.Context) (Client, *HandshakeInfo, error) { return first, nil, nil }
		_, err = rc.UDP()
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
		require.NoError(t, c.Close())
		require.Equal(t, 1, first.closes)
	})
}

// A reentrant callback can lose the connection and try again. It must neither
// wait on itself nor run the next generation's callback before returning.
func TestReconnectDuringNotification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		callbacks := 0
		first, next := &countedClient{}, &countedClient{}
		c, err := NewReconnectableClient(unusedConfig, func(c Client, _ *HandshakeInfo, count int) {
			callbacks++
			if count != 1 {
				return
			}
			rc := c.(*reconnectableClientImpl)
			_, err := rc.clientDo(func(Client) (any, error) { return nil, coreErrs.ClosedError{} })
			require.ErrorAs(t, err, &coreErrs.ClosedError{})
			_, err = rc.acquire()
			require.ErrorAs(t, err, &coreErrs.ClosedError{})
			require.Equal(t, 1, callbacks)
		}, true)
		require.NoError(t, err)
		defer c.Close()
		rc := c.(*reconnectableClientImpl)
		rc.dial = func(context.Context) (Client, *HandshakeInfo, error) {
			if callbacks == 0 {
				return first, nil, nil
			}
			return next, nil, nil
		}
		_, err = rc.acquire()
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
		require.Equal(t, 1, first.closes)
		got, err := rc.acquire()
		require.NoError(t, err)
		require.Same(t, next, got)
		require.Equal(t, 2, callbacks)
	})
}
