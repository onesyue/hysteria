package client

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type countedClient struct {
	Client
	closes int
}

func (c *countedClient) Close() error {
	c.closes++
	return nil
}

func TestReconnectBackoff(t *testing.T) {
	for _, b := range []ReconnectBackoff{{-1, 1}, {0, 1}, {2, 1}} {
		_, err := NewReconnectableClientWithBackoff(nil, nil, true, b)
		require.ErrorAs(t, err, &coreErrs.ConfigError{})
	}

	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("offline")
		attempts := 0
		config := func() (*Config, error) {
			attempts++
			return nil, failure
		}
		c, err := NewReconnectableClient(config, nil, true)
		require.NoError(t, err)
		require.Zero(t, c.(StatsProvider).Stats())
		require.Zero(t, attempts)
		for range 2 {
			_, err = c.UDP()
			require.ErrorIs(t, err, failure)
		}
		require.Equal(t, 2, attempts)
		require.NoError(t, c.Close())

		attempts = 0
		b := ReconnectBackoff{Initial: time.Second, Max: 3 * time.Second}
		c, err = NewReconnectableClientWithBackoff(config, nil, true, b)
		require.NoError(t, err)
		defer c.Close()
		rc := c.(*reconnectableClientImpl)
		for i, delay := range []time.Duration{time.Second, 2 * time.Second, b.Max, b.Max} {
			_, err = c.UDP()
			require.ErrorIs(t, err, failure)
			require.Equal(t, delay, rc.Stats().BackoffRemaining)
			time.Sleep(delay - time.Nanosecond)
			_, err = c.TCP("example:80")
			require.ErrorIs(t, err, failure)
			require.Equal(t, i+1, attempts)
			time.Sleep(time.Nanosecond)
		}

		dial := rc.dial
		first := &countedClient{}
		rc.dial = func(context.Context) (Client, *HandshakeInfo, error) { return first, nil, nil }
		_, err = rc.clientDo(func(Client) (any, error) {
			return nil, fmt.Errorf("lost: %w", coreErrs.ClosedError{})
		})
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
		require.Equal(t, 1, first.closes)
		rc.dial = dial
		_, err = c.UDP()
		require.ErrorIs(t, err, failure)
		require.Equal(t, b.Initial, rc.Stats().BackoffRemaining)
		require.Equal(t, 1, rc.Stats().Connections)
	})
}

func TestReconnectBackoffSaturates(t *testing.T) {
	b := ReconnectBackoff{Initial: math.MaxInt64/2 + 1, Max: math.MaxInt64}
	c, err := NewReconnectableClientWithBackoff(func() (*Config, error) {
		return nil, errors.New("offline")
	}, nil, true, b)
	require.NoError(t, err)
	defer c.Close()
	rc := c.(*reconnectableClientImpl)
	rc.delay = b.Initial
	_, err = c.UDP()
	require.Error(t, err)
	require.Equal(t, b.Max, rc.delay)
}

func TestCloseDuringReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := NewReconnectableClient(nil, func(Client, *HandshakeInfo, int) {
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
	c, err := NewReconnectableClient(nil, nil, true)
	require.NoError(t, err)
	rc := c.(*reconnectableClientImpl)
	rc.client = first
	rc.dial = func(context.Context) (Client, *HandshakeInfo, error) { return next, nil, nil }
	_, err = rc.clientDo(func(Client) (any, error) {
		_, err := rc.clientDo(func(Client) (any, error) { return nil, coreErrs.ClosedError{} })
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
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
