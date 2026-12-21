package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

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
		require.Equal(t, uint64(1), rc.Diagnostics().Attempts)
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() { _ = c.Close() })
		}
		wg.Wait()
		synctest.Wait()
		require.Len(t, results, callers-1)
		close(release)
		for range callers {
			err := <-results
			require.ErrorAs(t, err, &coreErrs.ClosedError{})
			require.ErrorIs(t, err, context.Canceled)
		}
		require.Equal(t, 1, late.closes)
		require.Equal(t, ClientStats{Closed: true}, rc.Stats())
		require.Equal(t, ClientDiagnostics{
			ClientStats: ClientStats{Closed: true}, Attempts: 1, LastCloseReason: CloseClient,
		}, rc.Diagnostics())
		_, err = c.TCP("example:80")
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
	})
}

func TestCloseDuringConfigFailure(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	cause := errors.New("configuration lookup failed")
	c, err := NewReconnectableClient(func() (*Config, error) {
		close(entered)
		<-release
		return nil, cause
	}, nil, true)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := c.UDP()
		done <- err
	}()
	<-entered
	require.NoError(t, c.Close())
	close(release)
	err = <-done
	require.Equal(t, coreErrs.KindClosed, coreErrs.Classify(err).Kind)
	require.ErrorIs(t, err, cause)
}

func TestLateOpenAfterClose(t *testing.T) {
	c, err := NewReconnectableClient(unusedConfig, nil, true)
	require.NoError(t, err)
	rc := c.(*reconnectableClientImpl)
	raw, late := &countedClient{}, &countedClient{}
	rc.client = raw
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := rc.clientDo(func(Client) (any, error) {
			close(started)
			<-release
			return late, nil
		})
		done <- err
	}()
	<-started
	require.NoError(t, rc.Close())
	close(release)
	require.ErrorAs(t, <-done, &coreErrs.ClosedError{})
	require.Equal(t, 1, raw.closes)
	require.Equal(t, 1, late.closes)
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
		require.Equal(t, ClientDiagnostics{Attempts: 2, ConsecutiveFailures: 2}, c.(DiagnosticsProvider).Diagnostics())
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

func TestReconnectBackoffLimits(t *testing.T) {
	for _, b := range []ReconnectBackoff{{-1, 1}, {0, 1}, {1, 0}, {2, 1}} {
		c, err := NewReconnectableClientWithBackoff(unusedConfig, nil, true, b)
		var invalid coreErrs.ConfigError
		require.ErrorAs(t, err, &invalid)
		require.Equal(t, "ReconnectBackoff", invalid.Field)
		require.Nil(t, c)
	}
	// Exercise the second failure without advancing the clock by centuries.
	b := ReconnectBackoff{Initial: math.MaxInt64/2 + 1, Max: math.MaxInt64}
	failure := errors.New("offline")
	c, err := NewReconnectableClientWithBackoff(func() (*Config, error) {
		return nil, failure
	}, nil, true, b)
	require.NoError(t, err)
	defer c.Close()
	rc := c.(*reconnectableClientImpl)
	rc.delay = b.Initial
	_, err = c.UDP()
	require.ErrorIs(t, err, failure)
	require.Equal(t, b.Max, rc.delay)
}

func TestReconnectBackoffAndReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := ReconnectBackoff{Initial: time.Second, Max: 3 * time.Second}
		attempts := 0
		failure := errors.New("offline")
		c, err := NewReconnectableClientWithBackoff(func() (*Config, error) {
			attempts++
			return nil, failure
		}, nil, true, b)
		require.NoError(t, err)
		defer c.Close()
		for i, delay := range []time.Duration{b.Initial, 2 * b.Initial, b.Max, b.Max} {
			_, err = c.UDP()
			require.ErrorIs(t, err, failure)
			time.Sleep(delay - time.Nanosecond)
			_, err = c.TCP("example:80")
			require.ErrorIs(t, err, failure)
			require.Equal(t, i+1, attempts)
			time.Sleep(time.Nanosecond)
		}

		// A successful handshake followed by disconnection starts a fresh series.
		rc := c.(*reconnectableClientImpl)
		dial := rc.dial
		first := &countedClient{}
		rc.dial = func(context.Context) (Client, *HandshakeInfo, error) { return first, nil, nil }
		_, err = rc.clientDo(func(Client) (any, error) { return nil, coreErrs.ClosedError{} })
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
		require.Equal(t, 1, first.closes)
		require.Zero(t, rc.Diagnostics().ConsecutiveFailures)
		require.Zero(t, rc.Diagnostics().Backoff)
		rc.dial = dial
		_, err = c.UDP()
		require.ErrorIs(t, err, failure)
		time.Sleep(b.Initial)
		_, err = c.UDP()
		require.ErrorIs(t, err, failure)
		require.Equal(t, 6, attempts)

		require.NoError(t, c.Close())
		_, err = c.UDP()
		require.ErrorAs(t, err, &coreErrs.ClosedError{})
		time.Sleep(b.Max)
		require.Equal(t, 6, attempts)
	})
}

func TestCloseDuringBackoffRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("offline")
		attempts := 0
		release := make(chan struct{})
		c, err := NewReconnectableClientWithBackoff(func() (*Config, error) {
			attempts++
			if attempts == 1 {
				return nil, failure
			}
			<-release
			return &Config{ServerAddr: &net.UDPAddr{}, ConnFactory: unusedFactory{}}, nil
		}, nil, true, ReconnectBackoff{Initial: time.Second, Max: time.Second})
		require.NoError(t, err)
		_, err = c.UDP()
		require.ErrorIs(t, err, failure)
		time.Sleep(time.Second)
		const callers = 8
		results := make(chan error, callers)
		for range callers {
			go func() {
				_, err := c.UDP()
				results <- err
			}()
		}
		synctest.Wait()
		require.Equal(t, 2, attempts)
		require.NoError(t, c.Close())
		synctest.Wait()
		// The caller's synchronous configuration lookup is still blocked.
		require.Len(t, results, callers-1)
		close(release)
		for range callers {
			require.ErrorAs(t, <-results, &coreErrs.ClosedError{})
		}
	})
}

func TestEagerCallbackPanicClosesClient(t *testing.T) {
	config := loopbackConfig(t)
	var retained Client
	require.PanicsWithValue(t, "aborted", func() {
		_, _ = NewReconnectableClient(config, func(c Client, _ *HandshakeInfo, _ int) {
			retained = c
			panic("aborted")
		}, false)
	})
	require.NotNil(t, retained)
	defer retained.Close()
	require.True(t, retained.(StatsProvider).Stats().Closed)
	_, err := retained.UDP()
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	require.Equal(t, uint64(1), retained.(DiagnosticsProvider).Diagnostics().Attempts)
}

func TestReconnectPanicReleasesWaiters(t *testing.T) {
	for _, stage := range []string{"config", "connected"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				aborted := errors.New("callback aborted")
				release := make(chan struct{})
				c, err := NewReconnectableClient(func() (*Config, error) {
					<-release
					panic(aborted)
				}, func(Client, *HandshakeInfo, int) { panic(aborted) }, true)
				require.NoError(t, err)
				defer c.Close()
				rc := c.(*reconnectableClientImpl)
				raw := &countedClient{}
				if stage == "connected" {
					rc.dial = func(context.Context) (Client, *HandshakeInfo, error) {
						<-release
						return raw, nil, nil
					}
				}
				panicked := make(chan any, 1)
				go func() {
					defer func() { panicked <- recover() }()
					_, _ = c.TCP("test:80")
				}()
				synctest.Wait()
				waiter := make(chan error, 1)
				go func() {
					_, err := c.UDP()
					waiter <- err
				}()
				synctest.Wait()
				close(release)
				require.Same(t, aborted, <-panicked)
				synctest.Wait()
				require.Len(t, waiter, 1)
				require.ErrorAs(t, <-waiter, &coreErrs.ClosedError{})
				if stage == "connected" {
					require.Equal(t, 1, raw.closes)
				}
				retry := errors.New("new attempt")
				rc.dial = func(context.Context) (Client, *HandshakeInfo, error) { return nil, nil, retry }
				_, err = c.UDP()
				require.ErrorIs(t, err, retry)
			})
		})
	}
}

func TestLateOpenFailureAfterClose(t *testing.T) {
	c, err := NewReconnectableClient(unusedConfig, nil, true)
	require.NoError(t, err)
	rc := c.(*reconnectableClientImpl)
	rc.client = &countedClient{}
	_, err = rc.clientDo(func(Client) (any, error) {
		require.NoError(t, c.Close())
		return nil, io.EOF
	})
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
	require.ErrorIs(t, err, io.EOF)
}
