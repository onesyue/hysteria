package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

// ReconnectBackoff limits how frequently a failed connection can be retried.
// The zero value preserves immediate retries. Otherwise both durations must
// be positive, with Initial <= Max.
type ReconnectBackoff struct {
	Initial time.Duration
	Max     time.Duration
}

type connectAttempt struct {
	done   chan struct{} // closing done publishes the result to all waiters
	client Client
	err    error
}

type reconnectableClientImpl struct {
	ctx           context.Context
	cancel        context.CancelFunc
	dial          func(context.Context) (Client, *HandshakeInfo, error)
	connectedFunc func(Client, *HandshakeInfo, int)
	backoff       ReconnectBackoff

	m       sync.Mutex
	client  Client
	count   int
	pending *connectAttempt
	delay   time.Duration
	retryAt time.Time
	lastErr error
}

// NewReconnectableClient creates a reconnectable client.
// If lazy is true, the client will not connect until the first call to TCP() or UDP().
// We use a function for config mainly to delay config evaluation
// (which involves DNS resolution) until the actual connection attempt.
func NewReconnectableClient(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), lazy bool) (Client, error) {
	return NewReconnectableClientWithBackoff(configFunc, connectedFunc, lazy, ReconnectBackoff{})
}

// NewReconnectableClientWithBackoff is like NewReconnectableClient, but after
// a failed attempt calls return the same error until the delay expires. The
// delay doubles up to Max and resets on success. Retries are always on demand.
func NewReconnectableClientWithBackoff(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), lazy bool, backoff ReconnectBackoff) (Client, error) {
	if backoff != (ReconnectBackoff{}) && (backoff.Initial <= 0 || backoff.Max < backoff.Initial) {
		return nil, coreErrs.ConfigError{Field: "ReconnectBackoff", Reason: "require 0 < Initial <= Max or both zero"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	rc := &reconnectableClientImpl{
		ctx: ctx, cancel: cancel,
		dial: func(ctx context.Context) (Client, *HandshakeInfo, error) {
			config, err := configFunc()
			if err != nil {
				return nil, nil, err
			}
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return newClient(ctx, config)
		},
		connectedFunc: connectedFunc,
		backoff:       backoff,
	}
	if !lazy {
		if _, err := rc.acquire(); err != nil {
			cancel()
			return nil, err
		}
	}
	return rc, nil
}

func (rc *reconnectableClientImpl) Stats() ClientStats {
	rc.m.Lock()
	defer rc.m.Unlock()
	var stats ClientStats
	if c, ok := rc.client.(StatsProvider); ok {
		stats = c.Stats()
	}
	stats.Closed = rc.ctx.Err() != nil
	stats.Connections = rc.count
	stats.Connecting = !stats.Closed && rc.pending != nil
	if !stats.Closed && rc.lastErr != nil {
		stats.BackoffRemaining = max(0, time.Until(rc.retryAt))
	}
	return stats
}

// acquire shares one in-flight dial. Neither config lookup, network I/O nor
// caller callbacks may hold m, so Close and Stats can always make progress.
func (rc *reconnectableClientImpl) acquire() (Client, error) {
	rc.m.Lock()
	if rc.ctx.Err() != nil {
		rc.m.Unlock()
		return nil, coreErrs.ClosedError{}
	}
	if c := rc.client; c != nil {
		rc.m.Unlock()
		return c, nil
	}
	if a := rc.pending; a != nil {
		rc.m.Unlock()
		select {
		case <-rc.ctx.Done():
			return nil, coreErrs.ClosedError{}
		case <-a.done:
			return a.client, a.err
		}
	}
	if rc.lastErr != nil && time.Now().Before(rc.retryAt) {
		err := rc.lastErr
		rc.m.Unlock()
		return nil, err
	}
	a := &connectAttempt{done: make(chan struct{})}
	rc.pending = a
	rc.m.Unlock()

	c, info, err := rc.dial(rc.ctx)
	rc.m.Lock()
	rc.pending = nil
	if rc.ctx.Err() != nil {
		err = coreErrs.ClosedError{}
	} else if err == nil {
		rc.client = c
		a.client = c
		rc.count++
		rc.delay, rc.lastErr = 0, nil
	} else if rc.backoff.Initial > 0 {
		// Clamp before adding so even a Max near MaxInt64 cannot wrap.
		if rc.delay == 0 {
			rc.delay = rc.backoff.Initial
		} else {
			rc.delay += min(rc.delay, rc.backoff.Max-rc.delay)
		}
		rc.retryAt = time.Now().Add(rc.delay)
		rc.lastErr = err
	}
	count := rc.count
	a.err = err
	close(a.done)
	rc.m.Unlock()

	if err != nil {
		if c != nil {
			_ = c.Close()
		}
		return nil, err
	}
	if rc.connectedFunc != nil {
		rc.connectedFunc(rc, info, count)
	}
	if rc.ctx.Err() != nil {
		return nil, coreErrs.ClosedError{}
	}
	return c, nil
}

func (rc *reconnectableClientImpl) clientDo(f func(Client) (interface{}, error)) (interface{}, error) {
	client, err := rc.acquire()
	if err != nil {
		return nil, err
	}
	ret, err := f(client)
	if err != nil && errors.As(err, &coreErrs.ClosedError{}) {
		rc.m.Lock()
		// A delayed failure from an old connection must not evict its successor.
		current := rc.client == client
		if current {
			rc.client = nil
		}
		rc.m.Unlock()
		if current {
			_ = client.Close()
		}
	}
	return ret, err
}

func (rc *reconnectableClientImpl) TCP(addr string) (net.Conn, error) {
	if c, err := rc.clientDo(func(client Client) (interface{}, error) {
		return client.TCP(addr)
	}); err != nil {
		return nil, err
	} else {
		return c.(net.Conn), nil
	}
}

func (rc *reconnectableClientImpl) UDP() (HyUDPConn, error) {
	if c, err := rc.clientDo(func(client Client) (interface{}, error) {
		return client.UDP()
	}); err != nil {
		return nil, err
	} else {
		return c.(HyUDPConn), nil
	}
}

func (rc *reconnectableClientImpl) Close() error {
	rc.m.Lock()
	rc.cancel()
	c := rc.client
	rc.client = nil
	rc.m.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}
