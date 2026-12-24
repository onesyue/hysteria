package client

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

// ReconnectBackoff limits retries after consecutive failed dials. The zero
// value keeps immediate retries. Otherwise require 0 < Initial <= Max.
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

	attempts     uint64
	failures     uint64
	backoffSkips uint64
	lastClose    CloseReason
	udpClosed    UDPCloseCounts // Final totals from detached connections.
}

// NewReconnectableClient creates a reconnectable client.
// If lazy is true, the client will not connect until the first call to TCP() or UDP().
// We use a function for config mainly to delay config evaluation
// (which involves DNS resolution) until the actual connection attempt.
// The synchronous configFunc must return without waiting on this client's
// TCP or UDP calls, which share the same pending connection attempt.
func NewReconnectableClient(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), lazy bool) (Client, error) {
	return NewReconnectableClientWithBackoff(configFunc, connectedFunc, lazy, ReconnectBackoff{})
}

// NewReconnectableClientWithBackoff is like NewReconnectableClient, but TCP
// and UDP return the last dial error during backoff. The delay doubles up to
// Max and resets on success. Only a new call can trigger another attempt.
func NewReconnectableClientWithBackoff(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), lazy bool, backoff ReconnectBackoff) (Client, error) {
	if configFunc == nil {
		return nil, coreErrs.ConfigError{Field: "ConfigFunc", Reason: "必须提供客户端配置函数"}
	}
	if backoff != (ReconnectBackoff{}) && (backoff.Initial <= 0 || backoff.Max < backoff.Initial) {
		return nil, coreErrs.ConfigError{Field: "ReconnectBackoff", Reason: "require 0 < Initial <= Max or both zero"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	rc := &reconnectableClientImpl{
		ctx: ctx, cancel: cancel,
		dial: func(ctx context.Context) (Client, *HandshakeInfo, error) {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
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
		// The callback can retain rc before construction finishes. On error,
		// panic or Goexit, prevent that handle from starting another dial.
		ready := false
		defer func() {
			if !ready {
				_ = rc.Close()
			}
		}()
		if _, err := rc.acquire(); err != nil {
			return nil, err
		}
		ready = true
	}
	return rc, nil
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
		// A callback may reenter this client. If its connection has already
		// been detached, neither wait for ourselves nor start a nested dial.
		if a.client != nil {
			rc.m.Unlock()
			return nil, coreErrs.ClosedError{}
		}
		rc.m.Unlock()
		select {
		case <-rc.ctx.Done():
			return nil, coreErrs.ClosedError{Err: rc.ctx.Err()}
		case <-a.done:
			rc.m.Lock()
			defer rc.m.Unlock()
			if err := rc.ctx.Err(); err != nil {
				return nil, coreErrs.ClosedError{Err: err}
			}
			if a.err != nil {
				return nil, a.err
			}
			if rc.client != a.client {
				return nil, coreErrs.ClosedError{}
			}
			return a.client, nil
		}
	}
	if rc.lastErr != nil && time.Now().Before(rc.retryAt) {
		rc.backoffSkips++
		err := rc.lastErr
		rc.m.Unlock()
		return nil, err
	}
	a := &connectAttempt{done: make(chan struct{})}
	rc.pending = a
	rc.attempts++
	rc.m.Unlock()

	// A caller may recover a panic from the config or connected callback.
	// Release waiters and any published connection even on panic or Goexit,
	// without intercepting the panic or holding m during Close.
	finished := false
	defer func() {
		if finished {
			return
		}
		rc.m.Lock()
		var abandoned Client
		if a.client != nil && rc.client == a.client {
			abandoned = rc.detachLocked(CloseClient)
		}
		rc.finishAttemptLocked(a, coreErrs.ClosedError{})
		rc.m.Unlock()
		if abandoned != nil {
			_ = abandoned.Close()
		}
	}()

	c, info, err := rc.dial(rc.ctx)
	rc.m.Lock()
	if canceled := rc.ctx.Err(); canceled != nil {
		// Close wins publication, but keep the dial cause available to
		// errors.Is/As even if a synchronous callback returned late.
		if err == nil {
			err = canceled
		}
		err = coreErrs.ClosedError{Err: err}
	} else if err == nil {
		rc.client = c
		a.client = c
		rc.count++
		rc.failures = 0
		rc.resetBackoff()
		if rc.connectedFunc != nil {
			// Keep this generation pending until its callback returns, but
			// allow the callback to use the live connection or close it.
			count := rc.count
			rc.m.Unlock()
			rc.connectedFunc(rc, info, count)
			rc.m.Lock()
			if rc.client == nil {
				err = coreErrs.ClosedError{Err: rc.ctx.Err()}
			}
		}
	} else {
		rc.failures++
		if rc.backoff.Initial > 0 {
			if rc.delay == 0 {
				rc.delay = rc.backoff.Initial
			} else {
				// Clamp before adding so durations near MaxInt64 cannot wrap.
				rc.delay += min(rc.delay, rc.backoff.Max-rc.delay)
			}
			rc.retryAt = time.Now().Add(rc.delay)
			rc.lastErr = err
		}
	}
	rc.finishAttemptLocked(a, err)
	finished = true
	rc.m.Unlock()

	if err != nil {
		if c != nil && a.client == nil {
			_ = c.Close()
		}
		return nil, err
	}
	return c, nil
}

func (rc *reconnectableClientImpl) finishAttemptLocked(a *connectAttempt, err error) {
	rc.pending = nil
	a.err = err
	close(a.done)
}

func (rc *reconnectableClientImpl) resetBackoff() {
	rc.delay, rc.retryAt, rc.lastErr = 0, time.Time{}, nil
}

// detachLocked freezes UDP counts before another dial can publish its sessions.
// Lock order is rc.m, client state, session manager. Transport I/O stays outside.
func (rc *reconnectableClientImpl) detachLocked(reason CloseReason) Client {
	c := rc.client
	rc.client = nil
	rc.lastClose = reason
	if raw, ok := c.(*clientImpl); ok {
		rc.udpClosed.add(raw.stopSessions(reason))
	}
	return c
}

func (rc *reconnectableClientImpl) clientDo(f func(Client) (interface{}, error)) (interface{}, error) {
	client, err := rc.acquire()
	if err != nil {
		return nil, err
	}
	ret, err := f(client)
	closed := err != nil && coreErrs.Classify(err).Kind == coreErrs.KindClosed
	rc.m.Lock()
	// A delayed failure from an old connection must not evict its successor.
	current := rc.client == client
	if current && closed {
		rc.detachLocked(CloseTransport)
	}
	rc.m.Unlock()
	if current && closed {
		_ = client.Close()
	} else if !current && !closed {
		// An open that finished after detachment belongs to the old connection.
		if late, ok := ret.(io.Closer); ok && err == nil {
			_ = late.Close()
		}
		return nil, coreErrs.ClosedError{Err: err}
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
	c := rc.detachLocked(CloseClient)
	rc.resetBackoff()
	rc.m.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}
