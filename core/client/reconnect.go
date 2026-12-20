package client

import (
	"context"
	"net"
	"sync"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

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

	m       sync.Mutex
	client  Client
	count   int
	pending *connectAttempt
}

// NewReconnectableClient creates a reconnectable client.
// If lazy is true, the client will not connect until the first call to TCP() or UDP().
// We use a function for config mainly to delay config evaluation
// (which involves DNS resolution) until the actual connection attempt.
func NewReconnectableClient(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), lazy bool) (Client, error) {
	if configFunc == nil {
		return nil, coreErrs.ConfigError{Field: "ConfigFunc", Reason: "必须提供客户端配置函数"}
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
	}
	if !lazy {
		if _, err := rc.acquire(); err != nil {
			cancel()
			return nil, err
		}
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
			return nil, coreErrs.ClosedError{}
		case <-a.done:
			rc.m.Lock()
			defer rc.m.Unlock()
			if rc.ctx.Err() != nil || (a.err == nil && rc.client != a.client) {
				return nil, coreErrs.ClosedError{}
			}
			return a.client, a.err
		}
	}
	a := &connectAttempt{done: make(chan struct{})}
	rc.pending = a
	rc.m.Unlock()

	c, info, err := rc.dial(rc.ctx)
	rc.m.Lock()
	if rc.ctx.Err() != nil {
		err = coreErrs.ClosedError{}
	} else if err == nil {
		rc.client = c
		a.client = c
		rc.count++
		if rc.connectedFunc != nil {
			// Keep this generation pending until its callback returns, but
			// allow the callback to use the live connection or close it.
			count := rc.count
			rc.m.Unlock()
			rc.connectedFunc(rc, info, count)
			rc.m.Lock()
			if rc.client == nil {
				err = coreErrs.ClosedError{}
			}
		}
	}
	rc.pending = nil
	a.err = err
	close(a.done)
	rc.m.Unlock()

	if err != nil {
		if c != nil && a.client == nil {
			_ = c.Close()
		}
		return nil, err
	}
	return c, nil
}

func (rc *reconnectableClientImpl) clientDo(f func(Client) (interface{}, error)) (interface{}, error) {
	client, err := rc.acquire()
	if err != nil {
		return nil, err
	}
	ret, err := f(client)
	if err != nil && coreErrs.Classify(err).Kind == coreErrs.KindClosed {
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
