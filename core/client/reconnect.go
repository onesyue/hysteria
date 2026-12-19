package client

import (
	"errors"
	"net"
	"sync"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

// reconnectableClientImpl is a wrapper of Client, which can reconnect when the connection is closed,
// except when the caller explicitly calls Close() to permanently close this client.
type reconnectableClientImpl struct {
	configFunc    func() (*Config, error)           // called before connecting
	connectedFunc func(Client, *HandshakeInfo, int) // called when successfully connected
	client        Client
	count         int
	m             sync.Mutex
	dialMu        sync.Mutex // serialize connection attempts without blocking Close
	closed        bool       // permanent close
}

// NewReconnectableClient creates a reconnectable client.
// If lazy is true, the client will not connect until the first call to TCP() or UDP().
// We use a function for config mainly to delay config evaluation
// (which involves DNS resolution) until the actual connection attempt.
func NewReconnectableClient(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), lazy bool) (Client, error) {
	rc := &reconnectableClientImpl{
		configFunc:    configFunc,
		connectedFunc: connectedFunc,
	}
	if !lazy {
		if _, err := rc.getClient(); err != nil {
			return nil, err
		}
	}
	return rc, nil
}

func (rc *reconnectableClientImpl) getClient() (Client, error) {
	rc.dialMu.Lock()
	client, info, count, err := rc.getOrDial()
	rc.dialMu.Unlock()
	// The callback receives rc and may call its methods, including Close.
	if info != nil && rc.connectedFunc != nil {
		rc.connectedFunc(rc, info, count)
	}
	return client, err
}

func (rc *reconnectableClientImpl) getOrDial() (Client, *HandshakeInfo, int, error) {
	rc.m.Lock()
	if rc.closed {
		rc.m.Unlock()
		return nil, nil, 0, coreErrs.ClosedError{}
	}
	if client := rc.client; client != nil {
		rc.m.Unlock()
		return client, nil, 0, nil
	}
	rc.m.Unlock()
	config, err := rc.configFunc()
	if err != nil {
		return nil, nil, 0, err
	}
	rc.m.Lock()
	closed := rc.closed
	rc.m.Unlock()
	if closed {
		return nil, nil, 0, coreErrs.ClosedError{}
	}
	client, info, err := NewClient(config)
	if err != nil {
		return nil, nil, 0, err
	}
	rc.m.Lock()
	if rc.closed {
		rc.m.Unlock()
		_ = client.Close()
		return nil, nil, 0, coreErrs.ClosedError{}
	}
	rc.client = client
	rc.count++
	count := rc.count
	rc.m.Unlock()
	return client, info, count, nil
}

func (rc *reconnectableClientImpl) clientDo(f func(Client) (interface{}, error)) (interface{}, error) {
	client, err := rc.getClient()
	if err != nil {
		return nil, err
	}
	ret, err := f(client)
	var closed coreErrs.ClosedError
	if err != nil && errors.As(err, &closed) {
		// Only the caller detaching this exact generation owns its cleanup.
		rc.m.Lock()
		detached := rc.client == client
		if detached {
			rc.client = nil
		}
		rc.m.Unlock()
		if detached {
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
	rc.closed = true
	client := rc.client
	rc.client = nil
	rc.m.Unlock()
	if client != nil {
		return client.Close()
	}
	return nil
}
