package proxymux

import (
	"net"
	"sync"

	"github.com/apernet/hysteria/extras/v2/correctnet"
)

type muxManager struct {
	listeners map[string]*muxListener
	lock      sync.Mutex
}

var globalMuxManager *muxManager

func init() {
	globalMuxManager = &muxManager{
		listeners: make(map[string]*muxListener),
	}
}

func (m *muxManager) GetOrCreate(address string) (*muxListener, error) {
	key, err := m.canonicalizeAddrPort(address)
	if err != nil {
		return nil, err
	}

	m.lock.Lock()
	defer m.lock.Unlock()

	if ml, ok := m.listeners[key]; ok {
		return ml, nil
	}

	listener, err := correctnet.Listen("tcp", key)
	if err != nil {
		return nil, err
	}

	ml := newMuxListener(listener, func() {
		m.lock.Lock()
		defer m.lock.Unlock()
		delete(m.listeners, key)
	})
	m.listeners[key] = ml
	return ml, nil
}

func (m *muxManager) canonicalizeAddrPort(address string) (string, error) {
	taddr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return "", err
	}
	return taddr.String(), nil
}

func (m *muxManager) listen(address string, bind func(*muxListener) (net.Listener, error)) (net.Listener, error) {
	for {
		ml, err := m.GetOrCreate(address)
		if err != nil {
			return nil, err
		}
		listener, err := bind(ml)
		if err != net.ErrClosed {
			return listener, err
		}
		// The last protocol closed between lookup and registration. Wait
		// outside both locks until its socket and manager key are released.
		<-ml.released
		if ml.failed {
			return nil, err
		}
	}
}

func ListenHTTP(address string) (net.Listener, error) {
	return globalMuxManager.listen(address, (*muxListener).ListenHTTP)
}

func ListenSOCKS(address string) (net.Listener, error) {
	return globalMuxManager.listen(address, (*muxListener).ListenSOCKS)
}
