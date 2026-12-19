package client

import (
	"errors"
	"io"
	"math/rand/v2"
	"sync"
	"sync/atomic"

	"github.com/apernet/quic-go"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/frag"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

const (
	udpMessageChanSize = 1024
)

type udpIO interface {
	ReceiveMessage() (*protocol.UDPMessage, error)
	SendMessage([]byte, *protocol.UDPMessage) error
}

type udpConn struct {
	ID        uint32
	D         *frag.Defragger
	ReceiveCh chan *protocol.UDPMessage
	SendBuf   []byte
	SendMsg   protocol.UDPMessage
	SendFunc  func([]byte, *protocol.UDPMessage) error
	CloseFunc func()

	sendMu sync.Mutex // SendBuf and SendMsg, including all fragments of one packet
	recvMu sync.Mutex // ReceiveCh order and defragger state
	closed atomic.Bool
}

func (u *udpConn) Receive() ([]byte, string, error) {
	u.recvMu.Lock()
	defer u.recvMu.Unlock()
	for {
		msg := <-u.ReceiveCh
		if msg == nil {
			// Closed
			return nil, "", io.EOF
		}
		dfMsg := u.D.Feed(msg)
		if dfMsg == nil {
			// Incomplete message, wait for more
			continue
		}
		return dfMsg.Data, dfMsg.Addr, nil
	}
}

func (u *udpConn) Send(data []byte, addr string) error {
	u.sendMu.Lock()
	defer u.sendMu.Unlock()
	if u.closed.Load() {
		return coreErrs.ClosedError{}
	}
	if len(addr) == 0 || len(addr) > protocol.MaxAddressLength || len(data) == 0 {
		return coreErrs.ProtocolError{Message: "invalid UDP address or payload length"}
	}
	// Try no frag first
	msg := &u.SendMsg
	*msg = protocol.UDPMessage{
		SessionID: u.ID,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      addr,
		Data:      data,
	}
	err := u.SendFunc(u.SendBuf, msg)
	var errTooLarge *quic.DatagramTooLargeError
	if err != nil && errors.As(err, &errTooLarge) {
		// Message too large, try fragmentation
		limit := errTooLarge.MaxDatagramPayloadSize
		if limit <= int64(msg.HeaderSize()) || limit >= int64(msg.Size()) {
			return err
		}
		msg.PacketID = uint16(rand.IntN(0xFFFF)) + 1
		fMsgs := frag.FragUDPMessage(msg, int(limit))
		if len(fMsgs) == 0 {
			return err // More than 255 fragments.
		}
		for _, fMsg := range fMsgs {
			if u.closed.Load() {
				return coreErrs.ClosedError{}
			}
			err := u.SendFunc(u.SendBuf, &fMsg)
			if err != nil {
				return err
			}
		}
		return nil
	} else {
		return err
	}
}

func (u *udpConn) Close() error {
	u.CloseFunc()
	return nil
}

type udpSessionManager struct {
	io          udpIO
	diagnostics *Diagnostics

	mutex  sync.RWMutex
	m      map[uint32]*udpConn
	nextID uint32

	closed bool
}

func newUDPSessionManager(io udpIO, diagnostics *Diagnostics) *udpSessionManager {
	m := &udpSessionManager{
		io:          io,
		diagnostics: diagnostics,
		m:           make(map[uint32]*udpConn),
		nextID:      1,
	}
	go m.run()
	return m
}

func (m *udpSessionManager) run() error {
	defer m.closeCleanup()
	for {
		msg, err := m.io.ReceiveMessage()
		if err != nil {
			return err
		}
		m.feed(msg)
	}
}

func (m *udpSessionManager) closeCleanup() {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	for _, conn := range m.m {
		m.close(conn)
	}
	m.closed = true
}

func (m *udpSessionManager) feed(msg *protocol.UDPMessage) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	conn, ok := m.m[msg.SessionID]
	if !ok {
		if d := m.diagnostics; d != nil {
			d.udpUnknownSessionDrops.Add(1)
		}
		return
	}

	// Defragmentation may replace msg.Data as soon as ReceiveCh accepts it.
	size := len(msg.Data)
	select {
	case conn.ReceiveCh <- msg:
		if d := m.diagnostics; d != nil {
			d.udpReceivedDatagrams.Add(1)
			d.udpReceivedBytes.Add(uint64(size))
		}
	default:
		if d := m.diagnostics; d != nil {
			d.udpQueueDrops.Add(1)
		}
	}
}

// NewUDP creates a new UDP session.
func (m *udpSessionManager) NewUDP() (HyUDPConn, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.closed {
		return nil, coreErrs.ClosedError{}
	}

	id := m.nextID
	m.nextID++

	conn := &udpConn{
		ID:        id,
		D:         &frag.Defragger{},
		ReceiveCh: make(chan *protocol.UDPMessage, udpMessageChanSize),
		SendBuf:   make([]byte, protocol.MaxUDPSize),
		SendFunc:  m.io.SendMessage,
	}
	conn.CloseFunc = func() {
		m.mutex.Lock()
		defer m.mutex.Unlock()
		m.close(conn)
	}
	m.m[id] = conn
	if d := m.diagnostics; d != nil {
		d.udpSessionsOpened.Add(1)
		d.activeUDPSessions.Add(1)
	}

	return conn, nil
}

func (m *udpSessionManager) close(conn *udpConn) {
	if !conn.closed.Swap(true) {
		close(conn.ReceiveCh)
		delete(m.m, conn.ID)
		if d := m.diagnostics; d != nil {
			d.activeUDPSessions.Add(-1)
		}
	}
}

func (m *udpSessionManager) Count() int {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return len(m.m)
}
