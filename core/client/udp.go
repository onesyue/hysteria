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
	ID uint32
	// Detach on close. Keeping a closed handle must not retain the transport,
	// other sessions, queued packets or a partially reassembled datagram.
	session atomic.Pointer[udpSession]
}

type udpSession struct {
	manager   *udpSessionManager
	receiveCh chan *protocol.UDPMessage
	defragger frag.Defragger
	sendBuf   []byte
	sendMsg   protocol.UDPMessage
	sendFunc  func([]byte, *protocol.UDPMessage) error

	sendMu sync.Mutex // sendBuf, sendMsg and all fragments of a packet
	recvMu sync.Mutex // Keep dequeue and reassembly in the same order.
}

func (u *udpConn) Receive() ([]byte, string, error) {
	s := u.session.Load()
	if s == nil {
		return nil, "", io.EOF
	}
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	for {
		msg := <-s.receiveCh
		if msg == nil || u.session.Load() == nil {
			return nil, "", io.EOF
		}
		dfMsg := s.defragger.Feed(msg)
		if dfMsg == nil {
			// Incomplete message, wait for more
			continue
		}
		return dfMsg.Data, dfMsg.Addr, nil
	}
}

func (u *udpConn) Send(data []byte, addr string) error {
	// Close never waits for transport I/O. Check again after waiting for
	// another sender, and between fragments of a single packet.
	s := u.session.Load()
	if s == nil {
		return coreErrs.ClosedError{}
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if u.session.Load() == nil {
		return coreErrs.ClosedError{}
	}
	// Try no frag first
	msg := &s.sendMsg
	// Do not retain the caller's backing array between sends.
	defer func() { *msg = protocol.UDPMessage{} }()
	*msg = protocol.UDPMessage{
		SessionID: u.ID,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      addr,
		Data:      data,
	}
	err := s.sendFunc(s.sendBuf, msg)
	var errTooLarge *quic.DatagramTooLargeError
	if errors.As(err, &errTooLarge) {
		// Message too large, try fragmentation
		msg.PacketID = uint16(rand.IntN(0xFFFF)) + 1
		fMsgs := frag.FragUDPMessage(msg, int(errTooLarge.MaxDatagramPayloadSize))
		for _, fMsg := range fMsgs {
			if u.session.Load() == nil {
				return coreErrs.ClosedError{}
			}
			err := s.sendFunc(s.sendBuf, &fMsg)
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
	if s := u.session.Load(); s != nil {
		m := s.manager
		m.mutex.Lock()
		m.close(u, CloseSession)
		m.mutex.Unlock()
	}
	return nil
}

type udpSessionManager struct {
	io udpIO

	mutex  sync.RWMutex
	m      map[uint32]*udpConn
	nextID uint32

	closed bool
	closes UDPCloseCounts
}

func newUDPSessionManager(io udpIO) *udpSessionManager {
	m := &udpSessionManager{
		io:     io,
		m:      make(map[uint32]*udpConn),
		nextID: 1,
	}
	go m.run()
	return m
}

func (m *udpSessionManager) run() error {
	defer m.shutdown(CloseTransport)
	for {
		msg, err := m.io.ReceiveMessage()
		if err != nil {
			return err
		}
		m.feed(msg)
	}
}

func (m *udpSessionManager) shutdown(reason CloseReason) UDPCloseCounts {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	for _, conn := range m.m {
		m.close(conn, reason)
	}
	m.closed = true
	return m.closes
}

func (m *udpSessionManager) feed(msg *protocol.UDPMessage) {
	if !frag.ValidMessage(msg) {
		return
	}
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	conn, ok := m.m[msg.SessionID]
	if !ok {
		// Ignore message from unknown session
		return
	}

	select {
	case conn.session.Load().receiveCh <- msg:
		// OK
	default:
		// Channel full, drop the message
	}
}

// NewUDP creates a new UDP session.
func (m *udpSessionManager) NewUDP() (HyUDPConn, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.closed {
		return nil, coreErrs.ClosedError{}
	}

	// The 32-bit counter can wrap while an older session is still live.
	for m.m[m.nextID] != nil {
		m.nextID++
	}
	id := m.nextID
	m.nextID++

	conn := &udpConn{ID: id}
	conn.session.Store(&udpSession{
		manager:   m,
		receiveCh: make(chan *protocol.UDPMessage, udpMessageChanSize),
		sendBuf:   make([]byte, protocol.MaxUDPSize),
		sendFunc:  m.io.SendMessage,
	})
	m.m[id] = conn

	return conn, nil
}

// Caller holds mutex exclusively, so feed cannot race the channel close.
func (m *udpSessionManager) close(conn *udpConn, reason CloseReason) {
	s := conn.session.Swap(nil)
	if s == nil {
		return
	}
	close(s.receiveCh)
	delete(m.m, conn.ID)
	switch reason {
	case CloseSession:
		m.closes.Session++
	case CloseClient:
		m.closes.Client++
	case CloseTransport:
		m.closes.Transport++
	}
}

func (m *udpSessionManager) Count() int {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return len(m.m)
}
