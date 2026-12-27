package client

import (
	"errors"
	io2 "io"
	"math"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestUDPSessionManager(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	io := newMockUDPIO(t)
	receiveCh := make(chan *protocol.UDPMessage, 4)
	io.EXPECT().ReceiveMessage().RunAndReturn(func() (*protocol.UDPMessage, error) {
		m := <-receiveCh
		if m == nil {
			return nil, errors.New("closed")
		}
		return m, nil
	})
	sm := newUDPSessionManager(io)

	// Test UDP session IO
	udpConn1, err := sm.NewUDP()
	assert.NoError(t, err)
	udpConn2, err := sm.NewUDP()
	assert.NoError(t, err)

	msg1 := &protocol.UDPMessage{
		SessionID: 1,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      "random.site.com:9000",
		Data:      []byte("hello friend"),
	}
	io.EXPECT().SendMessage(mock.Anything, msg1).Return(nil).Once()
	err = udpConn1.Send(msg1.Data, msg1.Addr)
	assert.NoError(t, err)

	msg2 := &protocol.UDPMessage{
		SessionID: 2,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      "another.site.org:8000",
		Data:      []byte("mr robot"),
	}
	io.EXPECT().SendMessage(mock.Anything, msg2).Return(nil).Once()
	err = udpConn2.Send(msg2.Data, msg2.Addr)
	assert.NoError(t, err)

	respMsg1 := &protocol.UDPMessage{
		SessionID: 1,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      msg1.Addr,
		Data:      []byte("goodbye captain price"),
	}
	receiveCh <- respMsg1
	data, addr, err := udpConn1.Receive()
	assert.NoError(t, err)
	assert.Equal(t, data, respMsg1.Data)
	assert.Equal(t, addr, respMsg1.Addr)

	respMsg2 := &protocol.UDPMessage{
		SessionID: 2,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      msg2.Addr,
		Data:      []byte("white rose"),
	}
	receiveCh <- respMsg2
	data, addr, err = udpConn2.Receive()
	assert.NoError(t, err)
	assert.Equal(t, data, respMsg2.Data)
	assert.Equal(t, addr, respMsg2.Addr)

	respMsg3 := &protocol.UDPMessage{
		SessionID: 55, // Bogus session ID that doesn't exist
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		Addr:      "burgerking.com:27017",
		Data:      []byte("impossible whopper"),
	}
	receiveCh <- respMsg3
	// No test for this, just make sure it doesn't panic

	// Test close UDP connection unblocks Receive()
	errChan := make(chan error, 1)
	go func() {
		_, _, err := udpConn1.Receive()
		errChan <- err
	}()
	assert.NoError(t, udpConn1.Close())
	assert.Equal(t, <-errChan, io2.EOF)

	// Test close IO unblocks Receive() and blocks new UDP creation
	errChan = make(chan error, 1)
	go func() {
		_, _, err := udpConn2.Receive()
		errChan <- err
	}()
	close(receiveCh)
	assert.Equal(t, <-errChan, io2.EOF)
	_, err = sm.NewUDP()
	assert.Equal(t, err, coreErrs.ClosedError{})

	// NewUDP observed the closed manager under the cleanup lock.
	assert.Zero(t, sm.Count(), "session count should be 0")
	assert.Nil(t, udpConn1.(*udpConn).session.Load())
	assert.Nil(t, udpConn2.(*udpConn).session.Load())
}

func TestUDPConcurrentIOAndCleanup(t *testing.T) {
	m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
	c, err := m.NewUDP()
	require.NoError(t, err)
	u := c.(*udpConn)
	u.session.Load().sendFunc = func(buf []byte, msg *protocol.UDPMessage) error {
		if msg.Serialize(buf) < 0 {
			t.Error("short send buffer")
		}
		return nil
	}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			assert.NoError(t, c.Send([]byte{byte(i)}, "example:53"))
		})
		wg.Go(func() {
			data, _, err := c.Receive()
			assert.NoError(t, err)
			assert.Equal(t, []byte{1, 2}, data)
		})
		for j := range 2 {
			m.feed(&protocol.UDPMessage{
				SessionID: u.ID, PacketID: uint16(i + 1), FragID: uint8(j), FragCount: 2, Addr: "test", Data: []byte{byte(j + 1)},
			})
		}
	}
	wg.Wait()
	require.Zero(t, u.session.Load().sendMsg)
	for range 16 {
		wg.Go(func() { _ = c.Close() })
		wg.Go(func() { m.shutdown() })
		wg.Go(func() { m.feed(&protocol.UDPMessage{SessionID: u.ID, FragCount: 1, Addr: "test", Data: []byte{1}}) })
		wg.Go(func() { _, _ = m.NewUDP() })
		wg.Go(func() { _ = c.Send([]byte{1}, "example:53") })
	}
	wg.Wait()
	require.Nil(t, u.session.Load())
	require.Zero(t, m.Count())
	require.ErrorAs(t, c.Send([]byte{1}, "example:53"), &coreErrs.ClosedError{})
	_, _, err = c.Receive()
	require.ErrorIs(t, err, io2.EOF)
	_, err = m.NewUDP()
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
}

func TestUDPCloseDuringFragmentedSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
		c, err := m.NewUDP()
		require.NoError(t, err)
		u := c.(*udpConn)
		release := make(chan struct{})
		fragments := 0
		u.session.Load().sendFunc = func(_ []byte, msg *protocol.UDPMessage) error {
			if msg.PacketID == 0 {
				return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(msg.HeaderSize() + 1)}
			}
			fragments++
			<-release
			return nil
		}
		result := make(chan error, 1)
		go func() { result <- c.Send([]byte{1, 2}, "example:53") }()
		synctest.Wait()
		require.Equal(t, 1, fragments)
		require.NoError(t, c.Close())
		require.Nil(t, u.session.Load())
		close(release)
		require.ErrorAs(t, <-result, &coreErrs.ClosedError{})
		require.Equal(t, 1, fragments)
		require.Zero(t, m.Count())
	})
}

func TestUDPCloseReleasesQueuedPackets(t *testing.T) {
	m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
	c, err := m.NewUDP()
	require.NoError(t, err)
	u := c.(*udpConn)
	for range udpMessageChanSize {
		m.feed(&protocol.UDPMessage{SessionID: u.ID, FragCount: 1, Addr: "test", Data: []byte{1}})
	}
	require.NoError(t, c.Close())
	require.NoError(t, c.Close())
	require.Nil(t, u.session.Load())
	_, _, err = c.Receive()
	require.ErrorIs(t, err, io2.EOF)
	m.shutdown()
}

func TestUDPSessionIDWrap(t *testing.T) {
	m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
	defer m.shutdown()
	first, err := m.NewUDP()
	require.NoError(t, err)
	m.nextID = math.MaxUint32
	for range 2 {
		_, err = m.NewUDP()
		require.NoError(t, err)
	}
	require.Equal(t, 3, m.Count())
	require.NoError(t, first.Close())
	require.Equal(t, 2, m.Count())
}

func TestUDPInvalidFragmentsDoNotFillQueue(t *testing.T) {
	m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
	defer m.shutdown()
	c, err := m.NewUDP()
	require.NoError(t, err)
	u := c.(*udpConn)
	msg := &protocol.UDPMessage{SessionID: u.ID, Addr: "test", FragCount: 2, FragID: 2, Data: []byte{1}}
	for range udpMessageChanSize {
		m.feed(msg)
	}
	valid := &protocol.UDPMessage{SessionID: u.ID, Addr: "test", FragCount: 1, FragID: 2, Data: []byte{2}}
	m.feed(valid)
	queue := u.session.Load().receiveCh
	require.Len(t, queue, 1)
	require.Same(t, valid, <-queue)
}

func TestUpstreamFragmentIDs(t *testing.T) {
	seen := make(map[uint16]bool)
	var first uint16
	conn := &udpConn{ID: 1}
	conn.session.Store(&udpSession{
		lastPacketID: 0xFFFE, // include wraparound
		sendBuf:      make([]byte, protocol.MaxUDPSize),
		sendFunc: func(_ []byte, m *protocol.UDPMessage) error {
			if m.FragCount == 1 {
				return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 64}
			}
			if m.FragID == 0 {
				first = m.PacketID
				if first == 0 || seen[first] {
					t.Fatalf("invalid or reused fragment ID %d after %d packets", first, len(seen))
				}
				seen[first] = true
			} else if m.PacketID != first {
				t.Fatalf("fragments use IDs %d and %d", first, m.PacketID)
			}
			return nil
		},
	})
	payload := make([]byte, 64)
	for range 2048 {
		if err := conn.Send(payload, "192.0.2.1:53"); err != nil {
			t.Fatal(err)
		}
	}
	assert.Len(t, seen, 2048)
}
