package client

import (
	"errors"
	io2 "io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestUDPSessionManager(t *testing.T) {
	io := newMockUDPIO(t)
	receiveCh := make(chan *protocol.UDPMessage, 4)
	io.EXPECT().ReceiveMessage().RunAndReturn(func() (*protocol.UDPMessage, error) {
		m := <-receiveCh
		if m == nil {
			return nil, errors.New("closed")
		}
		return m, nil
	})
	sm := newUDPSessionManager(io, nil)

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

	// Leak checks
	time.Sleep(1 * time.Second)
	assert.Zero(t, sm.Count(), "session count should be 0")
	goleak.VerifyNone(t)
}

func TestUDPFragmentLimits(t *testing.T) {
	const addr = "example:53"
	header := (&protocol.UDPMessage{Addr: addr}).HeaderSize()
	for _, tt := range []struct {
		name                   string
		limit, size, fragments int
	}{
		{"negative", -1, 1, 0},
		{"zero", 0, 1, 0},
		{"header only", header, 1, 0},
		{"last representable count", header + 1, 255, 255},
		{"count overflow", header + 1, 256, 0},
		{"remainder", header + 2, 5, 3},
		{"inconsistent transport limit", header + 1, 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tooLarge := &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(tt.limit)}
			var fragments, payload int
			u := &udpConn{SendFunc: func(_ []byte, msg *protocol.UDPMessage) error {
				if msg.PacketID == 0 {
					return tooLarge
				}
				require.LessOrEqual(t, msg.Size(), tt.limit)
				require.Equal(t, fragments, int(msg.FragID))
				require.Equal(t, tt.fragments, int(msg.FragCount))
				fragments++
				payload += len(msg.Data)
				return nil
			}}
			err := u.Send(make([]byte, tt.size), addr)
			require.Equal(t, tt.fragments, fragments)
			if fragments == 0 {
				require.ErrorIs(t, err, tooLarge)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.size, payload)
			}
		})
	}
}

func TestUDPInvalidLengths(t *testing.T) {
	u := &udpConn{SendFunc: func([]byte, *protocol.UDPMessage) error {
		t.Fatal("invalid packet reached the transport")
		return nil
	}}
	msg := &protocol.UDPMessage{Addr: "example:53", Data: []byte{1}}
	require.ErrorAs(t, (&udpIOImpl{}).SendMessage(make([]byte, msg.Size()-1), msg), &coreErrs.ProtocolError{})
	require.ErrorAs(t, u.Send(nil, "example:53"), &coreErrs.ProtocolError{})
	require.ErrorAs(t, u.Send([]byte{1}, ""), &coreErrs.ProtocolError{})
	require.ErrorAs(t, u.Send([]byte{1}, strings.Repeat("x", protocol.MaxAddressLength+1)), &coreErrs.ProtocolError{})
}

func TestUDPConcurrentIOAndShutdown(t *testing.T) {
	m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
	conn, err := m.NewUDP()
	require.NoError(t, err)
	u := conn.(*udpConn)
	u.SendFunc = func(b []byte, msg *protocol.UDPMessage) error {
		if msg.Serialize(b) < 0 {
			t.Error("short send buffer")
		}
		return nil
	}

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for range 8 {
				if err := u.Send([]byte{byte(i)}, "example:53"); err != nil {
					t.Error(err)
				}
			}
		})
		wg.Go(func() {
			data, _, err := u.Receive()
			assert.NoError(t, err)
			assert.Equal(t, []byte{1, 2}, data)
		})
	}
	for i := range 16 {
		for j := range 2 {
			m.feed(&protocol.UDPMessage{
				SessionID: u.ID, PacketID: uint16(i + 1),
				FragID: uint8(j), FragCount: 2, Data: []byte{byte(j + 1)},
			})
		}
	}
	wg.Wait()

	for range 16 {
		wg.Go(func() { _ = u.Close() })
		wg.Go(m.closeCleanup)
		wg.Go(func() { m.feed(&protocol.UDPMessage{SessionID: u.ID, FragCount: 1}) })
		wg.Go(func() { _ = u.Send([]byte{1}, "example:53") })
		wg.Go(func() { _, _ = m.NewUDP() })
	}
	wg.Wait()
	require.Zero(t, m.Count())
	require.ErrorAs(t, u.Send([]byte{1}, "example:53"), &coreErrs.ClosedError{})
	_, err = m.NewUDP()
	require.ErrorAs(t, err, &coreErrs.ClosedError{})
}
