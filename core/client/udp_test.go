package client

import (
	"context"
	"errors"
	io2 "io"
	"math"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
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
}

func TestUDPConcurrentIOAndCleanup(t *testing.T) {
	m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
	c, err := m.NewUDP()
	require.NoError(t, err)
	u := c.(*udpConn)
	u.SendFunc = func(buf []byte, msg *protocol.UDPMessage) error {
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
				SessionID: u.ID, PacketID: uint16(i + 1), FragID: uint8(j), FragCount: 2, Data: []byte{byte(j + 1)},
			})
		}
	}
	wg.Wait()
	for range 16 {
		wg.Go(func() { _ = c.Close() })
		wg.Go(m.closeCleanup)
		wg.Go(func() { m.feed(&protocol.UDPMessage{SessionID: u.ID, FragCount: 1, Data: []byte{1}}) })
		wg.Go(func() { _, _ = m.NewUDP() })
		wg.Go(func() { _ = c.Send([]byte{1}, "example:53") })
	}
	wg.Wait()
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
		u.SendFunc = func(_ []byte, msg *protocol.UDPMessage) error {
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
		close(release)
		require.ErrorAs(t, <-result, &coreErrs.ClosedError{})
		require.Equal(t, 1, fragments)
		require.Zero(t, m.Count())
	})
}

func TestUDPSessionIDWrap(t *testing.T) {
	m := &udpSessionManager{io: &udpIOImpl{}, m: make(map[uint32]*udpConn)}
	defer m.closeCleanup()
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

func TestClientConfigWindowBounds(t *testing.T) {
	const minWindow = 16384
	for _, tt := range []struct {
		name  string
		q     QUICConfig
		field string
	}{
		{"minimum", QUICConfig{InitialStreamReceiveWindow: minWindow, MaxStreamReceiveWindow: minWindow}, ""},
		{"maximum", QUICConfig{InitialConnectionReceiveWindow: quicvarint.Max, MaxConnectionReceiveWindow: quicvarint.Max}, ""},
		{"short stream", QUICConfig{InitialStreamReceiveWindow: minWindow - 1}, "InitialStreamReceiveWindow"},
		{"short connection", QUICConfig{MaxConnectionReceiveWindow: minWindow - 1}, "MaxConnectionReceiveWindow"},
		{"initial stream overflow", QUICConfig{InitialStreamReceiveWindow: quicvarint.Max + 1}, "InitialStreamReceiveWindow"},
		{"max stream overflow", QUICConfig{MaxStreamReceiveWindow: math.MaxUint64}, "MaxStreamReceiveWindow"},
		{"initial connection overflow", QUICConfig{InitialConnectionReceiveWindow: math.MaxUint64}, "InitialConnectionReceiveWindow"},
		{"max connection overflow", QUICConfig{MaxConnectionReceiveWindow: quicvarint.Max + 1}, "MaxConnectionReceiveWindow"},
		{"inverted stream", QUICConfig{InitialStreamReceiveWindow: minWindow + 1, MaxStreamReceiveWindow: minWindow}, "MaxStreamReceiveWindow"},
		{"inverted connection", QUICConfig{InitialConnectionReceiveWindow: minWindow + 1, MaxConnectionReceiveWindow: minWindow}, "MaxConnectionReceiveWindow"},
		{"only stream maximum", QUICConfig{MaxStreamReceiveWindow: minWindow}, ""},
		{"only connection initial", QUICConfig{InitialConnectionReceiveWindow: defaultConnReceiveWindow + 1}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{ServerAddr: &net.UDPAddr{Port: 443}, ConnFactory: unusedFactory{}, QUICConfig: tt.q}
			if tt.field != "" {
				_, _, err := NewClient(cfg)
				var invalid coreErrs.ConfigError
				require.ErrorAs(t, err, &invalid)
				require.Equal(t, "QUICConfig."+tt.field, invalid.Field)
				require.False(t, cfg.Snapshot().Valid)
			} else {
				got, err := cfg.validated()
				require.NoError(t, err)
				require.LessOrEqual(t, got.QUICConfig.InitialStreamReceiveWindow, got.QUICConfig.MaxStreamReceiveWindow)
				require.LessOrEqual(t, got.QUICConfig.InitialConnectionReceiveWindow, got.QUICConfig.MaxConnectionReceiveWindow)
			}
			require.Equal(t, tt.q, cfg.QUICConfig)
		})
	}
}

func TestClientConfigUDPPort(t *testing.T) {
	for _, port := range []int{-1, 0, 1, 65535, 65536} {
		cfg := &Config{ServerAddr: &net.UDPAddr{Port: port}}
		_, err := cfg.validated()
		if port < 0 || port > 65535 {
			var invalid coreErrs.ConfigError
			require.ErrorAs(t, err, &invalid, "port %d", port)
			require.Equal(t, "ServerAddr", invalid.Field)
		} else {
			require.NoError(t, err, "port %d", port)
		}
	}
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
