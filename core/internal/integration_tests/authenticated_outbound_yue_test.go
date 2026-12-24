package integration_tests

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/internal/integration_tests/mocks"
	"github.com/apernet/hysteria/core/v2/server"
)

// recordingOutbound records which entry point each TCP request used.
type recordingOutbound struct {
	mu     sync.Mutex
	plain  []string
	authed [][2]string
}

func (o *recordingOutbound) dial() (net.Conn, error) {
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(b, b); _ = b.Close() }()
	return a, nil
}

func (o *recordingOutbound) TCP(_ *server.RequestInfo, reqAddr string) (net.Conn, error) {
	o.mu.Lock()
	o.plain = append(o.plain, reqAddr)
	o.mu.Unlock()
	return o.dial()
}

func (o *recordingOutbound) UDP(*server.RequestInfo, string) (server.UDPConn, error) {
	return nil, errors.New("no udp")
}
func (o *recordingOutbound) CheckUDP(*server.RequestInfo, string) error { return nil }

type authedRecordingOutbound struct{ *recordingOutbound }

func (o authedRecordingOutbound) TCPAuthenticated(authID, reqAddr string) (net.Conn, error) {
	o.mu.Lock()
	o.authed = append(o.authed, [2]string{authID, reqAddr})
	o.mu.Unlock()
	return o.dial()
}

func runAuthenticatedOutbound(t *testing.T, ob server.Outbound) {
	t.Helper()
	udpConn, udpAddr, err := serverConn()
	assert.NoError(t, err)
	auth := mocks.NewMockAuthenticator(t)
	auth.EXPECT().Authenticate(mock.Anything, mock.Anything, mock.Anything).Return(true, "user-42")
	s, err := server.NewServer(&server.Config{
		TLSConfig:     serverTLSConfig(),
		Conn:          udpConn,
		Outbound:      ob,
		Authenticator: auth,
	})
	assert.NoError(t, err)
	defer s.Close()
	go s.Serve()

	c, _, err := client.NewClient(&client.Config{
		ServerAddr: udpAddr,
		TLSConfig:  client.TLSConfig{InsecureSkipVerify: true},
	})
	assert.NoError(t, err)
	defer c.Close()
	conn, err := c.TCP("example.test:443")
	assert.NoError(t, err)
	_, err = conn.Write([]byte("ping"))
	assert.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	assert.NoError(t, err)
	assert.Equal(t, "ping", string(buf))
	_ = conn.Close()
}

// TestAuthenticatedOutboundReceivesAuthID: an Outbound with the optional
// extension gets the authenticated ID with every TCP request, and the plain
// entry point is not used.
func TestAuthenticatedOutboundReceivesAuthID(t *testing.T) {
	rec := &recordingOutbound{}
	runAuthenticatedOutbound(t, authedRecordingOutbound{rec})
	rec.mu.Lock()
	defer rec.mu.Unlock()
	assert.Equal(t, [][2]string{{"user-42", "example.test:443"}}, rec.authed)
	assert.Empty(t, rec.plain)
}

// TestPlainOutboundUnchanged: an Outbound without the extension keeps the
// upstream TCP(reqAddr) call.
func TestPlainOutboundUnchanged(t *testing.T) {
	rec := &recordingOutbound{}
	runAuthenticatedOutbound(t, rec)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	assert.Equal(t, []string{"example.test:443"}, rec.plain)
	assert.Empty(t, rec.authed)
}

type blockingContextAuthedOutbound struct {
	*recordingOutbound
	dialEntered chan struct{}
	ctxDone     chan error
}

func (o *blockingContextAuthedOutbound) TCPAuthenticated(string, string) (net.Conn, error) {
	return nil, errors.New("unexpected non-context TCPAuthenticated call")
}

func (o *blockingContextAuthedOutbound) TCPAuthenticatedContext(ctx context.Context, authID, reqAddr string) (net.Conn, error) {
	o.mu.Lock()
	o.authed = append(o.authed, [2]string{authID, reqAddr})
	o.mu.Unlock()
	close(o.dialEntered)
	<-ctx.Done()
	o.ctxDone <- ctx.Err()
	return nil, ctx.Err()
}

func TestContextAuthenticatedOutboundCancelsOnClientClose(t *testing.T) {
	udpConn, udpAddr, err := serverConn()
	require.NoError(t, err)
	auth := mocks.NewMockAuthenticator(t)
	auth.EXPECT().Authenticate(mock.Anything, mock.Anything, mock.Anything).Return(true, "user-ctx-77")

	ob := &blockingContextAuthedOutbound{
		recordingOutbound: &recordingOutbound{},
		dialEntered:       make(chan struct{}),
		ctxDone:           make(chan error, 1),
	}
	s, err := server.NewServer(&server.Config{
		TLSConfig:     serverTLSConfig(),
		Conn:          udpConn,
		Outbound:      ob,
		Authenticator: auth,
	})
	require.NoError(t, err)
	defer s.Close()
	go s.Serve()

	c, _, err := client.NewClient(&client.Config{
		ServerAddr: udpAddr,
		TLSConfig:  client.TLSConfig{InsecureSkipVerify: true},
	})
	require.NoError(t, err)

	dialDone := make(chan error, 1)
	go func() {
		conn, dialErr := c.TCP("stuck.example.test:443")
		if conn != nil {
			_ = conn.Close()
		}
		dialDone <- dialErr
	}()

	select {
	case <-ob.dialEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TCPAuthenticatedContext")
	}

	require.NoError(t, c.Close())

	select {
	case ctxErr := <-ob.ctxDone:
		require.Error(t, ctxErr)
	case <-time.After(3 * time.Second):
		t.Fatal("outbound dial context was not canceled when client closed")
	}
	<-dialDone

	ob.mu.Lock()
	defer ob.mu.Unlock()
	require.Equal(t, [][2]string{{"user-ctx-77", "stuck.example.test:443"}}, ob.authed)
}
