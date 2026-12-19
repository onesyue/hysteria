package server

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

type noopAuthenticator struct{}

func (noopAuthenticator) Authenticate(_ net.Addr, _ string, _ uint64) (bool, string) {
	return false, ""
}

func TestConfigInitialPacketSizeBounds(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()

	base := func(size uint16) Config {
		return Config{
			TLSConfig: TLSConfig{
				Certificates: []tls.Certificate{{}},
			},
			Conn:          conn,
			Authenticator: noopAuthenticator{},
			QUICConfig: QUICConfig{
				InitialPacketSize: size,
			},
		}
	}

	cfgZero := base(0)
	require.NoError(t, cfgZero.fill())
	require.Equal(t, uint16(0), cfgZero.QUICConfig.InitialPacketSize)

	for _, size := range []uint16{1200, 1350, 1452} {
		cfg := base(size)
		require.NoError(t, cfg.fill())
		require.Equal(t, size, cfg.QUICConfig.InitialPacketSize)
	}

	cfgLow := base(1199)
	require.Error(t, cfgLow.fill())

	cfgHigh := base(1453)
	require.Error(t, cfgHigh.fill())
}

func TestMasqHandlerRejectsConnect(t *testing.T) {
	called := false
	h := &h3sHandler{
		config: &Config{
			MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}),
		},
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "https://example.com", nil)
	h.masqHandler(rec, req)
	require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	require.False(t, called)

	recGet := httptest.NewRecorder()
	reqGet := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	h.masqHandler(recGet, reqGet)
	require.Equal(t, http.StatusOK, recGet.Code)
	require.True(t, called)
}
