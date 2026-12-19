package auth

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTPAuthenticator(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var req httpAuthRequest
		if r.Method != http.MethodPost || r.URL.Path != "/auth" || r.Header.Get("Content-Type") != "application/json" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.Addr != "client" || req.Auth != "sample" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Tx {
		case 1:
			_, _ = io.WriteString(w, `{"ok":true,"id":"accepted"}`)
		case 2:
			_, _ = io.WriteString(w, `{"ok":true}{}`)
		case 3:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			_, _ = io.WriteString(w, `{"ok":false,"id":""}`)
		}
	}))
	defer srv.Close()

	a := NewHTTPAuthenticator(srv.URL+"/auth", false)
	defer a.Client.CloseIdleConnections()
	addr := &net.UnixAddr{Name: "client"}
	ok, id := a.Authenticate(addr, "sample", 1)
	require.True(t, ok)
	require.Equal(t, "accepted", id)
	for _, tx := range []uint64{0, 2, 3} {
		ok, id = a.Authenticate(addr, "sample", tx)
		require.False(t, ok)
		require.Empty(t, id)
	}
	for _, input := range []string{"", "bad\x00value", "bad\xff", "bad\r\n"} {
		ok, id = a.Authenticate(addr, input, 1)
		require.False(t, ok)
		require.Empty(t, id)
	}
	ok, id = a.Authenticate(nil, "sample", 1)
	require.False(t, ok)
	require.Empty(t, id)
	require.Equal(t, int32(4), requests.Load(), "malformed requests reached the backend")
}
