package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTPAuthenticator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req httpAuthRequest
		if r.Method != http.MethodPost || r.URL.Path != "/auth" || r.Header.Get("Content-Type") != "application/json" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.Addr != "client" || req.Auth != "sample" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Tx {
		case 12345:
			_, _ = io.WriteString(w, `{"ok":true,"id":"accepted"}`)
		case math.MaxUint64:
			_, _ = io.WriteString(w, `{"ok":true,"id":"maximum"}`)
		default:
			_, _ = io.WriteString(w, `{"ok":false,"id":""}`)
		}
	}))
	defer srv.Close()

	a := NewHTTPAuthenticator(srv.URL+"/auth", false)
	defer a.Client.CloseIdleConnections()
	addr := &net.UnixAddr{Name: "client"}
	ok, id := a.Authenticate(addr, "sample", 123)
	require.False(t, ok)
	require.Empty(t, id)
	ok, id = a.Authenticate(addr, "sample", 12345)
	require.True(t, ok)
	require.True(t, id == "accepted")
	// The server passes the peer's unsigned rate to the authenticator
	// before limiting it to the local Brutal send rate.
	ok, id = a.Authenticate(addr, "sample", math.MaxUint64)
	require.True(t, ok)
	require.Equal(t, "maximum", id)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	return f(r)
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error {
	b.closed = true
	return nil
}

func TestHTTPAuthResponse(t *testing.T) {
	const valid = `{"ok":true}`
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		limit     int64
		accepted  bool
		oversized bool
	}{
		{"exact", 200, valid, int64(len(valid)), true, false},
		{"overflow", 200, valid + " ", int64(len(valid)), false, true},
		{"zero", 200, valid, 0, false, true},
		{"negative", 200, valid, -1, false, true},
		{"truncated", 200, "{", 10, false, false},
		{"second value", 200, valid + "{}", 100, false, false},
		{"status", 503, valid, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body *trackedBody
			a := NewHTTPAuthenticator("https://auth.test", false)
			a.Client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				body = &trackedBody{Reader: strings.NewReader(tc.body)}
				return &http.Response{StatusCode: tc.status, Body: body, ContentLength: -1}, nil
			})
			ok, id := a.WithResponseLimit(tc.limit).Authenticate(&net.UnixAddr{}, "", 0)
			require.True(t, body.closed)
			require.Equal(t, tc.accepted, ok)
			require.Empty(t, id)
			if tc.oversized {
				ok, _ = a.Authenticate(&net.UnixAddr{}, "", 0)
				require.True(t, ok)
			}
		})
	}
}

func TestHTTPAuthFailures(t *testing.T) {
	a := NewHTTPAuthenticator("https://auth.test", false)
	addr := &net.UnixAddr{}
	for _, err := range []error{context.DeadlineExceeded, context.Canceled, errors.New("unavailable")} {
		a.Client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, err
		})
		ok, id := a.Authenticate(addr, "", 0)
		require.False(t, ok)
		require.Empty(t, id)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.Client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel()
		require.ErrorIs(t, r.Context().Err(), context.Canceled)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})
	ok, _ := a.AuthenticateContext(ctx, addr, "", 0)
	require.False(t, ok)
	ok, _ = a.AuthenticateContext(ctx, addr, "", 0)
	require.False(t, ok)
}

func TestAuthConcurrentCalls(t *testing.T) {
	a := &PasswordAuthenticator{}
	b := NewUserPassAuthenticator(nil)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			a.Authenticate(nil, "", 0)
			b.Authenticate(nil, "", 0)
			b.Authenticate(nil, ":", 0)
		})
	}
	wg.Wait()
}
