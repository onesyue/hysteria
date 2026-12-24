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
	before := Snapshot()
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
	before.Accepted += 2
	before.Rejected++
	require.Equal(t, before, Snapshot())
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
		name   string
		status int
		body   string
		limit  int64
		want   Diagnostics
	}{
		{"exact", 200, valid, int64(len(valid)), Diagnostics{Accepted: 1}},
		{"overflow", 200, valid + " ", int64(len(valid)), Diagnostics{Oversized: 1}},
		{"zero", 200, valid, 0, Diagnostics{Oversized: 1}},
		{"negative", 200, valid, -1, Diagnostics{Oversized: 1}},
		{"truncated", 200, "{", 10, Diagnostics{InvalidJSON: 1}},
		{"second value", 200, valid + "{}", 100, Diagnostics{InvalidJSON: 1}},
		{"status", 503, valid, 0, Diagnostics{BadStatus: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body *trackedBody
			a := NewHTTPAuthenticator("https://auth.test", false)
			a.Client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				body = &trackedBody{Reader: strings.NewReader(tc.body)}
				return &http.Response{StatusCode: tc.status, Body: body, ContentLength: -1}, nil
			})
			want := Snapshot()
			ok, id := a.WithResponseLimit(tc.limit).Authenticate(&net.UnixAddr{}, "", 0)
			require.True(t, body.closed)
			require.Equal(t, tc.want.Accepted == 1, ok)
			require.Empty(t, id)
			want.Accepted += tc.want.Accepted
			want.Oversized += tc.want.Oversized
			want.InvalidJSON += tc.want.InvalidJSON
			want.BadStatus += tc.want.BadStatus
			require.Equal(t, want, Snapshot())
			if tc.want.Oversized != 0 {
				ok, _ = a.Authenticate(&net.UnixAddr{}, "", 0)
				require.True(t, ok)
			}
		})
	}
}

func TestHTTPAuthFailures(t *testing.T) {
	a := NewHTTPAuthenticator("https://auth.test", false)
	addr := &net.UnixAddr{}
	want := Snapshot()
	for _, err := range []error{context.DeadlineExceeded, context.Canceled, errors.New("unavailable")} {
		a.Client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, err
		})
		ok, id := a.Authenticate(addr, "", 0)
		require.False(t, ok)
		require.Empty(t, id)
	}
	want.Timeouts++
	want.Canceled++
	want.BackendErrors++
	require.Equal(t, want, Snapshot())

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
	want.Canceled += 2
	require.Equal(t, want, Snapshot())
}

func TestAuthConcurrentSnapshot(t *testing.T) {
	want := Snapshot()
	a := &PasswordAuthenticator{}
	b := NewUserPassAuthenticator(nil)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			a.Authenticate(nil, "", 0)
			b.Authenticate(nil, "", 0)
			b.Authenticate(nil, ":", 0)
			_ = Snapshot()
		})
	}
	wg.Wait()
	want.Accepted += 32
	want.Rejected += 64
	require.Equal(t, want, Snapshot())
}
