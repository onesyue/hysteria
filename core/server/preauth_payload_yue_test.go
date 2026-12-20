package server

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestMalformedAuthHeadersUseMasquerade(t *testing.T) {
	var d Diagnostics
	h := &h3sHandler{config: &Config{
		Diagnostics: &d,
		MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		}),
	}}
	for i, tc := range []struct {
		name string
		auth []string
		rate []string
	}{
		{"duplicate credentials", []string{"first", "second"}, nil},
		{"control byte", []string{"a\x00b"}, nil},
		{"newline", []string{"a\r\nb"}, nil},
		{"duplicate rate", nil, []string{"0", "1"}},
		{"empty rate", nil, []string{""}},
		{"negative", nil, []string{"-1"}},
		{"response keyword", nil, []string{"auto"}},
		{"overflow", nil, []string{"18446744073709551616"}},
		{"signed overflow", nil, []string{"9223372036854775808"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
			for _, v := range tc.auth {
				req.Header.Add(protocol.RequestHeaderAuth, v)
			}
			for _, v := range tc.rate {
				req.Header.Add(protocol.CommonHeaderCCRX, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, http.StatusTeapot, rec.Code)
			require.Empty(t, rec.Header())
			require.Equal(t, DiagnosticsSnapshotWithReasons{MalformedAuthRequests: uint64(i + 1)}, d.SnapshotWithReasons())
			require.Equal(t, authPending, h.authState.Load())
		})
	}
}

func TestPreAuthHeaderCompatibility(t *testing.T) {
	req, ok := parseAuthRequest(nil)
	require.True(t, ok)
	require.Zero(t, req)
	for _, want := range []protocol.AuthRequest{
		{}, {Auth: "user:pass,word", Rx: math.MaxInt64},
	} {
		h := make(http.Header)
		protocol.AuthRequestToHeader(h, want)
		got, valid := parseAuthRequest(h)
		require.True(t, valid)
		require.Equal(t, want, got)
	}
}
