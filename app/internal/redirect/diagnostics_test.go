package redirect

import (
	"encoding/json"
	"net"
	"runtime"
	"testing"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/stretchr/testify/require"
)

// Any client call would panic. Diagnostics must not use or serialize it.
type inertClient struct {
	client.Client
	Token string
}

func TestTCPRedirectDiagnostics(t *testing.T) {
	r := &TCPRedirect{HyClient: &inertClient{Token: "private-token"}}
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Zone: "private-zone"}
	s := r.Diagnostics(addr, "192.0.2.0/24")
	require.NoError(t, s.Err())
	require.Equal(t, runtime.GOOS == "linux" || runtime.GOOS == "android", s.Supported)
	require.True(t, s.Ephemeral)
	require.Equal(t, "redirect", s.Mode)
	require.Equal(t, "tcp", s.Network)
	for _, cidr := range []string{"192.0.2.0/24", "private-prefix"} {
		data, err := json.Marshal(r.Diagnostics(addr, cidr))
		require.NoError(t, err)
		require.NotContains(t, string(data), "private")
		require.NotContains(t, string(data), "192.0.2")
	}
}

func TestTCPRedirectInvalidConfiguration(t *testing.T) {
	r := &TCPRedirect{HyClient: &inertClient{}}
	for _, tc := range []struct {
		name string
		r    *TCPRedirect
		addr *net.TCPAddr
	}{
		{"nil receiver", nil, &net.TCPAddr{}},
		{"missing client", &TCPRedirect{}, &net.TCPAddr{}},
		{"typed nil client", &TCPRedirect{HyClient: (*inertClient)(nil)}, &net.TCPAddr{}},
		{"nil address", r, nil},
		{"invalid port", r, &net.TCPAddr{Port: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.r.Diagnostics(tc.addr, "")
			require.Error(t, s.Err())
			err := tc.r.ListenAndServe(tc.addr)
			require.Error(t, err)
			if s.Supported {
				require.EqualError(t, err, s.Problem)
			}
		})
	}
}
