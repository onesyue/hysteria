package sockopts

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSocketOptionsSummary(t *testing.T) {
	empty := (*SocketOptions)(nil).Summary()
	require.Equal(t, SocketOptionsSummary{
		BindInterface:       OptionSummary{Supported: bindInterfaceFunc != nil},
		FirewallMark:        OptionSummary{Supported: firewallMarkFunc != nil},
		FdControlUnixSocket: OptionSummary{Supported: fdControlUnixSocketFunc != nil},
	}, empty)

	device, path, mark := "private-device", "/private-token/control.sock", uint32(0)
	opts := SocketOptions{BindInterface: &device, FirewallMark: &mark, FdControlUnixSocket: &path}
	snapshot := opts.Summary()
	want := empty
	want.BindInterface.Configured = true
	want.FirewallMark.Configured = true
	want.FdControlUnixSocket.Configured = true
	require.Equal(t, want, snapshot)
	require.Equal(t, "private-device", device)
	require.Equal(t, "/private-token/control.sock", path)
	require.Zero(t, mark)

	mark = 123456789
	require.Equal(t, snapshot, opts.Summary())
	data, err := json.Marshal(opts.Summary())
	require.NoError(t, err)
	for _, value := range []string{device, path, "123456789"} {
		require.NotContains(t, string(data), value)
	}
	opts = SocketOptions{}
	require.Equal(t, empty, opts.Summary())
	require.Equal(t, want, snapshot)
}
