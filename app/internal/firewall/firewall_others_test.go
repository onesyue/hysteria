//go:build !linux

package firewall

import (
	"net"
	"testing"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
	"github.com/stretchr/testify/require"
)

func TestSetupUDPPortRedirectUnsupported(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}
	ports := eUtils.PortUnion{{Start: 443, End: 445}}
	cleanup, err := SetupUDPPortRedirect(addr, ports)
	require.Nil(t, cleanup)
	require.ErrorContains(t, err, "only supported on Linux")
	require.Equal(t, "443-445", formatPortUnion(ports))
}

func TestUnsupportedRedirectDiagnostics(t *testing.T) {
	var d RedirectDiagnostics
	addr := &net.UDPAddr{Port: 443}
	ports := eUtils.PortUnion{{Start: 443, End: 445}}
	cleanup, err := d.SetupUDPPortRedirect(addr, ports)
	require.Nil(t, cleanup)
	require.ErrorIs(t, err, errRedirectUnsupported)
	_, err = d.SetupUDPPortRedirect(addr, append(ports, ports[0]))
	require.ErrorIs(t, err, errInvalidRedirect)
	require.Equal(t, RedirectSnapshot{Validated: 1, Failed: 1, Rejected: 1}, d.Snapshot())
}
