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
