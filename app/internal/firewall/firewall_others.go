//go:build !linux

package firewall

import (
	"errors"
	"io"
	"net"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

var errRedirectUnsupported = errors.New("server port-range listening is only supported on Linux")

func SetupUDPPortRedirect(listenAddr *net.UDPAddr, ports eUtils.PortUnion) (io.Closer, error) {
	return nil, errRedirectUnsupported
}
