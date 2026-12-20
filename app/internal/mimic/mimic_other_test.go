//go:build !linux

package mimic

import (
	"net"
	"strings"
	"testing"
)

func TestStartUnsupported(t *testing.T) {
	addrs := []*net.UDPAddr{{IP: net.ParseIP("192.0.2.1"), Port: 443}}
	inst, err := Start(Config{Enabled: true}, RoleClient, addrs, nil, nil)
	if inst != nil || err == nil || !strings.Contains(err.Error(), "only supported on Linux") {
		t.Fatalf("enabled Start returned (%v, %v), want nil and a Linux-only error", inst, err)
	}
}
