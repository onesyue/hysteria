package firewall

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
	"github.com/stretchr/testify/require"
)

func TestDiagnoseBackendWithoutRunningCommands(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	marker := filepath.Join(dir, "executed")
	t.Setenv("MARKER", marker)
	install := func(bin string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, bin), []byte("#!/bin/sh\n: > \"$MARKER\"\n"), 0o700))
	}
	ports := eUtils.PortUnion{{Start: 443, End: 444}}
	check := func(ip net.IP, backend string, available bool) {
		t.Helper()
		s := DiagnoseUDPPortRedirect(&net.UDPAddr{IP: ip, Port: 443}, ports, "")
		require.NoError(t, s.Err())
		require.True(t, s.Supported)
		require.Equal(t, backend, s.Backend)
		require.Equal(t, available, s.ToolsAvailable)
		data, err := json.Marshal(s)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private")
		require.NotContains(t, string(data), dir)
	}
	t.Setenv(firewallBackendEnv, "private-value")
	install("iptables")
	check(net.IPv4(192, 0, 2, 1), "iptables", true)
	check(nil, "iptables", false)
	t.Setenv(firewallBackendEnv, "NFT")
	check(nil, "nftables", false)
	install("nft")
	t.Setenv(firewallBackendEnv, "")
	check(nil, "nftables", true)
	t.Setenv(firewallBackendEnv, "ipt")
	check(net.IPv6loopback, "iptables", false)
	install("ip6tables")
	check(net.IPv6unspecified, "iptables", true)
	require.NoFileExists(t, marker)
}

func TestInvalidRedirectDoesNotInstallRules(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"nft": true}}
	ports := eUtils.PortUnion{{Start: 443, End: 445}}
	cleanup, err := setupUDPPortRedirectWithRunner(runner, nil, ports)
	require.Error(t, err)
	require.Nil(t, cleanup)
	ports[0].End = 1
	cleanup, err = setupUDPPortRedirectWithRunner(runner, &net.UDPAddr{Port: 443}, ports)
	require.Error(t, err)
	require.Nil(t, cleanup)
	require.Empty(t, runner.cmds)
}

func TestNoRulesCloseThroughInterface(t *testing.T) {
	addr := &net.UDPAddr{Port: 65535}
	for _, ports := range []eUtils.PortUnion{nil, {{Start: 65535, End: 65535}}} {
		var cleanup io.Closer
		var err error
		cleanup, err = SetupUDPPortRedirect(addr, ports)
		require.NoError(t, err)
		require.NoError(t, cleanup.Close())
		require.NoError(t, cleanup.Close())
	}
}

func TestRedirectCleanupOnce(t *testing.T) {
	t.Setenv(firewallBackendEnv, "iptables")
	runner := &fakeRunner{paths: map[string]bool{"iptables": true}}
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, eUtils.PortUnion{{Start: 443, End: 445}})
	require.NoError(t, err)
	before := len(runner.cmds)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if err := cleanup.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.NoError(t, cleanup.Close())
	deletes := runner.cmds[before:]
	require.Len(t, deletes, 4)
	require.Contains(t, deletes[0], "OUTPUT")
	require.Contains(t, deletes[1], "PREROUTING")
	require.Contains(t, deletes[2], "-F")
	require.Contains(t, deletes[3], "-X")
}
