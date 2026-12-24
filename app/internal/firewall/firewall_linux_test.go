//go:build linux

package firewall

import (
	"errors"
	"net"
	"strings"
	"sync"
	"testing"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
	"github.com/stretchr/testify/require"
)

type fakeRunner struct {
	paths map[string]bool
	cmds  [][]string
	fail  int
	errs  map[int]error
}

func (r *fakeRunner) LookPath(file string) (string, error) {
	if r.paths[file] {
		return "/usr/sbin/" + file, nil
	}
	return "", errors.New("not found")
}

func (r *fakeRunner) Run(name string, args ...string) error {
	r.cmds = append(r.cmds, append([]string{name}, args...))
	if r.fail > 0 && len(r.cmds) == r.fail {
		return errors.New("boom")
	}
	return r.errs[len(r.cmds)]
}

func TestSetupUDPPortRedirectWithRunnerNFTables(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"nft": true}}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	require.Contains(t, runner.cmds[0], "add")
	require.Contains(t, runner.cmds[0], "table")
	require.Contains(t, runner.cmds[3], "udp")
	require.Contains(t, runner.cmds[3], "dport")
	require.Contains(t, runner.cmds[3], "20001-20002")
	require.Contains(t, runner.cmds[3], ":20000")

	require.NoError(t, cleanup.Close())
	require.Contains(t, runner.cmds[len(runner.cmds)-1], "delete")
}

func TestSetupUDPPortRedirectWithRunnerIPTablesFallback(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"iptables": true}}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20000}, {Start: 20002, End: 20003}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	require.Equal(t, "iptables", runner.cmds[0][0])
	require.Contains(t, runner.cmds[0], "-N")
	require.Contains(t, runner.cmds[1], "REDIRECT")
	require.Contains(t, runner.cmds[2], "PREROUTING")
	require.Contains(t, runner.cmds[2], "20002:20003")

	require.NoError(t, cleanup.Close())
	foundDelete := false
	for _, cmd := range runner.cmds {
		for _, arg := range cmd {
			if arg == "-D" {
				foundDelete = true
				break
			}
		}
	}
	require.True(t, foundDelete)
}

func TestSetupUDPPortRedirectWithRunnerNFTablesIPv6Specific(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"nft": true}}
	addr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	for _, cmd := range runner.cmds {
		hasUDP := false
		for _, arg := range cmd {
			if arg == "udp" {
				hasUDP = true
				break
			}
		}
		if !hasUDP {
			continue
		}
		hasDnat := false
		hasRedirect := false
		for _, arg := range cmd {
			if arg == "dnat" {
				hasDnat = true
			}
			if arg == "redirect" {
				hasRedirect = true
			}
		}
		require.True(t, hasDnat, "IPv6 specific address rule should use dnat: %v", cmd)
		require.False(t, hasRedirect, "IPv6 specific address rule must not use redirect: %v", cmd)
		require.Contains(t, cmd, "[2001:db8::1]:20000")
	}

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerNFTablesIPv6Unspecified(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"nft": true}}
	addr := &net.UDPAddr{IP: net.IPv6unspecified, Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	for _, cmd := range runner.cmds {
		hasDnat := false
		for _, arg := range cmd {
			if arg == "dnat" {
				hasDnat = true
				break
			}
		}
		require.False(t, hasDnat, "IPv6 unspecified address rule must not use dnat: %v", cmd)
	}

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerIPTablesIPv6Specific(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"ip6tables": true}}
	addr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	foundTarget := false
	for _, cmd := range runner.cmds {
		hasDNAT := false
		hasREDIRECT := false
		for _, arg := range cmd {
			if arg == "DNAT" {
				hasDNAT = true
			}
			if arg == "REDIRECT" {
				hasREDIRECT = true
			}
		}
		require.False(t, hasREDIRECT, "IPv6 specific address rule must not use REDIRECT: %v", cmd)
		if hasDNAT {
			foundTarget = true
			require.Contains(t, cmd, "[2001:db8::1]:20000")
		}
	}
	require.True(t, foundTarget, "expected a DNAT rule for specific IPv6 bind")

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerIPTablesIPv6Unspecified(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"iptables": true, "ip6tables": true}}
	addr := &net.UDPAddr{IP: net.IPv6unspecified, Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	for _, cmd := range runner.cmds {
		for _, arg := range cmd {
			require.NotEqual(t, "DNAT", arg, "unspecified address rule must not use DNAT: %v", cmd)
		}
	}

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerIPTablesIPv4Specific(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"iptables": true}}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	foundRedirect := false
	for _, cmd := range runner.cmds {
		for _, arg := range cmd {
			require.NotEqual(t, "DNAT", arg, "IPv4 rule must keep REDIRECT, not DNAT: %v", cmd)
			if arg == "REDIRECT" {
				foundRedirect = true
			}
		}
	}
	require.True(t, foundRedirect, "expected REDIRECT rule for IPv4 bind")

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerRollback(t *testing.T) {
	runner := &fakeRunner{
		paths: map[string]bool{"iptables": true},
		fail:  3,
	}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{Start: 20000, End: 20001}}

	_, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.Error(t, err)
	require.Contains(t, runner.cmds[len(runner.cmds)-1], "-X")
}

func TestUDPPortRedirectConcurrentClose(t *testing.T) {
	t.Setenv(firewallBackendEnv, "nftables")
	runner := &fakeRunner{}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 65534}
	ports := eUtils.PortUnion{{Start: 65534, End: 65535}}
	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	require.NotEmpty(t, runner.cmds)
	require.Len(t, runner.cmds[0], 5)
	before := len(runner.cmds)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := cleanup.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
	wg.Wait()
	require.Len(t, runner.cmds[before:], 1)
	require.Equal(t, []string{"nft", "delete", "table", "ip", runner.cmds[0][4]}, runner.cmds[before])
}

// Wildcard listeners must only capture traffic addressed to this host, including
// locally generated traffic. Explicit binds must retain their address filter.
func TestUDPPortRedirectDestinationScope(t *testing.T) {
	for _, backend := range []string{"nftables", "iptables"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(firewallBackendEnv, backend)
			for _, tc := range []struct {
				name string
				ip   net.IP
			}{
				{"implicit", nil},
				{"wildcard4", net.IPv4zero},
				{"wildcard6", net.IPv6unspecified},
				{"specific4", net.ParseIP("192.0.2.1")},
				{"specific6", net.ParseIP("2001:db8::1")},
			} {
				t.Run(tc.name, func(t *testing.T) {
					runner := &fakeRunner{paths: map[string]bool{"nft": true, "iptables": true, "ip6tables": true}}
					cleanup, err := setupUDPPortRedirectWithRunner(runner,
						&net.UDPAddr{IP: tc.ip, Port: 443}, eUtils.PortUnion{{Start: 443, End: 443}, {Start: 20000, End: 60000}})
					require.NoError(t, err)
					wildcard := tc.ip == nil || tc.ip.IsUnspecified()
					rules := 0
					var addedIPTablesRules []string
					for _, cmd := range runner.cmds {
						line := strings.Join(cmd, " ")
						if !strings.Contains(line, "dport") {
							continue
						}
						rules++
						if backend == "nftables" {
							if wildcard {
								require.Contains(t, line, "fib daddr type local udp dport")
							} else {
								require.Contains(t, line, "daddr "+tc.ip.String()+" udp dport")
								require.NotContains(t, line, "fib")
							}
						} else {
							if wildcard {
								require.Contains(t, line, "-m addrtype --dst-type LOCAL -p udp")
							} else {
								require.Contains(t, line, "-d "+tc.ip.String()+" -p udp")
								require.NotContains(t, line, "addrtype")
							}
							addedIPTablesRules = append(addedIPTablesRules, line)
						}
					}
					if wildcard {
						require.Equal(t, 4, rules, "both hooks and both IP families")
					} else {
						require.Equal(t, 2, rules, "both hooks for the bound IP family")
					}
					n := len(runner.cmds)
					require.NoError(t, cleanup.Close())
					var deleted []string
					for _, cmd := range runner.cmds[n:] {
						deleted = append(deleted, strings.Join(cmd, " "))
					}
					for _, added := range addedIPTablesRules {
						require.Contains(t, deleted, strings.Replace(added, " -A ", " -D ", 1))
					}
				})
			}
		})
	}
}

func TestRejectRedirectBeforeBackend(t *testing.T) {
	// A nil runner makes even a backend lookup observable.
	for _, tc := range []struct {
		name  string
		addr  *net.UDPAddr
		ports eUtils.PortUnion
		noOp  bool
	}{
		{"nil listener", nil, eUtils.PortUnion{{Start: 1, End: 2}}, false},
		{"reversed", &net.UDPAddr{Port: 65535}, eUtils.PortUnion{{Start: 65535, End: 1}}, false},
		{"empty", nil, nil, true},
		{"single", nil, eUtils.PortUnion{{Start: 1, End: 1}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := setupUDPPortRedirectWithRunner(nil, tc.addr, tc.ports)
			if c != nil || (err == nil) != tc.noOp {
				t.Fatal("unexpected redirect result")
			}
		})
	}
}

func TestRedirectRollbackErrors(t *testing.T) {
	setup, cleanup := errors.New("setup"), errors.New("cleanup")
	for _, tc := range []struct {
		name         string
		failAt, last int
	}{
		{"nft", 2, 3}, // add chain fails, delete table
		{"ipt", 4, 7}, // output fails, remove prerouting, flush, delete
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(firewallBackendEnv, tc.name)
			r := &fakeRunner{
				paths: map[string]bool{"iptables": true, "ip6tables": true},
				errs:  map[int]error{tc.failAt: setup, tc.failAt + 1: cleanup},
			}
			_, err := setupUDPPortRedirectWithRunner(r, &net.UDPAddr{Port: 1}, eUtils.PortUnion{{Start: 1, End: 2}})
			if !errors.Is(err, setup) || !errors.Is(err, cleanup) || len(r.cmds) != tc.last {
				t.Fatal("lost installation or rollback failure, or incomplete rollback")
			}
		})
	}
}

func TestRedirectConcurrentClose(t *testing.T) {
	failure := errors.New("flush")
	r := &fakeRunner{paths: map[string]bool{"iptables": true, "ip6tables": true}, errs: map[int]error{11: failure}}
	ports := eUtils.PortUnion{{Start: 1, End: 2}}
	c, err := setupIPTablesRedirect(r, &net.UDPAddr{Port: 1}, ports, redirectPortUnion(ports))
	require.NoError(t, err)
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- c.Close() }()
	}
	for range 2 {
		if !errors.Is(<-results, failure) {
			t.Fatal("close lost cleanup failure")
		}
	}
	if len(r.cmds) != 16 || r.cmds[15][4] != "-X" {
		t.Fatal("cleanup did not run exactly once to completion")
	}
}
