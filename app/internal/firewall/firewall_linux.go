//go:build linux

package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

const firewallBackendEnv = "HYSTERIA_FIREWALL_BACKEND"

type osCommandRunner struct{}

func (osCommandRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (osCommandRunner) Run(name string, args ...string) error {
	err := exec.Command(name, args...).Run()
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

type closerFuncs struct {
	mu   sync.Mutex
	fns  []func() error
	err  error
	once sync.Once
}

func (c *closerFuncs) add(fn func() error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fns = append(c.fns, fn)
}

func (c *closerFuncs) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		var errs []error
		for i := len(c.fns) - 1; i >= 0; i-- {
			errs = append(errs, c.fns[i]())
		}
		c.err = errors.Join(errs...)
		c.fns = nil
	})
	return c.err
}

func (c *closerFuncs) rollback(cause error) error {
	if err := c.Close(); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func SetupUDPPortRedirect(listenAddr *net.UDPAddr, ports eUtils.PortUnion) (*closerFuncs, error) {
	cleanup, err := setupUDPPortRedirectWithRunner(osCommandRunner{}, listenAddr, ports)
	if err != nil {
		return nil, err
	}
	return cleanup, nil
}

func setupUDPPortRedirectWithRunner(r commandRunner, listenAddr *net.UDPAddr, ports eUtils.PortUnion) (*closerFuncs, error) {
	if len(ports) == 0 || (len(ports) == 1 && ports[0].Start == ports[0].End) {
		return nil, nil
	}
	if CheckUDPPortRedirect(listenAddr, ports) != OK {
		return nil, errors.New("端口重定向配置无效")
	}
	redirects := redirectPortUnion(ports)
	switch strings.ToLower(os.Getenv(firewallBackendEnv)) {
	case "nftables", "nft":
		return setupNFTablesRedirect(r, listenAddr, ports, redirects)
	case "iptables", "ipt":
		return setupIPTablesRedirect(r, listenAddr, ports, redirects)
	default:
		// Auto-detect: prefer nftables, fall back to iptables.
		if _, err := r.LookPath("nft"); err == nil {
			return setupNFTablesRedirect(r, listenAddr, ports, redirects)
		}
		return setupIPTablesRedirect(r, listenAddr, ports, redirects)
	}
}

func setupNFTablesRedirect(r commandRunner, listenAddr *net.UDPAddr, ports, redirects eUtils.PortUnion) (*closerFuncs, error) {
	families := nftFamiliesForAddr(listenAddr)
	cleanup := &closerFuncs{}
	nft := func(args ...string) error {
		return r.Run("nft", args...)
	}
	for _, family := range families {
		hash := shortHash("nft|" + family + "|" + hashInput(listenAddr, ports))
		tableName := "hysteria_" + hash
		if err := nft("add", "table", family, tableName); err != nil {
			return nil, cleanup.rollback(err)
		}
		cleanup.add(func() error { return nft("delete", "table", family, tableName) })
		for _, chainArgs := range [][]string{
			{"add", "chain", family, tableName, "prerouting", "{", "type", "nat", "hook", "prerouting", "priority", "-100;", "policy", "accept;", "}"},
			{"add", "chain", family, tableName, "output", "{", "type", "nat", "hook", "output", "priority", "-100;", "policy", "accept;", "}"},
		} {
			if err := nft(chainArgs...); err != nil {
				return nil, cleanup.rollback(err)
			}
		}
		for _, chain := range []string{"prerouting", "output"} {
			for _, portRange := range redirects {
				args := []string{"add", "rule", family, tableName, chain}
				if match := nftDestinationMatch(family, listenAddr); match != nil {
					args = append(args, match...)
				}
				if family == "ip6" && listenAddr.IP != nil && !listenAddr.IP.IsUnspecified() {
					args = append(args, "udp", "dport", nftPortExpr(portRange), "dnat", "to",
						fmt.Sprintf("[%s]:%d", listenAddr.IP.String(), ports[0].Start))
				} else {
					args = append(args, "udp", "dport", nftPortExpr(portRange), "redirect", "to",
						fmt.Sprintf(":%d", ports[0].Start))
				}
				if err := nft(args...); err != nil {
					return nil, cleanup.rollback(err)
				}
			}
		}
	}
	return cleanup, nil
}

func setupIPTablesRedirect(r commandRunner, listenAddr *net.UDPAddr, ports, redirects eUtils.PortUnion) (*closerFuncs, error) {
	bins, err := iptablesBinariesForAddr(r, listenAddr)
	if err != nil {
		return nil, err
	}
	cleanup := &closerFuncs{}
	for _, bin := range bins {
		ipt := func(args ...string) error {
			return r.Run(bin, append([]string{"-w"}, args...)...)
		}
		hash := shortHash(bin + "|" + hashInput(listenAddr, ports))
		chainName := "HYSTERIA-PR-" + hash
		if err := ipt("-t", "nat", "-N", chainName); err != nil {
			return nil, cleanup.rollback(err)
		}
		cleanup.add(func() error {
			return errors.Join(ipt("-t", "nat", "-F", chainName), ipt("-t", "nat", "-X", chainName))
		})
		var targetArgs []string
		if bin == "ip6tables" && listenAddr.IP != nil && !listenAddr.IP.IsUnspecified() {
			targetArgs = []string{
				"-t", "nat", "-A", chainName, "-p", "udp", "-j", "DNAT",
				"--to-destination", fmt.Sprintf("[%s]:%d", listenAddr.IP.String(), ports[0].Start),
			}
		} else {
			targetArgs = []string{
				"-t", "nat", "-A", chainName, "-p", "udp", "-j", "REDIRECT",
				"--to-ports", fmt.Sprintf("%d", ports[0].Start),
			}
		}
		if err := ipt(targetArgs...); err != nil {
			return nil, cleanup.rollback(err)
		}
		for _, baseChain := range []string{"PREROUTING", "OUTPUT"} {
			for _, portRange := range redirects {
				args := []string{"-t", "nat", "-A", baseChain}
				if match := iptablesDestinationMatch(listenAddr); match != nil {
					args = append(args, match...)
				}
				args = append(args, "-p", "udp", "--dport", iptablesPortExpr(portRange), "-j", chainName)
				if err := ipt(args...); err != nil {
					return nil, cleanup.rollback(err)
				}
				deleteArgs := append([]string{"-t", "nat", "-D", baseChain}, args[4:]...)
				cleanup.add(func() error { return ipt(deleteArgs...) })
			}
		}
	}
	return cleanup, nil
}

func nftFamiliesForAddr(addr *net.UDPAddr) []string {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		return []string{"ip", "ip6"}
	}
	if addr.IP.To4() != nil {
		return []string{"ip"}
	}
	return []string{"ip6"}
}

func nftDestinationMatch(family string, addr *net.UDPAddr) []string {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		// A wildcard bind listens on this host's addresses, not every destination.
		// In particular, OUTPUT must not redirect connections to remote servers.
		return []string{"fib", "daddr", "type", "local"}
	}
	if family == "ip6" {
		return []string{"ip6", "daddr", addr.IP.String()}
	}
	return []string{"ip", "daddr", addr.IP.String()}
}

func nftPortExpr(portRange eUtils.PortRange) string {
	if portRange.Start == portRange.End {
		return fmt.Sprintf("%d", portRange.Start)
	}
	return fmt.Sprintf("%d-%d", portRange.Start, portRange.End)
}

func iptablesBinariesForAddr(r commandRunner, addr *net.UDPAddr) ([]string, error) {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		if _, err := r.LookPath("iptables"); err != nil {
			return nil, err
		}
		if _, err := r.LookPath("ip6tables"); err != nil {
			return nil, err
		}
		return []string{"iptables", "ip6tables"}, nil
	}
	if addr.IP.To4() != nil {
		if _, err := r.LookPath("iptables"); err != nil {
			return nil, err
		}
		return []string{"iptables"}, nil
	}
	if _, err := r.LookPath("ip6tables"); err != nil {
		return nil, err
	}
	return []string{"ip6tables"}, nil
}

func iptablesDestinationMatch(addr *net.UDPAddr) []string {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		return []string{"-m", "addrtype", "--dst-type", "LOCAL"}
	}
	return []string{"-d", addr.IP.String()}
}

func iptablesPortExpr(portRange eUtils.PortRange) string {
	if portRange.Start == portRange.End {
		return fmt.Sprintf("%d", portRange.Start)
	}
	return fmt.Sprintf("%d:%d", portRange.Start, portRange.End)
}

func shortHash(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])[:8]
}
