package firewall

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

type commandRunner interface {
	LookPath(file string) (string, error)
	Run(name string, args ...string) error
}

var errInvalidRedirect = errors.New("端口重定向配置无效")

// RedirectDiagnostics opts callers into aggregate counts for redirect setup.
// Use its SetupUDPPortRedirect method in place of the package function.
// The zero value is ready for use. A nil receiver disables recording.
type RedirectDiagnostics struct {
	noOp, rejected, validated, applied, failed atomic.Uint64
}

// RedirectSnapshot counts requests, not individual backend commands.
type RedirectSnapshot struct {
	NoOp, Rejected, Validated, Applied, Failed uint64
}

// Snapshot reads each count independently without retaining rule data.
func (d *RedirectDiagnostics) Snapshot() RedirectSnapshot {
	if d == nil {
		return RedirectSnapshot{}
	}
	return RedirectSnapshot{
		NoOp: d.noOp.Load(), Rejected: d.rejected.Load(), Validated: d.validated.Load(),
		Applied: d.applied.Load(), Failed: d.failed.Load(),
	}
}

// SetupUDPPortRedirect validates before touching a backend. Empty and
// single-port unions require no rules, as in the Linux setup path.
func (d *RedirectDiagnostics) SetupUDPPortRedirect(addr *net.UDPAddr, ports eUtils.PortUnion) (io.Closer, error) {
	return setupWithDiagnostics(d, addr, ports, SetupUDPPortRedirect)
}

// The Linux backend returns a concrete closer. Convert it to io.Closer
// only after successful setup to avoid returning a typed nil on error.
func setupWithDiagnostics[T io.Closer](d *RedirectDiagnostics, addr *net.UDPAddr, ports eUtils.PortUnion,
	apply func(*net.UDPAddr, eUtils.PortUnion) (T, error),
) (io.Closer, error) {
	if len(ports) == 0 || (len(ports) == 1 && ports[0].Start == ports[0].End) {
		if d != nil {
			d.noOp.Add(1)
		}
		return nil, nil
	}
	if CheckUDPPortRedirect(addr, ports) != OK {
		if d != nil {
			d.rejected.Add(1)
		}
		return nil, errInvalidRedirect
	}
	if d != nil {
		d.validated.Add(1)
	}
	cleanup, err := apply(addr, ports)
	if err != nil {
		if d != nil {
			d.failed.Add(1)
		}
		return nil, err
	}
	if d != nil {
		d.applied.Add(1)
	}
	return cleanup, nil
}

func redirectPortUnion(ports eUtils.PortUnion) eUtils.PortUnion {
	if len(ports) == 0 {
		return nil
	}
	for i, p := range ports {
		if p.Start == 0 || p.Start > p.End || (i > 0 && p.Start <= ports[i-1].End) {
			return nil
		}
	}
	if ports[0].Start == ports[0].End {
		return append(eUtils.PortUnion(nil), ports[1:]...)
	}
	redirects := append(eUtils.PortUnion(nil), ports...)
	redirects[0].Start++
	return redirects
}

func hashInput(addr *net.UDPAddr, ports eUtils.PortUnion) string {
	return fmt.Sprintf("%s|%d|%s", addr.IP.String(), addr.Port, formatPortUnion(ports))
}

func formatPortUnion(ports eUtils.PortUnion) string {
	var parts []string
	for _, portRange := range ports {
		if portRange.Start == portRange.End {
			parts = append(parts, fmt.Sprintf("%d", portRange.Start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", portRange.Start, portRange.End))
		}
	}
	return strings.Join(parts, ",")
}
