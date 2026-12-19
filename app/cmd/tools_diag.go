package cmd

import (
	"crypto/x509"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/apernet/hysteria/app/v2/internal/url"
)

// ToolsDiagInput supplies synthetic samples and caller-defined thresholds.
// SpeedBPS and MinSpeedBPS are measured in bits per second.
type ToolsDiagInput struct {
	ShareURI    string
	Cert        *x509.Certificate
	Now         time.Time
	Ping        time.Duration
	MaxPing     time.Duration
	SpeedBPS    uint64
	MinSpeedBPS uint64
}

type ThresholdStatus uint8

const (
	ThresholdInvalid ThresholdStatus = iota
	ThresholdMet
	ThresholdMissed
)

type ToolsDiagResult struct {
	ShareStructureOK bool
	CertMetadataOK   bool
	Ping             ThresholdStatus
	Speed            ThresholdStatus
}

// DiagnoseTools runs only on explicit invocation. It performs no I/O, retains
// no input values and checks neither certificate trust nor server reachability.
func DiagnoseTools(in ToolsDiagInput) ToolsDiagResult {
	out := ToolsDiagResult{
		ShareStructureOK: validShareURI(in.ShareURI),
		CertMetadataOK:   validCertMetadata(in.Cert, in.Now),
	}
	if in.Ping >= 0 && in.MaxPing > 0 {
		out.Ping = classifyThreshold(in.Ping <= in.MaxPing)
	}
	if in.MinSpeedBPS > 0 {
		out.Speed = classifyThreshold(in.SpeedBPS >= in.MinSpeedBPS)
	}
	return out
}

func classifyThreshold(met bool) ThresholdStatus {
	if met {
		return ThresholdMet
	}
	return ThresholdMissed
}

func validShareURI(raw string) bool {
	if strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsFunc(raw, unicode.IsControl) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "hysteria2" && u.Scheme != "hy2") ||
		(u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") ||
		!validEndpointHost(u.Hostname(), strings.HasPrefix(u.Host, "[")) {
		return false
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return false
	}
	// The share format allows a default port, a single port or a hopping list.
	if u.Port() == "" {
		return true
	}
	for item := range strings.SplitSeq(u.Port(), ",") {
		first, last, ranged := strings.Cut(item, "-")
		start, err := strconv.ParseUint(first, 10, 16)
		if err != nil || start == 0 {
			return false
		}
		if ranged {
			end, err := strconv.ParseUint(last, 10, 16)
			if err != nil || end < start {
				return false
			}
		}
	}
	return true
}

func validEndpointHost(host string, bracketed bool) bool {
	if host == "" || strings.ContainsFunc(host, unicode.IsSpace) || strings.ContainsFunc(host, unicode.IsControl) ||
		strings.ContainsAny(host, "[]/\\@?#") {
		return false
	}
	if bracketed {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is6()
	}
	return !strings.Contains(host, ":")
}

func validCertMetadata(cert *x509.Certificate, now time.Time) bool {
	if cert == nil || now.IsZero() || cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 ||
		cert.NotBefore.IsZero() || !cert.NotBefore.Before(cert.NotAfter) ||
		now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false
	}
	for _, name := range cert.DNSNames {
		if !validEndpointHost(name, false) {
			return false
		}
	}
	for _, ip := range cert.IPAddresses {
		if ip.To16() == nil {
			return false
		}
	}
	return len(cert.DNSNames)+len(cert.IPAddresses) > 0
}
