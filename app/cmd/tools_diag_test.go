package cmd

import (
	"bytes"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apernet/hysteria/app/v2/internal/utils"
)

func TestToolsDiagShareStructure(t *testing.T) {
	for _, tc := range []struct {
		name, uri string
		valid     bool
	}{
		{"default port", "hysteria2://test.invalid", true},
		{"short scheme", "hy2://test.invalid:443/?sni=other.invalid#label", true},
		{"port hopping", "hysteria2://test.invalid:1,443-445,65535/", true},
		{"ipv6", "hy2://" + net.JoinHostPort(net.IPv6loopback.String(), "443"), true},
		{"wrong scheme", "https://test.invalid", false},
		{"opaque", "hy2:test.invalid", false},
		{"empty host", "hy2://:443", false},
		{"bad bracket", "hy2://[test.invalid]:443", false},
		{"empty port", "hy2://test.invalid:", false},
		{"zero", "hy2://test.invalid:0", false},
		{"reverse", "hy2://test.invalid:3-2", false},
		{"overflow", "hy2://test.invalid:1-65536", false},
		{"empty item", "hy2://test.invalid:1,,2", false},
		{"missing bound", "hy2://test.invalid:1-", false},
		{"path", "hy2://test.invalid/extra", false},
		{"query escape", "hy2://test.invalid/?sni=%zz", false},
		{"unescaped space", "hy2://test.invalid/?sni=test invalid", false},
		{"bad escape", "hy2://test.invalid/%", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := DiagnoseTools(ToolsDiagInput{ShareURI: tc.uri})
			if got.ShareStructureOK != tc.valid {
				t.Errorf("unexpected structure result: %t", got.ShareStructureOK)
			}
		})
	}
}

func TestToolsDiagCertMetadata(t *testing.T) {
	now := time.Unix(1000, 0)
	start, end := now.Add(-time.Hour), now.Add(time.Hour)
	for _, tc := range []struct {
		name  string
		at    time.Time
		edit  func(*x509.Certificate)
		valid bool
	}{
		{"valid from", start, nil, true},
		{"valid through", end, nil, true},
		{"future", start.Add(-time.Nanosecond), nil, false},
		{"expired", end.Add(time.Nanosecond), nil, false},
		{"missing clock", time.Time{}, nil, false},
		{"zero window", now, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now, now }, false},
		{"missing serial", now, func(c *x509.Certificate) { c.SerialNumber = nil }, false},
		{"zero serial", now, func(c *x509.Certificate) { c.SerialNumber = big.NewInt(0) }, false},
		{"missing names", now, func(c *x509.Certificate) { c.DNSNames = nil }, false},
		{"empty name", now, func(c *x509.Certificate) { c.DNSNames = []string{" "} }, false},
		{"bad address", now, func(c *x509.Certificate) { c.IPAddresses = []net.IP{nil} }, false},
		{"address only", now, func(c *x509.Certificate) {
			c.DNSNames = nil
			c.IPAddresses = []net.IP{net.IPv6loopback}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{
				SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: end,
				DNSNames: []string{"test.invalid"},
			}
			if tc.edit != nil {
				tc.edit(cert)
			}
			got := DiagnoseTools(ToolsDiagInput{Cert: cert, Now: tc.at})
			if got.CertMetadataOK != tc.valid {
				t.Errorf("unexpected metadata result: %t", got.CertMetadataOK)
			}
		})
	}
}

func TestToolsDiagThresholds(t *testing.T) {
	if DiagnoseTools(ToolsDiagInput{}) != (ToolsDiagResult{}) {
		t.Fatal("missing input must not pass")
	}
	for _, tc := range []struct {
		name                string
		ping                time.Duration
		speed               uint64
		wantPing, wantSpeed ThresholdStatus
	}{
		{"equal", time.Second, 100, ThresholdMet, ThresholdMet},
		{"fast", 0, ^uint64(0), ThresholdMet, ThresholdMet},
		{"slow", time.Second + 1, 99, ThresholdMissed, ThresholdMissed},
		{"zero throughput", time.Second - 1, 0, ThresholdMet, ThresholdMissed},
		{"bad timing", -1, 101, ThresholdInvalid, ThresholdMet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := DiagnoseTools(ToolsDiagInput{Ping: tc.ping, MaxPing: time.Second, SpeedBPS: tc.speed, MinSpeedBPS: 100})
			if got.Ping != tc.wantPing || got.Speed != tc.wantSpeed {
				t.Errorf("unexpected classifications: %d, %d", got.Ping, got.Speed)
			}
		})
	}
}

func TestPingAddress(t *testing.T) {
	for _, tc := range []struct {
		name, addr string
		valid      bool
	}{
		{"name", "test.invalid:443", true},
		{"bracketed", net.JoinHostPort(net.IPv6loopback.String(), "65535"), true},
		{"zone", net.JoinHostPort(net.IPv6loopback.String()+"%test", "443"), true},
		{"zone control", net.JoinHostPort(net.IPv6loopback.String()+"%bad\nzone", "443"), false},
		{"empty host", ":443", false},
		{"empty port", "test.invalid:", false},
		{"no port", "test.invalid", false},
		{"zero", "test.invalid:0", false},
		{"overflow", "test.invalid:65536", false},
		{"negative", "test.invalid:-1", false},
		{"whitespace", "test invalid:443", false},
		{"control", "test\ninvalid:443", false},
		{"path", "test.invalid/path:443", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validPingAddress(tc.addr) != tc.valid {
				t.Error("unexpected address validation result")
			}
		})
	}
}

func TestSpeedtestParameters(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		sizeBased               bool
		size                    uint32
		duration                time.Duration
		skipDown, skipUp, valid bool
	}{
		{"both directions", false, 0, time.Second, false, false, true},
		{"no direction", false, 0, time.Second, true, true, false},
		{"size ignores duration", true, 1, 0, false, true, true},
		{"max size", true, ^uint32(0), -1, true, false, true},
		{"explicit zero size", true, 0, time.Second, false, false, false},
		{"zero duration", false, 0, 0, false, false, false},
		{"negative duration", false, 0, -1, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSpeedtest(tc.sizeBased, tc.size, tc.duration, tc.skipDown, tc.skipUp)
			if (err == nil) != tc.valid {
				t.Error("unexpected parameter validation result")
			}
		})
	}
}

func TestSpeedtestFormat(t *testing.T) {
	for _, tc := range []struct {
		name     string
		bytes    uint64
		elapsed  time.Duration
		useBytes bool
		want     string
	}{
		{"empty interval", 0, 0, false, "无法计算"},
		{"zero interval", 1, 0, true, "无法计算"},
		{"negative interval", 1, -1, false, "无法计算"},
		{"no traffic", 0, time.Second, true, "0.00 B/s"},
		{"bits", 250, time.Second, false, "2.00 Kbps"},
		{"bytes", 250, time.Second, true, "250.00 B/s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatSpeed(tc.bytes, tc.elapsed, tc.useBytes); got != tc.want {
				t.Errorf("unexpected display: %s", got)
			}
		})
	}
}

type incompleteWriter struct{ err error }

func (w incompleteWriter) Write(p []byte) (int, error) {
	return len(p) - 1, w.err
}

func TestShareWrite(t *testing.T) {
	const uri = "hy2://test.invalid"
	var out bytes.Buffer
	if err := writeShareText(&out, uri); err != nil || out.String() != uri+"\n" {
		t.Fatal("unexpected text output")
	}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"short write", nil},
		{"writer error", errors.New(uri)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := writeShareText(incompleteWriter{tc.err}, uri)
			if err == nil || strings.Contains(err.Error(), uri) {
				t.Error("expected an error without the input")
			}
		})
	}
}

func TestUpdateResponse(t *testing.T) {
	const link = "https://test.invalid/download"
	for _, tc := range []struct {
		name, version, link string
		valid               bool
	}{
		{"valid", "v1", link, true},
		{"explicit port", "v1", "https://test.invalid:443/", true},
		{"missing version", "", link, false},
		{"blank", " ", link, false},
		{"control", "v1\nv2", link, false},
		{"missing link", "v1", "", false},
		{"relative", "v1", "/file", false},
		{"missing host", "v1", "https://:443/", false},
		{"userinfo", "v1", "https://@test.invalid/", false},
		{"other scheme", "v1", "file://test.invalid/", false},
		{"port overflow", "v1", "https://test.invalid:65536/", false},
		{"malformed", "v1", "https://test.invalid/%", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &utils.UpdateResponse{HasUpdate: true, LatestVersion: tc.version, URL: tc.link, Urgent: true}
			got, err := checkedUpdate(resp, nil)
			if tc.valid {
				if err != nil || got != resp {
					t.Fatal("valid response was not preserved")
				}
			} else if err == nil || got != nil || strings.Contains(err.Error(), "test.invalid") {
				t.Error("expected a sanitized error only")
			}
		})
	}
	none := &utils.UpdateResponse{}
	if got, err := checkedUpdate(none, nil); err != nil || got != none {
		t.Error("no-update response requires no metadata")
	}
	if got, err := checkedUpdate(nil, nil); err == nil || got != nil {
		t.Error("missing response accepted")
	}
	if got, err := checkedUpdate(none, errors.New(link)); err == nil || got != nil || strings.Contains(err.Error(), link) {
		t.Error("expected a sanitized transport error")
	}
}

func TestUpdateLogURL(t *testing.T) {
	const base = "https://test.invalid/download"
	const full = base + "?example=value#section"
	resp := &utils.UpdateResponse{HasUpdate: true, LatestVersion: "v1", URL: full, Urgent: true}
	got, err := checkedUpdate(resp, nil)
	if err != nil || got.URL != base || !got.Urgent || resp.URL != full {
		t.Fatal("expected only the logged URL to omit query and fragment")
	}
}

func TestCertMalformedHosts(t *testing.T) {
	if _, err := parseCertHosts("*.test.invalid,localhost"); err != nil {
		t.Fatal("valid DNS names rejected")
	}
	for _, tc := range []struct{ name, host string }{
		{"bracketed name", "[test.invalid]"},
		{"space", "test invalid"},
		{"path", "test.invalid/path"},
		{"port", "test.invalid:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCertHosts(tc.host); err == nil || strings.Contains(err.Error(), tc.host) {
				t.Error("expected a sanitized error")
			}
		})
	}
}

func TestCertIncompleteOutput(t *testing.T) {
	if err := printCertResult(incompleteWriter{}, &certResult{}); err == nil {
		t.Fatal("short output reported as success")
	}
}

func TestCertOutputAliases(t *testing.T) {
	for _, name := range []string{"hardlink", "symlink", "relative", "new relative"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cert, key := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
			if name != "new relative" {
				if err := os.WriteFile(cert, []byte("original"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "hardlink":
				if err := os.Link(cert, key); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(cert, key); err != nil {
					t.Fatal(err)
				}
			default:
				key = dir + "/./cert"
			}
			opts := certOptions{CertFile: cert, KeyFile: key, Overwrite: true}
			if err := writeCertPair(opts, []byte("first"), []byte("second")); err == nil {
				t.Fatal("aliased outputs accepted")
			}
			if name == "new relative" {
				if _, err := os.Lstat(cert); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("created file left behind")
				}
				return
			}
			assertCertUnchanged(t, cert)
		})
	}
}

func assertCertUnchanged(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original" {
		t.Fatal("original content lost")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("original permissions changed")
	}
}

func TestCertSecondOutputFailure(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert")
	opts := certOptions{CertFile: cert, KeyFile: filepath.Join(dir, "missing", "key")}
	if err := writeCertPair(opts, []byte("first"), []byte("second")); err == nil {
		t.Fatal("missing parent directory accepted")
	}
	if _, err := os.Lstat(cert); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("first output left behind")
	}
	if err := os.WriteFile(cert, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.Overwrite = true
	opts.KeyFile = dir
	if err := writeCertPair(opts, []byte("first"), []byte("second")); err == nil {
		t.Fatal("directory accepted")
	}
	assertCertUnchanged(t, cert)
}

func TestCertOverwritePair(t *testing.T) {
	dir := t.TempDir()
	opts := certOptions{CertFile: filepath.Join(dir, "cert"), KeyFile: filepath.Join(dir, "key"), Overwrite: true}
	for _, path := range []string{opts.CertFile, opts.KeyFile} {
		if err := os.WriteFile(path, []byte("original"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeCertPair(opts, []byte("first"), []byte("second")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path, want string
		mode             os.FileMode
	}{
		{"certificate", opts.CertFile, "first", 0o644},
		{"key", opts.KeyFile, "second", 0o600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(tc.path)
			if err != nil || string(data) != tc.want {
				t.Fatal("output was not replaced completely")
			}
			if info, err := os.Stat(tc.path); err != nil || info.Mode().Perm() != tc.mode {
				t.Fatal("incorrect permissions")
			}
		})
	}
}
