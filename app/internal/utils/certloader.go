package utils

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// OutcomeCounts counts completed operations without retaining inputs or errors.
type OutcomeCounts struct {
	Success uint64
	Failure uint64
}

// DiagnosticSnapshot contains process-wide totals. Certificate loads include
// initialization and failed file checks. Cache hits do not count as reloads.
// Geo refreshes count downloads, even when a failure falls back to a local file.
type DiagnosticSnapshot struct {
	CertReloads     OutcomeCounts
	ECHKeyLoads     OutcomeCounts
	ECHConfigParses OutcomeCounts
	ECHGenerations  OutcomeCounts
	BPSRejections   uint64
	GeoRefreshes    OutcomeCounts
}

type outcomes struct {
	success atomic.Uint64
	failure atomic.Uint64
}

func (o *outcomes) record(err error) {
	if err != nil {
		o.failure.Add(1)
	} else {
		o.success.Add(1)
	}
}

func (o *outcomes) snapshot() OutcomeCounts {
	return OutcomeCounts{Success: o.success.Load(), Failure: o.failure.Load()}
}

type counters struct {
	certReloads     outcomes
	echKeyLoads     outcomes
	echConfigParses outcomes
	echGenerations  outcomes
	bpsRejections   atomic.Uint64
	geoRefreshes    outcomes
}

var diagnostics atomic.Pointer[counters]

// SetDiagnosticsEnabled enables aggregate counters. They are off by default.
// Disabling discards the current counters. Repeated enables preserve them.
func SetDiagnosticsEnabled(enabled bool) {
	if !enabled {
		diagnostics.Store(nil)
	} else if diagnostics.Load() == nil {
		diagnostics.CompareAndSwap(nil, new(counters))
	}
}

// Diagnostics samples each counter independently, returning zero when disabled.
func Diagnostics() DiagnosticSnapshot {
	d := diagnostics.Load()
	if d == nil {
		return DiagnosticSnapshot{}
	}
	return DiagnosticSnapshot{
		CertReloads:     d.certReloads.snapshot(),
		ECHKeyLoads:     d.echKeyLoads.snapshot(),
		ECHConfigParses: d.echConfigParses.snapshot(),
		ECHGenerations:  d.echGenerations.snapshot(),
		BPSRejections:   d.bpsRejections.Load(),
		GeoRefreshes:    d.geoRefreshes.snapshot(),
	}
}

type LocalCertificateLoader struct {
	CertFile string
	KeyFile  string
	SNIGuard SNIGuardFunc

	lock  sync.Mutex
	cache atomic.Pointer[localCertificateCache]
}

type SNIGuardFunc func(info *tls.ClientHelloInfo, cert *tls.Certificate) error

// Published cache entries are immutable.
type localCertificateCache struct {
	certificate *tls.Certificate
	files       certificateFiles
}

type certificateFiles struct {
	cert, key os.FileInfo
}

func (f certificateFiles) same(other certificateFiles) bool {
	// Atomic replacement can preserve both the file size and modification time.
	same := func(a, b os.FileInfo) bool {
		return a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size() && os.SameFile(a, b)
	}
	return same(f.cert, other.cert) && same(f.key, other.key)
}

func (l *LocalCertificateLoader) InitializeCache() error {
	l.lock.Lock()
	defer l.lock.Unlock()

	cache, err := l.makeCache()
	if err != nil {
		return err
	}

	l.cache.Store(cache)
	return nil
}

func (l *LocalCertificateLoader) GetCertificate(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := l.getCertificateWithCache()
	if err != nil {
		return nil, err
	}

	if l.SNIGuard == nil {
		return cert, nil
	}
	err = l.SNIGuard(info, cert)
	if err != nil {
		return nil, err
	}

	return cert, nil
}

// Do not let a PathError echo a PEM pasted into a filename option.
func looksLikePEM(path string) bool {
	return strings.Contains(path, "-----BEGIN ") || strings.ContainsAny(path, "\r\n")
}

func (l *LocalCertificateLoader) statFiles() (files certificateFiles, err error) {
	if looksLikePEM(l.CertFile) || looksLikePEM(l.KeyFile) {
		return files, errors.New("expected certificate and key file paths")
	}
	files.cert, err = os.Stat(l.CertFile)
	if err != nil {
		return files, fmt.Errorf("failed to stat certificate file: %w", err)
	}
	files.key, err = os.Stat(l.KeyFile)
	if err != nil {
		return files, fmt.Errorf("failed to stat key file: %w", err)
	}
	if !files.cert.Mode().IsRegular() || !files.key.Mode().IsRegular() {
		return files, errors.New("certificate and key must be regular files")
	}
	return files, nil
}

func (l *LocalCertificateLoader) makeCache() (cache *localCertificateCache, err error) {
	if d := diagnostics.Load(); d != nil {
		defer func() { d.certReloads.record(err) }()
	}
	files, err := l.statFiles()
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(l.CertFile, l.KeyFile)
	if err != nil {
		// TLS parser errors may quote arbitrary block types from malformed PEM.
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			return nil, err
		}
		return nil, errors.New("invalid TLS certificate or mismatched private key")
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, errors.New("invalid TLS leaf certificate")
		}
	}
	current, err := l.statFiles()
	if err != nil {
		return nil, err
	}
	if !files.same(current) {
		return nil, errors.New("certificate or key changed while loading")
	}
	return &localCertificateCache{certificate: &cert, files: files}, nil
}

func (l *LocalCertificateLoader) getCertificateWithCache() (*tls.Certificate, error) {
	cache := l.cache.Load()

	files, terr := l.statFiles()
	if terr != nil {
		if d := diagnostics.Load(); d != nil {
			d.certReloads.record(terr)
		}
		if cache != nil {
			// use cache when file is temporarily unavailable
			return cache.certificate, nil
		}
		return nil, terr
	}

	if cache != nil && cache.files.same(files) {
		// cache is up-to-date
		return cache.certificate, nil
	}

	if cache != nil {
		if !l.lock.TryLock() {
			// another goroutine is updating the cache
			return cache.certificate, nil
		}
	} else {
		l.lock.Lock()
	}
	defer l.lock.Unlock()

	if current := l.cache.Load(); current != cache {
		// another goroutine updated the cache
		return current.certificate, nil
	}

	newCache, err := l.makeCache()
	if err != nil {
		if cache != nil {
			// use cache when loading failed
			return cache.certificate, nil
		}
		return nil, err
	}

	l.cache.Store(newCache)
	return newCache.certificate, nil
}

// getNameFromClientHello returns a normalized form of hello.ServerName.
// If hello.ServerName is empty (i.e. client did not use SNI), then the
// associated connection's local address is used to extract an IP address.
//
// ref: https://github.com/caddyserver/certmagic/blob/3bad5b6bb595b09c14bd86ff0b365d302faaf5e2/handshake.go#L838
func getNameFromClientHello(hello *tls.ClientHelloInfo) string {
	if hello == nil {
		return ""
	}
	normalizedName := func(serverName string) string {
		return strings.ToLower(strings.TrimSpace(serverName))
	}
	localIPFromConn := func(c net.Conn) string {
		if c == nil {
			return ""
		}
		addr := c.LocalAddr()
		if addr == nil {
			return ""
		}
		localAddr := addr.String()
		ip, _, err := net.SplitHostPort(localAddr)
		if err != nil {
			ip = localAddr
		}
		if scopeIDStart := strings.Index(ip, "%"); scopeIDStart > -1 {
			ip = ip[:scopeIDStart]
		}
		return ip
	}

	if name := normalizedName(hello.ServerName); name != "" {
		return name
	}
	return localIPFromConn(hello.Conn)
}

func SNIGuardDNSSAN(info *tls.ClientHelloInfo, cert *tls.Certificate) error {
	if cert != nil && cert.Leaf != nil && len(cert.Leaf.DNSNames) == 0 {
		return nil
	}
	return SNIGuardStrict(info, cert)
}

func SNIGuardStrict(info *tls.ClientHelloInfo, cert *tls.Certificate) error {
	if cert == nil || cert.Leaf == nil {
		return errors.New("sni guard: 缺少叶证书")
	}
	hostname := getNameFromClientHello(info)
	if hostname == "" {
		return errors.New("sni guard: 缺少服务器名称和本地地址")
	}
	err := cert.Leaf.VerifyHostname(hostname)
	if err != nil {
		return fmt.Errorf("sni guard: %w", err)
	}
	return nil
}
