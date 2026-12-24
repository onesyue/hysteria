package utils

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func enableTestDiagnostics(t *testing.T) {
	t.Helper()
	SetDiagnosticsEnabled(true)
	t.Cleanup(func() { SetDiagnosticsEnabled(false) })
}

const (
	testCAFile   = "./testcerts/ca"
	testCertFile = "./testcerts/cert"
	testKeyFile  = "./testcerts/key"
)

type noLocalAddrConn struct{ net.Conn }

func (noLocalAddrConn) LocalAddr() net.Addr { return nil }

func TestSNIGuardMissingInputs(t *testing.T) {
	cert := &tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"example.com"}}}
	info := &tls.ClientHelloInfo{ServerName: "example.com"}
	for _, tc := range []struct {
		name  string
		guard SNIGuardFunc
	}{
		{"strict", SNIGuardStrict},
		{"dns san", SNIGuardDNSSAN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, tc.guard(info, nil))
			require.Error(t, tc.guard(info, &tls.Certificate{}))
			require.Error(t, tc.guard(nil, cert))
			require.Error(t, tc.guard(&tls.ClientHelloInfo{}, cert))
			require.Error(t, tc.guard(&tls.ClientHelloInfo{Conn: noLocalAddrConn{}}, cert))
			require.NoError(t, tc.guard(info, cert))
		})
	}
	require.NoError(t, SNIGuardDNSSAN(nil, &tls.Certificate{Leaf: &x509.Certificate{}}))
}

func TestCertificateLoaderPathError(t *testing.T) {
	assert.NoError(t, os.RemoveAll(testCertFile))
	assert.NoError(t, os.RemoveAll(testKeyFile))
	loader := LocalCertificateLoader{
		CertFile: testCertFile,
		KeyFile:  testKeyFile,
		SNIGuard: SNIGuardStrict,
	}
	err := loader.InitializeCache()
	var pathErr *os.PathError
	assert.ErrorAs(t, err, &pathErr)
}

func TestCertificateLoaderFullChain(t *testing.T) {
	require.NoError(t, generateTestCertificate([]string{"example.com"}, "fullchain"))

	loader := LocalCertificateLoader{
		CertFile: testCertFile,
		KeyFile:  testKeyFile,
		SNIGuard: SNIGuardStrict,
	}
	require.NoError(t, loader.InitializeCache())
	testListen := startTestTLSServer(t, &loader)

	assert.Error(t, runTestTLSClient(testListen, "unmatched-sni.example.com"))
	assert.Error(t, runTestTLSClient(testListen, ""))
	assert.NoError(t, runTestTLSClient(testListen, "example.com"))
}

func TestCertificateLoaderNoSAN(t *testing.T) {
	require.NoError(t, generateTestCertificate(nil, "selfsign"))

	loader := LocalCertificateLoader{
		CertFile: testCertFile,
		KeyFile:  testKeyFile,
		SNIGuard: SNIGuardDNSSAN,
	}
	require.NoError(t, loader.InitializeCache())
	testListen := startTestTLSServer(t, &loader)

	assert.NoError(t, runTestTLSClient(testListen, ""))
}

func TestCertificateLoaderReplaceCertificate(t *testing.T) {
	require.NoError(t, generateTestCertificate([]string{"example.com"}, "fullchain"))

	loader := LocalCertificateLoader{
		CertFile: testCertFile,
		KeyFile:  testKeyFile,
		SNIGuard: SNIGuardStrict,
	}
	require.NoError(t, loader.InitializeCache())
	testListen := startTestTLSServer(t, &loader)

	assert.NoError(t, runTestTLSClient(testListen, "example.com"))
	assert.Error(t, runTestTLSClient(testListen, "2.example.com"))

	require.NoError(t, generateTestCertificate([]string{"2.example.com"}, "fullchain"))

	assert.Error(t, runTestTLSClient(testListen, "example.com"))
	assert.NoError(t, runTestTLSClient(testListen, "2.example.com"))
}

func TestCertificateLoaderConcurrentReload(t *testing.T) {
	enableTestDiagnostics(t)
	dir := t.TempDir()
	loader := &LocalCertificateLoader{
		CertFile: filepath.Join(dir, "cert"),
		KeyFile:  filepath.Join(dir, "key"),
	}
	// Simulate an atomic rotation that preserves the modification times.
	stamp := time.Unix(1700000000, 0)
	replace := func(path string, block *pem.Block) {
		t.Helper()
		tmp := path + ".new"
		require.NoError(t, os.WriteFile(tmp, pem.EncodeToMemory(block), 0o600))
		require.NoError(t, os.Chtimes(tmp, stamp, stamp))
		require.NoError(t, os.Rename(tmp, path))
	}
	install := func() []byte {
		t.Helper()
		cert := selfSignedCert(t)
		der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		require.NoError(t, err)
		replace(loader.CertFile, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
		replace(loader.KeyFile, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
		return cert.Certificate[0]
	}
	readConcurrently := func() {
		t.Helper()
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				cert, err := loader.GetCertificate(nil)
				assert.NoError(t, err)
				if assert.NotNil(t, cert) {
					assert.NotNil(t, cert.Leaf)
				}
			})
		}
		wg.Wait()
	}

	_, err := loader.GetCertificate(nil)
	require.ErrorIs(t, err, os.ErrNotExist)
	first := install()
	readConcurrently()
	cached, err := loader.GetCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, first, cached.Leaf.Raw)
	require.Equal(t, OutcomeCounts{Success: 1, Failure: 1}, Diagnostics().CertReloads)

	require.NoError(t, os.Remove(loader.KeyFile))
	got, err := loader.GetCertificate(nil)
	require.NoError(t, err)
	require.Same(t, cached, got)
	replace(loader.KeyFile, &pem.Block{Type: "PRIVATE-MARKER", Bytes: []byte("sensitive")})
	err = loader.InitializeCache()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "PRIVATE-MARKER")
	got, err = loader.GetCertificate(nil)
	require.NoError(t, err)
	require.Same(t, cached, got)
	require.Equal(t, OutcomeCounts{Success: 1, Failure: 4}, Diagnostics().CertReloads)

	second := install()
	readConcurrently()
	got, err = loader.GetCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, second, got.Leaf.Raw)
	require.Equal(t, OutcomeCounts{Success: 2, Failure: 4}, Diagnostics().CertReloads)
}

func startTestTLSServer(t *testing.T, loader *LocalCertificateLoader) string {
	t.Helper()

	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener := tls.NewListener(rawListener, &tls.Config{
		GetCertificate: loader.GetCertificate,
	})
	server := &http.Server{ReadHeaderTimeout: time.Second}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		require.NoError(t, server.Close())
		select {
		case err := <-serveDone:
			require.ErrorIs(t, err, http.ErrServerClosed)
		case <-time.After(5 * time.Second):
			t.Error("TLS test server did not stop after Close")
		}
	})
	return listener.Addr().String()
}

func generateTestCertificate(dnssan []string, certType string) error {
	args := []string{
		"certloader_test_gencert.py",
		"--ca", testCAFile,
		"--cert", testCertFile,
		"--key", testKeyFile,
		"--type", certType,
	}
	if len(dnssan) > 0 {
		args = append(args, "--dnssan", strings.Join(dnssan, ","))
	}
	cmd := exec.Command("python", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("Failed to generate test certificate: %s", out)
		return err
	}
	return nil
}

func runTestTLSClient(server, sni string) error {
	args := []string{
		"certloader_test_tlsclient.py",
		"--server", server,
		"--ca", testCAFile,
	}
	if sni != "" {
		args = append(args, "--sni", sni)
	}
	cmd := exec.Command("python", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("Failed to run test TLS client: %s", out)
		return err
	}
	return nil
}
