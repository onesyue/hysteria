package utils

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// buildTestECHKeyPEM produces an ECH key file in the same format as
// `sing-box generate ech-keypair <publicName>`: an "ECH KEYS" PEM block (private)
// and an "ECH CONFIGS" PEM block (public ECHConfigList). It returns the PEM bytes
// and the raw ECHConfigList for comparison.
func buildTestECHKeyPEM(t *testing.T, publicName string) (pemBytes, configList []byte) {
	t.Helper()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	pub := priv.PublicKey().Bytes()

	// ECHConfig contents (draft-ietf-tls-esni-18).
	var contents []byte
	contents = append(contents, 0x00)                          // config_id
	contents = binary.BigEndian.AppendUint16(contents, 0x0020) // kem_id: DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(pub)))
	contents = append(contents, pub...)
	// cipher_suites: HKDF-SHA256 with AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305
	suites := []byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x03}
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(suites)))
	contents = append(contents, suites...)
	contents = append(contents, 0x00) // maximum_name_length
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = binary.BigEndian.AppendUint16(contents, 0) // extensions (empty)

	// ECHConfig = version(0xfe0d) + uint16 length + contents.
	var config []byte
	config = binary.BigEndian.AppendUint16(config, 0xfe0d)
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)

	// ECHConfigList = uint16 length + config(s).
	configList = binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	configList = append(configList, config...)

	// ECH KEYS entry = uint16 len(priv) + priv + uint16 len(config) + config.
	var keyBlob []byte
	keyBlob = binary.BigEndian.AppendUint16(keyBlob, uint16(len(priv.Bytes())))
	keyBlob = append(keyBlob, priv.Bytes()...)
	keyBlob = binary.BigEndian.AppendUint16(keyBlob, uint16(len(config)))
	keyBlob = append(keyBlob, config...)

	pemBytes = pem.EncodeToMemory(&pem.Block{Type: pemBlockECHKeys, Bytes: keyBlob})
	pemBytes = append(pemBytes, pem.EncodeToMemory(&pem.Block{Type: pemBlockECHConfigs, Bytes: configList})...)
	return pemBytes, configList
}

func TestLoadECHKeys(t *testing.T) {
	const publicName = "decoy.example.com"
	pemBytes, wantList := buildTestECHKeyPEM(t, publicName)

	dir := t.TempDir()
	path := filepath.Join(dir, "ech.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	keys, gotList, err := LoadECHKeys(path)
	if err != nil {
		t.Fatalf("LoadECHKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if !keys[0].SendAsRetry {
		t.Error("expected SendAsRetry to be set")
	}
	// The derived config list must be byte-identical to the CONFIGS block, so
	// clients and server agree on the exact same config bytes.
	if !equalBytes(gotList, wantList) {
		t.Errorf("derived config list mismatch:\n got %x\nwant %x", gotList, wantList)
	}

	// End-to-end: a real TLS handshake must accept ECH using these keys and the
	// derived config list. This validates the whole parse chain against stdlib.
	assertECHHandshake(t, keys, gotList, true)
}

func TestLoadECHKeysErrors(t *testing.T) {
	dir := t.TempDir()

	// Missing file.
	if _, _, err := LoadECHKeys(filepath.Join(dir, "nope.pem")); err == nil {
		t.Error("expected error for missing file")
	}

	// File without an ECH KEYS block.
	badPath := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPath, []byte("not pem at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadECHKeys(badPath); err == nil {
		t.Error("expected error for file without ECH KEYS block")
	}
}

func TestECHKeysMalformed(t *testing.T) {
	data, list := buildTestECHKeyPEM(t, "decoy.example.com")
	block := findPEMBlock(data, pemBlockECHKeys)
	priv, _, err := readU16Prefixed(block)
	require.NoError(t, err)
	config := list[2:]
	pair := func(key, cfg []byte) []byte {
		return appendECHVector(appendECHVector(nil, key), cfg)
	}
	wrong := bytes.Clone(priv)
	wrong[10] ^= 1
	for name, blob := range map[string][]byte{
		"empty":              nil,
		"short prefix":       {1},
		"empty key":          pair(nil, config),
		"wrong key":          pair(wrong, config),
		"empty config":       pair(priv, nil),
		"two configs in one": pair(priv, bytes.Repeat(config, 2)),
		"truncated config":   pair(priv, config[:len(config)-1]),
		"truncated tail":     append(bytes.Clone(block), 0),
		"list overflow":      bytes.Repeat(block, 65535/len(config)+1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "keys.pem")
			raw := pem.EncodeToMemory(&pem.Block{Type: pemBlockECHKeys, Bytes: blob})
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			keys, got, err := LoadECHKeys(path)
			require.ErrorIs(t, err, errInvalidECHKeys)
			require.True(t, keys == nil && got == nil)
			require.NotContains(t, err.Error(), base64.StdEncoding.EncodeToString(priv))
		})
	}
}

func TestECHKeysMixedKEMs(t *testing.T) {
	data, list := buildTestECHKeyPEM(t, "decoy.example.com")
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	// Reuse the cipher suites, name, and extensions from the X25519 entry.
	_, suffix, err := readU16Prefixed(list[2+4+3:])
	require.NoError(t, err)
	body := appendECHVector([]byte{1, 0, 0x10}, p256.PublicKey().Bytes())
	config := appendECHVector([]byte{0xfe, 0x0d}, append(body, suffix...))
	blob := appendECHVector(nil, p256.Bytes())
	blob = appendECHVector(blob, config)
	blob = append(blob, findPEMBlock(data, pemBlockECHKeys)...)
	path := filepath.Join(t.TempDir(), "keys.pem")
	raw := pem.EncodeToMemory(&pem.Block{Type: pemBlockECHKeys, Bytes: blob})
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	keys, got, err := LoadECHKeys(path)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.Equal(t, appendECHVector(nil, append(config, list[2:]...)), got)
	assertECHHandshake(t, keys, got, true)
}

func TestECHUnknownKEM(t *testing.T) {
	// Clients must be able to round-trip a framed entry with an unknown KEM.
	config := []byte{0xfe, 0x0d, 0, 4, 1, 0xff, 0xff, 0}
	list := appendECHVector(nil, config)
	got, err := ParseECHConfigList(base64.StdEncoding.EncodeToString(list))
	require.NoError(t, err)
	require.Equal(t, list, got)
	blob := appendECHVector(appendECHVector(nil, make([]byte, 32)), config)
	_, err = parseECHKeysBlob(blob)
	require.ErrorIs(t, err, errInvalidECHKeys)
}

func TestECHConfigListMalformed(t *testing.T) {
	_, list := buildTestECHKeyPEM(t, "decoy.example.com")
	for name, raw := range map[string][]byte{
		"empty body":      {0, 4, 0xfe, 0x0d, 0, 0},
		"missing fields":  {0, 5, 0xfe, 0x0d, 0, 1, 1},
		"trailing data":   append(bytes.Clone(list), 1),
		"truncated entry": list[:len(list)-1],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseECHConfigList(base64.StdEncoding.EncodeToString(raw))
			require.Error(t, err)
		})
	}
	// Mutate inner vectors while leaving both outer lengths intact.
	for name, offset := range map[string]int{
		"key length": 10, "suites length": 44, "name length": 58, "extensions length": len(list) - 1,
	} {
		t.Run(name, func(t *testing.T) {
			raw := bytes.Clone(list)
			raw[offset] = 0xff
			path := filepath.Join(t.TempDir(), "configs.pem")
			data := pem.EncodeToMemory(&pem.Block{Type: pemBlockECHConfigs, Bytes: raw})
			require.NoError(t, os.WriteFile(path, data, 0o600))
			_, err := ParseECHConfigList(path)
			require.Error(t, err)
		})
	}
}

func TestECHDiagnostics(t *testing.T) {
	enableTestDiagnostics(t)
	data, list, err := GenerateECHKeys(ECHKeyOptions{PublicName: "decoy.example.com"})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "keys.pem")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	_, _, err = LoadECHKeys(path)
	require.NoError(t, err)
	got, err := ParseECHConfigList(path)
	require.NoError(t, err)
	require.Equal(t, list, got)
	_, _, err = GenerateECHKeys(ECHKeyOptions{})
	require.Error(t, err)
	_, _, err = LoadECHKeys(path + ".missing")
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = ParseECHConfigList(path + ".missing")
	require.ErrorIs(t, err, os.ErrNotExist)
	both := OutcomeCounts{Success: 1, Failure: 1}
	require.Equal(t, DiagnosticSnapshot{ECHGenerations: both, ECHKeyLoads: both, ECHConfigParses: both}, Diagnostics())
}

func TestInlinePEMErrorsRedacted(t *testing.T) {
	const input = "-----BEGIN PRIVATE KEY-----\nSENSITIVE-MARKER\n-----END PRIVATE KEY-----"
	certFile := filepath.Join(t.TempDir(), "cert")
	require.NoError(t, os.WriteFile(certFile, nil, 0o600))
	loader := &LocalCertificateLoader{CertFile: certFile, KeyFile: input}
	_, _, loadErr := LoadECHKeys(input)
	_, parseErr := ParseECHConfigList(input)
	_, _, generateErr := GenerateECHKeys(ECHKeyOptions{PublicName: "decoy.example.com", AEADs: []string{input}})
	for _, err := range []error{loader.InitializeCache(), loadErr, parseErr, generateErr} {
		require.Error(t, err)
		require.NotContains(t, err.Error(), "SENSITIVE-MARKER")
	}
}

func TestParseECHConfigList(t *testing.T) {
	_, list := buildTestECHKeyPEM(t, "decoy.example.com")
	b64 := base64.StdEncoding.EncodeToString(list)

	// Inline base64.
	got, err := ParseECHConfigList(b64)
	if err != nil {
		t.Fatalf("inline base64: %v", err)
	}
	if !equalBytes(got, list) {
		t.Error("inline base64 result mismatch")
	}

	// base64url without padding (as used in share URIs).
	got, err = ParseECHConfigList(base64.RawURLEncoding.EncodeToString(list))
	if err != nil {
		t.Fatalf("base64url: %v", err)
	}
	if !equalBytes(got, list) {
		t.Error("base64url result mismatch")
	}

	// File containing a PEM CONFIGS block.
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "configs.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: pemBlockECHConfigs, Bytes: list})
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = ParseECHConfigList(pemPath)
	if err != nil {
		t.Fatalf("PEM file: %v", err)
	}
	if !equalBytes(got, list) {
		t.Error("PEM file result mismatch")
	}

	// File containing raw base64.
	b64Path := filepath.Join(dir, "configs.txt")
	if err := os.WriteFile(b64Path, []byte(b64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = ParseECHConfigList(b64Path)
	if err != nil {
		t.Fatalf("base64 file: %v", err)
	}
	if !equalBytes(got, list) {
		t.Error("base64 file result mismatch")
	}

	// Garbage.
	if _, err := ParseECHConfigList("this-is-not-valid"); err == nil {
		t.Error("expected error for garbage input")
	}
	if _, err := ParseECHConfigList(""); err == nil {
		t.Error("expected error for empty input")
	}
}

// assertECHHandshake runs a loopback TLS 1.3 handshake with the given server ECH
// keys and client config list, and asserts whether ECH is accepted.
func assertECHHandshake(t *testing.T, keys []tls.EncryptedClientHelloKey, configList []byte, wantAccepted bool) {
	t.Helper()

	cert := selfSignedCert(t)
	serverConf := &tls.Config{
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: keys,
		MinVersion:               tls.VersionTLS13,
	}
	clientConf := &tls.Config{
		ServerName:                     "secret.internal", // the real (inner) name
		InsecureSkipVerify:             true,
		EncryptedClientHelloConfigList: configList,
		MinVersion:                     tls.VersionTLS13,
	}

	cConn, sConn := net.Pipe()
	defer func() {
		_ = cConn.Close()
		_ = sConn.Close()
	}()

	errCh := make(chan error, 1)
	go func() {
		s := tls.Server(sConn, serverConf)
		errCh <- s.Handshake()
	}()

	c := tls.Client(cConn, clientConf)
	_ = cConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if got := c.ConnectionState().ECHAccepted; got != wantAccepted {
		t.Errorf("ECHAccepted = %v, want %v", got, wantAccepted)
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "secret.internal"},
		DNSNames:     []string{"secret.internal", "decoy.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
