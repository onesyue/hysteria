package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/apernet/hysteria/app/v2/internal/utils"
)

func TestDiagACL(t *testing.T) {
	file := writeTempFile(t, "rules.yaml", "- legacy: |\n    direct(all)\n    reject(all)\n- outbound: DEFAULT\n")
	for _, tt := range []struct {
		name string
		acl  serverConfigACL
		want aclDiagnostics
	}{
		{"unset", serverConfigACL{}, aclDiagnostics{Status: diagUnset}},
		{"translated file", serverConfigACL{RulesFile: file}, aclDiagnostics{Status: diagOK, Rules: 3, Compiled: 3}},
		{"conflicting sources", serverConfigACL{RulesFile: file, Inline: []string{"direct(all)"}}, aclDiagnostics{Status: diagInvalid}},
		{"parse error", serverConfigACL{Inline: []string{"malformed"}}, aclDiagnostics{Status: diagInvalid}},
		{
			"geo offline",
			serverConfigACL{Inline: []string{"reject(geoip:xx)", "direct(geosite:test)"}},
			aclDiagnostics{Status: diagNeedsGeo, Rules: 2, NeedsGeo: 2},
		},
		{"mixed", serverConfigACL{Rules: []serverConfigACLRule{
			{Outbound: "PRIVATE", Match: `auth.id == "synthetic"`},
			{Outbound: "unknown"},
			{Outbound: "direct", Match: `missing("private.invalid")`},
			{Outbound: "reject", Hijack: "invalid"},
			{Outbound: "default", Match: `geoip("xx")`},
			{Outbound: "direct"},
		}}, aclDiagnostics{Status: diagInvalid, Rules: 6, Compiled: 2, Failed: 3, NeedsGeo: 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := diagnoseACL(tt.acl, []string{"Private"}); got != tt.want {
				t.Errorf("ACL counts = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func echTestVector(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
}

func echTestEntry(key, suites []byte, name string, extensions []byte) []byte {
	body := append([]byte{1, 0, 32}, echTestVector(key)...)
	body = append(body, echTestVector(suites)...)
	body = append(body, 0, byte(len(name)))
	body = append(body, name...)
	body = append(body, echTestVector(extensions)...)
	return append([]byte{0xfe, 0x0d}, echTestVector(body)...)
}

func TestDiagECH(t *testing.T) {
	key := make([]byte, 32)
	key[0] = 9
	suites := []byte{0, 1, 0, 1}
	name := "private.invalid"
	entry := echTestEntry(key, suites, name, nil)
	unknown := []byte{0, 1, 0, 1, 0}
	invalid := echDiagnostics{Status: diagInvalid}
	unsupported := echDiagnostics{Status: diagUnsupported, Configs: 1}
	for _, tt := range []struct {
		name string
		data []byte
		want echDiagnostics
	}{
		{"unset", nil, echDiagnostics{Status: diagUnset}},
		{"empty input", []byte{}, invalid},
		{"empty list", echTestVector(nil), invalid},
		{"trailing data", append(echTestVector(entry), 0), invalid},
		{"partial header", echTestVector(entry[:3]), invalid},
		{"truncated entry", echTestVector(entry[:len(entry)-1]), invalid},
		{"empty known body", echTestVector([]byte{0xfe, 0x0d, 0, 0}), invalid},
		{"unknown version", echTestVector(unknown), unsupported},
		{"mixed versions", echTestVector(slices.Concat(unknown, entry, entry)), echDiagnostics{Status: diagOK, Configs: 3, Supported: 2}},
		{"trailing bad entry", echTestVector(slices.Concat(entry, entry[:3])), invalid},
		{"short key", echTestVector(echTestEntry(key[:31], suites, name, nil)), invalid},
		{"incomplete suite", echTestVector(echTestEntry(key, suites[:3], name, nil)), invalid},
		{"unknown suite", echTestVector(echTestEntry(key, []byte{0, 1, 0, 99}, name, nil)), unsupported},
		{"bad public name", echTestVector(echTestEntry(key, suites, "bad..invalid", nil)), invalid},
		{"bad extension", echTestVector(echTestEntry(key, suites, name, []byte{0, 1, 0, 2})), invalid},
		{"duplicate extension", echTestVector(echTestEntry(key, suites, name, []byte{0, 1, 0, 0, 0, 1, 0, 0})), invalid},
		{"mandatory extension", echTestVector(echTestEntry(key, suites, name, []byte{128, 1, 0, 0})), unsupported},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := diagnoseECH(tt.data); got != tt.want {
				t.Errorf("ECH counts = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Build a fixed three-level chain. Only the root goes in the trust pool.
func diagnosticChain(t *testing.T) ([][]byte, *x509.CertPool, time.Time) {
	t.Helper()
	now := time.Unix(1800000000, 0).UTC()
	roots := x509.NewCertPool()
	chain := make([][]byte, 3)
	var parent *x509.Certificate
	var signer ed25519.PrivateKey
	for i := 2; i >= 0; i-- {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: []string{"private.invalid", "intermediate", "root"}[i]},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			BasicConstraintsValid: true, IsCA: i != 0,
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if cert.IsCA {
			cert.KeyUsage |= x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, signer = cert, key
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, key.Public(), signer)
		if err != nil {
			t.Fatal("cannot build synthetic certificate")
		}
		parent, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal("cannot parse synthetic certificate")
		}
		if i == 2 {
			roots.AddCert(parent)
		}
		chain[i], signer = der, key
	}
	return chain, roots, now
}

func TestDiagCertChain(t *testing.T) {
	chain, roots, now := diagnosticChain(t)
	bad := bytes.Clone(chain[0])
	bad[len(bad)-1] ^= 1
	for _, tt := range []struct {
		name  string
		certs [][]byte
		roots *x509.CertPool
		now   time.Time
		want  diagnosticStatus
	}{
		{"unset", nil, nil, now, diagUnset},
		{"empty", [][]byte{}, roots, now, diagInvalid},
		{"missing clock", chain, roots, time.Time{}, diagInvalid},
		{"valid", chain[:2], roots, now, diagOK},
		{"root included", chain, roots, now, diagOK},
		{"missing root", chain, nil, now, diagUntrusted},
		{"untrusted root", chain, x509.NewCertPool(), now, diagUntrusted},
		{"missing intermediate", chain[:1], roots, now, diagUntrusted},
		{"wrong order", [][]byte{chain[0], chain[2], chain[1]}, roots, now, diagInvalid},
		{"invalid DER", [][]byte{chain[0], {1}}, roots, now, diagInvalid},
		{"bad signature", [][]byte{bad, chain[1]}, roots, now, diagInvalid},
		{"not yet valid", chain, roots, now.Add(-2 * time.Hour), diagNotYetValid},
		{"expired", chain, roots, now.Add(2 * time.Hour), diagExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := diagnoseCertChain(tt.certs, tt.roots, tt.now); got != tt.want {
				t.Errorf("chain status = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestDiagConfigReadOnly(t *testing.T) {
	chain, roots, now := diagnosticChain(t)
	_, list, err := utils.GenerateECHKeys(utils.ECHKeyOptions{PublicName: "private.invalid"})
	if err != nil {
		t.Fatal("cannot generate test ECH configuration")
	}
	cfg := diagnosticConfig{
		ACL:           serverConfigACL{Rules: []serverConfigACLRule{{Outbound: "private", Match: `auth.id == "synthetic"`}}},
		OutboundNames: []string{"Private"}, ECHConfigList: list, CertChain: chain[:2], Roots: roots, Now: now,
	}
	want := configDiagnostics{
		ACL:        aclDiagnostics{Status: diagOK, Rules: 1, Compiled: 1},
		ECH:        echDiagnostics{Status: diagOK, Configs: 1, Supported: 1},
		CertStatus: diagOK, Certificates: 2,
	}
	beforeList, beforeLeaf := bytes.Clone(list), bytes.Clone(chain[0])
	beforeRule := cfg.ACL.Rules[0]
	for range 4 {
		t.Run("shared", func(t *testing.T) {
			t.Parallel()
			if got := diagnoseYueConfig(cfg); got != want {
				t.Error("unexpected diagnostic summary")
			}
			if !bytes.Equal(list, beforeList) || !bytes.Equal(chain[0], beforeLeaf) ||
				cfg.ACL.Rules[0] != beforeRule || cfg.OutboundNames[0] != "Private" {
				t.Error("changed diagnostic input")
			}
		})
	}
}
