package cmd

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
)

const defaultCertValidFor = 365 * 24 * time.Hour

var (
	certHost      string
	certFile      string
	certKey       string
	certValidFor  time.Duration
	certOverwrite bool
)

// certCmd represents the cert command
var certCmd = &cobra.Command{
	Use:   "cert",
	Short: "Generate a self-signed TLS certificate",
	Long:  "Generate a self-signed TLS certificate and print sample TLS config with pinSHA256.",
	Run:   runCertCmd,
}

func init() {
	initCertFlags()
	rootCmd.AddCommand(certCmd)
}

func initCertFlags() {
	certCmd.Flags().StringVar(&certHost, "host", defaultCertHost(), "comma-separated DNS names or IP addresses for certificate SANs")
	certCmd.Flags().StringVar(&certFile, "cert", "server.crt", "output certificate file")
	certCmd.Flags().StringVar(&certKey, "key", "server.key", "output private key file")
	certCmd.Flags().DurationVar(&certValidFor, "valid-for", defaultCertValidFor, "certificate validity duration")
	certCmd.Flags().BoolVar(&certOverwrite, "overwrite", false, "overwrite existing certificate and key files")
}

func runCertCmd(cmd *cobra.Command, args []string) {
	logger.Info("certificate generation mode")

	if len(args) != 0 {
		logger.Fatal("cert command does not accept arguments")
	}
	_, err := runCert(certOptions{
		Hosts:     certHost,
		CertFile:  certFile,
		KeyFile:   certKey,
		ValidFor:  certValidFor,
		Overwrite: certOverwrite,
		Out:       os.Stdout,
	})
	if err != nil {
		logger.Fatal("failed to generate certificate", zap.Error(err))
	}
}

type certOptions struct {
	Hosts     string
	CertFile  string
	KeyFile   string
	ValidFor  time.Duration
	Overwrite bool
	Out       io.Writer
}

type certResult struct {
	CertFile  string
	KeyFile   string
	PinSHA256 string
}

type certHosts struct {
	DNSNames    []string
	IPAddresses []net.IP
}

func runCert(options certOptions) (*certResult, error) {
	if options.Out == nil {
		options.Out = io.Discard
	}
	if options.CertFile == "" {
		return nil, errors.New("cert path is empty")
	}
	if options.KeyFile == "" {
		return nil, errors.New("key path is empty")
	}
	certPath, err := filepath.Abs(options.CertFile)
	if err != nil {
		return nil, err
	}
	keyPath, err := filepath.Abs(options.KeyFile)
	if err != nil {
		return nil, err
	}
	if certPath == keyPath {
		return nil, errors.New("证书和私钥不能指向同一文件")
	}
	if options.ValidFor <= 0 {
		return nil, errors.New("valid-for must be positive")
	}
	hosts, err := parseCertHosts(options.Hosts)
	if err != nil {
		return nil, err
	}
	if !options.Overwrite {
		if err := checkCertOutputPaths(options.CertFile, options.KeyFile); err != nil {
			return nil, err
		}
	}
	certPEM, keyPEM, certDER, err := generateSelfSignedCert(hosts, options.ValidFor)
	if err != nil {
		return nil, err
	}
	if err := writeCertPair(options, certPEM, keyPEM); err != nil {
		return nil, err
	}
	result := &certResult{
		CertFile:  options.CertFile,
		KeyFile:   options.KeyFile,
		PinSHA256: certPinSHA256(certDER),
	}
	if err := printCertResult(options.Out, result); err != nil {
		return nil, err
	}
	return result, nil
}

func defaultCertHost() string {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		return "localhost"
	}
	return hostname
}

func parseCertHosts(hostList string) (certHosts, error) {
	var hosts certHosts
	seen := make(map[string]struct{})
	for _, rawHost := range strings.Split(hostList, ",") {
		host := strings.TrimSpace(rawHost)
		if host == "" {
			return certHosts{}, errors.New("host list contains an empty entry")
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}

		ipHost := host
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			ipHost = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		}
		if ip := net.ParseIP(ipHost); ip != nil {
			hosts.IPAddresses = append(hosts.IPAddresses, ip)
			continue
		}
		if strings.ContainsAny(host, "[]:") || strings.IndexFunc(host, unicode.IsSpace) >= 0 || strings.IndexFunc(host, unicode.IsControl) >= 0 {
			return certHosts{}, errors.New("主机名或地址无效，请勿包含端口、空白或控制字符")
		}
		hosts.DNSNames = append(hosts.DNSNames, host)
	}
	if len(hosts.DNSNames) == 0 && len(hosts.IPAddresses) == 0 {
		return certHosts{}, errors.New("host list is empty")
	}
	return hosts, nil
}

func generateSelfSignedCert(hosts certHosts, validFor time.Duration) (certPEM, keyPEM, certDER []byte, err error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: firstCertHost(hosts)},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              hosts.DNSNames,
		IPAddresses:           hosts.IPAddresses,
	}
	certDER, err = x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if certPEM == nil || keyPEM == nil {
		return nil, nil, nil, errors.New("failed to encode certificate or key PEM")
	}
	return certPEM, keyPEM, certDER, nil
}

func firstCertHost(hosts certHosts) string {
	if len(hosts.DNSNames) > 0 {
		return hosts.DNSNames[0]
	}
	if len(hosts.IPAddresses) > 0 {
		return hosts.IPAddresses[0].String()
	}
	return ""
}

func checkCertOutputPaths(paths ...string) error {
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists; use --overwrite to replace it", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func openCertFile(path string, perm os.FileMode, overwrite bool) (*os.File, error) {
	flags := os.O_WRONLY | os.O_CREATE
	if !overwrite {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, perm)
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%s already exists; use --overwrite to replace it", path)
	}
	return f, err
}

// Open both destinations before truncating either. Compare the handles used
// for writing so a link or a path alias cannot turn the pair into one file.
func writeCertPair(options certOptions, certPEM, keyPEM []byte) (err error) {
	cert, err := openCertFile(options.CertFile, 0o644, options.Overwrite)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, cert.Close()) }()
	key, err := openCertFile(options.KeyFile, 0o600, options.Overwrite)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, key.Close()) }()
	certInfo, err := cert.Stat()
	if err != nil {
		return err
	}
	keyInfo, err := key.Stat()
	if err != nil {
		return err
	}
	if os.SameFile(certInfo, keyInfo) {
		return errors.New("证书和私钥不能指向同一文件")
	}
	if err := writeCertData(cert, certPEM, 0o644, options.Overwrite); err != nil {
		return err
	}
	return writeCertData(key, keyPEM, 0o600, options.Overwrite)
}

func writeCertFile(path string, data []byte, perm os.FileMode, overwrite bool) error {
	f, err := openCertFile(path, perm, overwrite)
	if err != nil {
		return err
	}
	return errors.Join(writeCertData(f, data, perm, overwrite), f.Close())
}

func writeCertData(f *os.File, data []byte, perm os.FileMode, overwrite bool) error {
	if overwrite {
		if err := f.Truncate(0); err != nil {
			return err
		}
	}
	if err := f.Chmod(perm); err != nil {
		return err
	}
	n, err := f.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func certPinSHA256(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return hex.EncodeToString(sum[:])
}

func printCertResult(out io.Writer, result *certResult) error {
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "Generated self-signed certificate:\n")
	fmt.Fprintf(w, "  Certificate: %s\n", result.CertFile)
	fmt.Fprintf(w, "  Private key: %s\n", result.KeyFile)
	fmt.Fprintf(w, "  pinSHA256: %s\n\n", result.PinSHA256)
	fmt.Fprintf(w, "Sample TLS config:\n\n")
	fmt.Fprintf(w, "# server.yaml\n")
	fmt.Fprintf(w, "tls:\n")
	fmt.Fprintf(w, "  cert: %s\n", result.CertFile)
	fmt.Fprintf(w, "  key: %s\n", result.KeyFile)
	fmt.Fprintf(w, "  sniGuard: disable\n\n")
	fmt.Fprintf(w, "# client.yaml\n")
	fmt.Fprintf(w, "tls:\n")
	fmt.Fprintf(w, "  insecure: true\n")
	fmt.Fprintf(w, "  pinSHA256: %s\n\n", result.PinSHA256)
	fmt.Fprintf(w, "WARNING: insecure: true is only MITM-resistant when paired with the shown pinSHA256.\n")
	return w.Flush()
}
