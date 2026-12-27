package client

import (
	"crypto/tls"
	"crypto/x509"
	"math"
	"net"
	"reflect"
	"time"

	"github.com/apernet/quic-go/quicvarint"

	"github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/congestion"
	"github.com/apernet/hysteria/core/v2/internal/pmtud"
)

const (
	defaultStreamReceiveWindow = 8388608                            // 8MB
	defaultConnReceiveWindow   = defaultStreamReceiveWindow * 5 / 2 // 20MB
	defaultMaxIdleTimeout      = 30 * time.Second
	defaultKeepAlivePeriod     = 10 * time.Second
)

type Config struct {
	ConnFactory      ConnFactory
	ServerAddr       net.Addr
	Auth             string
	TLSConfig        TLSConfig
	QUICConfig       QUICConfig
	CongestionConfig CongestionConfig
	BandwidthConfig  BandwidthConfig
	FastOpen         bool
}

// A config may be reused for a later reconnect or shared by multiple clients.
// Apply defaults to a private copy and revalidate it on every attempt.
func (c *Config) validated() (*Config, error) {
	if c != nil {
		cfg := *c
		c = &cfg
	}
	if err := c.verifyAndFill(); err != nil {
		return nil, err
	}
	return c, nil
}

// A typed nil inside a network interface is not equal to nil.
func isNil(v any) bool {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

// verifyAndFill fills the fields that are not set by the user with default values when possible,
// and returns an error if the user has not set a required field or has set an invalid value.
func (c *Config) verifyAndFill() error {
	if c == nil {
		return errors.ConfigError{Field: "Config", Reason: "客户端配置不能为空"}
	}
	if c.ConnFactory == nil {
		c.ConnFactory = &udpConnFactory{}
	} else if isNil(c.ConnFactory) {
		return errors.ConfigError{Field: "ConnFactory", Reason: "连接工厂不能为空指针"}
	}
	if isNil(c.ServerAddr) {
		return errors.ConfigError{Field: "ServerAddr", Reason: "must be set"}
	}
	if addr, ok := c.ServerAddr.(*net.UDPAddr); ok {
		if addr.Port < 0 || addr.Port > math.MaxUint16 {
			return errors.ConfigError{Field: "ServerAddr", Reason: "UDP port out of range"}
		}
		if len(addr.IP) != 0 && addr.IP.To16() == nil {
			return errors.ConfigError{Field: "ServerAddr", Reason: "UDP 地址中的 IP 无效"}
		}
	}
	// HTTP/3 rejects control bytes other than horizontal tab in header values.
	// Validate before opening a socket and never echo the credential.
	for _, ch := range c.Auth {
		if (ch < ' ' && ch != '\t') || ch == 0x7f {
			return errors.ConfigError{Field: "Auth", Reason: "认证信息包含无效的 HTTP 请求头字符"}
		}
	}
	// Brutal stores bytes per second in a signed ByteCount. A zero rate
	// selects automatic congestion control and must remain valid.
	if c.BandwidthConfig.MaxTx > math.MaxInt64 {
		return errors.ConfigError{Field: "BandwidthConfig.MaxTx", Reason: "发送带宽超出支持范围"}
	}
	if c.BandwidthConfig.MaxRx > math.MaxInt64 {
		return errors.ConfigError{Field: "BandwidthConfig.MaxRx", Reason: "接收带宽超出支持范围"}
	}
	q := &c.QUICConfig
	if err := fillReceiveWindow(&q.InitialStreamReceiveWindow, &q.MaxStreamReceiveWindow, defaultStreamReceiveWindow, "Stream"); err != nil {
		return err
	}
	if err := fillReceiveWindow(&q.InitialConnectionReceiveWindow, &q.MaxConnectionReceiveWindow, defaultConnReceiveWindow, "Connection"); err != nil {
		return err
	}
	if err := q.ValidateIdleSettings(); err != nil {
		return err
	}
	if q.MaxIdleTimeout == 0 {
		q.MaxIdleTimeout = defaultMaxIdleTimeout
	}
	if q.KeepAlivePeriod == 0 {
		q.KeepAlivePeriod = defaultKeepAlivePeriod
	}
	c.QUICConfig.DisablePathMTUDiscovery = c.QUICConfig.DisablePathMTUDiscovery || pmtud.DisablePathMTUDiscovery
	// A retry must not mistake a rejected setting for an empty default.
	cc := c.CongestionConfig
	var err error
	cc.Type, err = congestion.NormalizeType(cc.Type)
	if err != nil {
		return errors.ConfigError{Field: "CongestionConfig.Type", Reason: err.Error()}
	}
	if cc.Type == congestion.TypeBBR {
		cc.BBRProfile, err = congestion.NormalizeBBRProfile(cc.BBRProfile)
		if err != nil {
			return errors.ConfigError{Field: "CongestionConfig.BBRProfile", Reason: err.Error()}
		}
	}
	c.CongestionConfig = cc

	return nil
}

func fillReceiveWindow(initial, limit *uint64, defaultSize uint64, kind string) error {
	// Initial flow control credits are encoded as QUIC variable-length integers.
	const bounds = "must be at least 16384 and fit a QUIC variable-length integer"
	if *initial != 0 && (*initial < 16384 || *initial > quicvarint.Max) {
		return errors.ConfigError{Field: "QUICConfig.Initial" + kind + "ReceiveWindow", Reason: bounds}
	}
	if *limit != 0 && (*limit < 16384 || *limit > quicvarint.Max) {
		return errors.ConfigError{Field: "QUICConfig.Max" + kind + "ReceiveWindow", Reason: bounds}
	}
	// Honor a single explicit bound when filling the other from defaults.
	if *limit == 0 {
		*limit = max(defaultSize, *initial)
	}
	if *initial == 0 {
		*initial = min(defaultSize, *limit)
	}
	if *initial > *limit {
		return errors.ConfigError{Field: "QUICConfig.Max" + kind + "ReceiveWindow", Reason: "must not be smaller than the initial receive window"}
	}
	return nil
}

type ConnFactory interface {
	New(net.Addr) (net.PacketConn, error)
}

type udpConnFactory struct{}

func (f *udpConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	return net.ListenUDP("udp", nil)
}

// TLSConfig contains the TLS configuration fields that we want to expose to the user.
type TLSConfig struct {
	ServerName            string
	InsecureSkipVerify    bool
	VerifyPeerCertificate func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error
	RootCAs               *x509.CertPool
	GetClientCertificate  func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	ECHConfigList         []byte
}

// QUICConfig contains the QUIC configuration fields that we want to expose to the user.
type QUICConfig struct {
	InitialStreamReceiveWindow     uint64
	MaxStreamReceiveWindow         uint64
	InitialConnectionReceiveWindow uint64
	MaxConnectionReceiveWindow     uint64
	MaxIdleTimeout                 time.Duration // Chrome parroting pins this to 30s unless disabled.
	KeepAlivePeriod                time.Duration // Zero selects 10s. QUIC caps the interval at half the negotiated idle timeout.
	DisablePathMTUDiscovery        bool          // The server may still override this to true on unsupported platforms.
	DisableGSO                     bool
	DisableChromeParrot            bool // Chrome QUIC fingerprint parroting is on by default.
}

// ValidateIdleSettings checks the configured durations before a caller opens a socket.
func (q QUICConfig) ValidateIdleSettings() error {
	if idle := q.MaxIdleTimeout; idle != 0 && (idle < 4*time.Second || idle > 120*time.Second) {
		return errors.ConfigError{Field: "QUICConfig.MaxIdleTimeout", Reason: "must be between 4s and 120s"}
	}
	if period := q.KeepAlivePeriod; period != 0 && (period < 2*time.Second || period > 60*time.Second) {
		return errors.ConfigError{Field: "QUICConfig.KeepAlivePeriod", Reason: "must be between 2s and 60s"}
	}
	return nil
}

type CongestionConfig struct {
	Type       string
	BBRProfile string
}

// BandwidthConfig describes the maximum bandwidth that the server can use, in bytes per second.
type BandwidthConfig struct {
	MaxTx                   uint64
	MaxRx                   uint64
	DisableLossCompensation bool
}
