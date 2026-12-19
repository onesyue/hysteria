package cmd

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/app/v2/internal/url"
	"github.com/apernet/hysteria/app/v2/internal/utils"
	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

var (
	noText bool
	withQR bool
)

// shareCmd represents the share command
var shareCmd = &cobra.Command{
	Use:   "share",
	Short: "Generate share URI",
	Long:  "Generate a hysteria2:// URI from a client config for sharing",
	Run:   runShareCmd,
}

func init() {
	initShareFlags()
	rootCmd.AddCommand(shareCmd)
}

func initShareFlags() {
	shareCmd.Flags().BoolVar(&noText, "notext", false, "do not show URI as text")
	shareCmd.Flags().BoolVar(&withQR, "qr", false, "show URI as QR code")
}

func runShareCmd(cmd *cobra.Command, args []string) {
	runShare(defaultViper)
}

func runShare(v *viper.Viper) {
	u, err := buildShareURI(readDiagnosticConfig(v))
	if err != nil {
		logger.Fatal("生成分享链接失败", zap.Error(err))
	}

	if !noText {
		fmt.Println(u)
	}
	if withQR {
		utils.PrintQR(u)
	}
}

// Parser errors may quote the configuration, including authentication values.
func readDiagnosticConfig(v *viper.Viper) clientConfig {
	if err := v.ReadInConfig(); err != nil {
		logger.Fatal("读取客户端配置失败")
	}
	var config clientConfig
	if err := v.Unmarshal(&config); err != nil {
		logger.Fatal("解析客户端配置失败")
	}
	return config
}

// Keep the field name supplied by Config, never the underlying error or its values.
func diagnosticConfigError(err error) error {
	var cfgErr configError
	if errors.As(err, &cfgErr) {
		return fmt.Errorf("客户端配置项 %s 无效", cfgErr.Field)
	}
	return errors.New("客户端配置无效")
}

func buildShareURI(config clientConfig) (string, error) {
	// Validate before Config parses the URI and silently drops malformed query fields.
	if strings.Contains(config.Server, "://") {
		summary, err := summarizeShareURI(config.Server)
		if err != nil {
			return "", err
		}
		if summary.IPv6 && !summary.HasPort {
			config.parseURI()
		}
	}
	// Config expects a bare IPv6 address or [address]:port. A URI needs brackets.
	host := config.Server
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		_, _, config.Server = parseServerAddrString(host)
	}
	if _, err := config.Config(); err != nil {
		return "", diagnosticConfigError(err)
	}
	uri := config.URI()
	if _, err := summarizeShareURI(uri); err != nil {
		return "", err
	}
	return uri, nil
}

// shareURISummary deliberately retains no input values beyond the allowed scheme.
type shareURISummary struct {
	RedactedURI string
	HasAuth     bool
	HasPort     bool
	PortHopping bool
	IPv6        bool
	HasObfs     bool
	HasSNI      bool
	Insecure    bool
	HasPin      bool
	HasECH      bool
}

// summarizeShareURI checks syntax without resolving names or loading client config.
// Neither parser errors nor URL.Redacted are safe here: both can contain secrets.
func summarizeShareURI(raw string) (shareURISummary, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "hysteria2" && u.Scheme != "hy2") {
		return shareURISummary{}, errors.New("分享链接格式或协议无效")
	}
	if path := u.EscapedPath(); path != "" && path != "/" {
		return shareURISummary{}, errors.New("分享链接路径无效")
	}
	host, port := u.Hostname(), u.Port()
	ipv6 := strings.HasPrefix(u.Host, "[")
	if ipv6 {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return shareURISummary{}, errors.New("分享链接中的 IPv6 地址无效")
		}
	} else if host == "" || strings.ContainsAny(host, "[]:") {
		return shareURISummary{}, errors.New("分享链接中的服务器地址无效")
	}
	if port != "" || strings.HasSuffix(u.Host, ":") {
		ports := eUtils.ParsePortUnion(port)
		if len(ports) == 0 || ports[0].Start == 0 {
			return shareURISummary{}, errors.New("分享链接中的端口无效")
		}
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return shareURISummary{}, errors.New("分享链接中的查询参数无效")
	}
	var insecure bool
	if q.Has("insecure") {
		insecure, err = strconv.ParseBool(q.Get("insecure"))
		if err != nil {
			return shareURISummary{}, errors.New("分享链接中的证书验证选项无效")
		}
	}
	redacted := u.Scheme + "://"
	if u.User != nil {
		redacted += "***@"
	}
	return shareURISummary{
		RedactedURI: redacted + "***/",
		HasAuth:     u.User != nil,
		HasPort:     port != "",
		PortHopping: isPortHoppingPort(port),
		IPv6:        ipv6,
		HasObfs:     q.Get("obfs") != "",
		HasSNI:      q.Get("sni") != "",
		Insecure:    insecure,
		HasPin:      q.Get("pinSHA256") != "",
		HasECH:      q.Get("ech") != "",
	}, nil
}
