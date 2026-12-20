package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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
	shareCmd.Flags().Bool("summary-json", false, "Print a redacted JSON summary instead of the URI or QR code")
	shareCmd.Flags().BoolVar(&noText, "notext", false, "do not show URI as text")
	shareCmd.Flags().BoolVar(&withQR, "qr", false, "show URI as QR code")
}

func runShareCmd(cmd *cobra.Command, args []string) {
	config, err := readDiagnosticConfig(defaultViper)
	if summary, _ := cmd.Flags().GetBool("summary-json"); summary {
		var stats shareURISummary
		if err == nil {
			// Inspect an input URI as supplied, without DNS, ECH file access or
			// re-encoding that might discard malformed or duplicate fields.
			raw := config.Server
			if !strings.Contains(raw, "://") {
				raw, err = buildShareURI(config)
			}
			if err == nil {
				stats, err = summarizeShareURI(raw)
			}
		}
		finishDiagnostic(cmd, stats, err)
		return
	}
	if err != nil {
		logger.Fatal(err.Error())
	}
	u, err := buildShareURI(config)
	if err != nil {
		logger.Fatal("生成分享链接失败", zap.Error(err))
	}
	if !noText {
		fmt.Fprintln(cmd.OutOrStdout(), u)
	}
	if withQR {
		utils.PrintQR(u)
	}
}

// The error text may contain credentials or peer-controlled data. Only a
// fixed status and the command's value-free summary belong in JSON.
func writeDiagnosticJSON(w io.Writer, stats any, err error) error {
	status := "ok"
	switch {
	case errors.Is(err, context.Canceled):
		status = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		status = "timeout"
	case err != nil:
		status = "error"
	}
	return json.NewEncoder(w).Encode(struct {
		Status string `json:"status"`
		Stats  any    `json:"stats"`
	}{status, stats})
}

// Callers supply only fixed messages or sanitized configuration errors.
func finishDiagnostic(cmd *cobra.Command, stats any, err error, fields ...zap.Field) {
	if summary, _ := cmd.Flags().GetBool("summary-json"); summary {
		if writeDiagnosticJSON(cmd.OutOrStdout(), stats, err) != nil {
			logger.Fatal("failed to write diagnostic summary")
		}
	}
	if errors.Is(err, context.Canceled) {
		logger.Info("received signal, shutting down gracefully")
	} else if err != nil {
		logger.Fatal(err.Error(), fields...)
	}
}

// Parser errors may quote the configuration, including authentication values.
func readDiagnosticConfig(v *viper.Viper) (clientConfig, error) {
	if err := v.ReadInConfig(); err != nil {
		return clientConfig{}, errors.New("读取客户端配置失败")
	}
	var config clientConfig
	if err := v.Unmarshal(&config); err != nil {
		return clientConfig{}, errors.New("解析客户端配置失败")
	}
	return config, nil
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
	RedactedURI string `json:"redacted_uri"`
	HasAuth     bool   `json:"has_auth"`
	HasPort     bool   `json:"has_port"`
	PortHopping bool   `json:"port_hopping"`
	IPv6        bool   `json:"ipv6"`
	HasObfs     bool   `json:"has_obfs"`
	HasSNI      bool   `json:"has_sni"`
	Insecure    bool   `json:"insecure"`
	HasPin      bool   `json:"has_pin"`
	HasECH      bool   `json:"has_ech"`
}

// summarizeShareURI checks syntax without resolving names or loading client config.
// Neither parser errors nor URL.Redacted are safe here: both can contain secrets.
func summarizeShareURI(raw string) (shareURISummary, error) {
	u, err := url.Parse(raw)
	if err != nil || !utf8.ValidString(raw) || (u.Scheme != "hysteria2" && u.Scheme != "hy2") {
		return shareURISummary{}, errors.New("分享链接格式或协议无效")
	}
	if path := u.EscapedPath(); path != "" && path != "/" {
		return shareURISummary{}, errors.New("分享链接路径无效")
	}
	if u.User != nil && u.User.Username() == "" {
		if _, hasPassword := u.User.Password(); !hasPassword {
			return shareURISummary{}, errors.New("分享链接中的认证信息为空")
		}
	}
	host, port := u.Hostname(), u.Port()
	if !utf8.ValidString(host) || strings.IndexFunc(host, unicode.IsSpace) >= 0 || strings.IndexFunc(host, unicode.IsControl) >= 0 {
		return shareURISummary{}, errors.New("分享链接中的服务器地址无效")
	}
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
	// parseURI uses only the first value. Reject ambiguous settings before
	// they can be silently dropped, while allowing repeated extension keys.
	for _, key := range []string{"obfs", "obfs-password", "sni", "insecure", "pinSHA256", "ech"} {
		if len(q[key]) > 1 {
			return shareURISummary{}, errors.New("分享链接中的查询参数重复")
		}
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
