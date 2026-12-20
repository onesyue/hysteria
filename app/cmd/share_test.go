package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestDiagConfigError(t *testing.T) {
	t.Parallel()
	cause := errors.New("hy2://private%zz@127.0.0.1/")
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"field", configError{Field: "server", Err: cause}, "客户端配置项 server 无效"},
		{"unknown", cause, "客户端配置无效"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := diagnosticConfigError(tt.err)
			if got.Error() != tt.want || errors.Is(got, cause) {
				t.Error("配置诊断不应保留底层错误或输入内容")
			}
		})
	}
}

func TestShareDiagRedaction(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		raw  string
		want shareURISummary
	}{
		{
			"no auth", "hy2://example.invalid/#private",
			shareURISummary{RedactedURI: "hy2://***/"},
		},
		{
			"token", "hysteria2://private%40token@example.invalid:443?extra=private",
			shareURISummary{RedactedURI: "hysteria2://***@***/", HasAuth: true, HasPort: true},
		},
		{
			"all fields", "hy2://private:private@[::1]:443,9000-8000/?obfs=gecko&obfs-password=private&sni=private&insecure=1&pinSHA256=private&ech=private&private=private#private",
			shareURISummary{
				RedactedURI: "hy2://***@***/", HasAuth: true, HasPort: true, PortHopping: true,
				IPv6: true, HasObfs: true, HasSNI: true, Insecure: true, HasPin: true, HasECH: true,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := summarizeShareURI(tt.raw)
			if err != nil || got != tt.want {
				t.Error("分享链接的脱敏结果或字段摘要不符合预期")
			}
		})
	}
}

func TestShareRejectsMalformedURI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		uri  string
	}{
		{"wrong scheme", "https://private@127.0.0.1/"},
		{"missing authority", "hy2:///private"},
		{"query escape", "hy2://private@127.0.0.1/?sni=%zz"},
		{"partial query", "hy2://private@127.0.0.1/?sni=ok&bad=%"},
		{"invalid boolean", "hy2://private@127.0.0.1/?insecure=maybe"},
		{"user escape", "hy2://private%zz@127.0.0.1"},
		{"missing host", "hysteria2://private@:443/"},
		{"invalid IPv6", "hy2://private@[bad]:443/"},
		{"unbracketed IPv6", "hy2://private@::1/"},
		{"empty port", "hy2://private@127.0.0.1:/"},
		{"zero port", "hy2://private@127.0.0.1:0/"},
		{"port overflow", "hy2://private@127.0.0.1:65536/"},
		{"empty auth", "hy2://@127.0.0.1/"},
		{"duplicate security option", "hy2://private@127.0.0.1/?insecure=1&%69nsecure=0"},
		{"duplicate server name", "hy2://private@127.0.0.1/?sni=a&sni=b"},
		{"unicode space", "hy2://private@bad\u00a0host/"},
		{"invalid host encoding", "hy2://private@%ff/"},
		{"zero in range", "hy2://private@127.0.0.1:65535-0/"},
		{"zero in list", "hy2://private@127.0.0.1:443,0/"},
		{"overflow in range", "hy2://private@127.0.0.1:65535-65536/"},
		{"bad range", "hy2://private@127.0.0.1:443,80-/"},
		{"path", "hy2://private@127.0.0.1/unexpected"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			summary, err := summarizeShareURI(tt.uri)
			if err == nil || summary != (shareURISummary{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("错误链接的诊断应返回空摘要和脱敏错误")
			}
			got, err := buildShareURI(clientConfig{Server: tt.uri})
			if err == nil || got != "" {
				t.Fatal("错误链接不应生成分享内容")
			}
			if strings.Contains(err.Error(), "private") {
				t.Error("错误信息包含认证内容")
			}
		})
	}
}

func TestShareIPv6DefaultPort(t *testing.T) {
	t.Parallel()
	for _, server := range []string{"::1", "[::1]", "hy2://[::1]/"} {
		t.Run(server, func(t *testing.T) {
			got, err := buildShareURI(clientConfig{Server: server})
			if err != nil || got != "hysteria2://[::1]:443/" {
				t.Error("无端口的 IPv6 地址应带方括号和默认端口")
			}
		})
	}
}

func TestShareSpecialCharacters(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		auth string
	}{
		{"token", "口令@/?#% +&="},
		{"user and password", "用@户:口:令@/?#% +&="},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := clientConfig{Server: "127.0.0.1:443", Auth: tt.auth}
			c.Obfs.Type = "salamander"
			c.Obfs.Salamander.Password = "混淆 +&=?/#%25"
			c.TLS.SNI = "测试.example"
			uri, err := buildShareURI(c)
			if err != nil || strings.ContainsAny(uri, " #") || strings.Count(uri, "@") != 1 {
				t.Fatal("分享链接没有正确转义特殊字符")
			}
			parsed := clientConfig{Server: uri}
			if !parsed.parseURI() || parsed.Server != c.Server || parsed.Auth != c.Auth ||
				parsed.Obfs.Salamander.Password != c.Obfs.Salamander.Password || parsed.TLS.SNI != c.TLS.SNI {
				t.Fatal("导入分享链接后字段发生变化")
			}
			again, err := buildShareURI(clientConfig{Server: uri})
			if err != nil || again != uri {
				t.Error("重新分享链接时发生重复转义")
			}
		})
	}
}

func TestShareSummaryJSON(t *testing.T) {
	t.Parallel()
	stats, err := summarizeShareURI("hy2://private@private.invalid:1-65535/?sni=private&ext=a&ext=b#private")
	if err != nil || !stats.PortHopping || !stats.HasSNI {
		t.Fatal("valid port range or extension rejected")
	}
	for _, tt := range []struct {
		name   string
		err    error
		status string
	}{
		{"success", nil, "ok"},
		{"failure", errors.New("private"), "error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := writeDiagnosticJSON(&buf, stats, tt.err); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(buf.String(), "private") || !strings.Contains(buf.String(), `"status":"`+tt.status+`"`) ||
				!strings.Contains(buf.String(), `"redacted_uri":"hy2://***@***/"`) {
				t.Fatal("summary exposed an input or omitted the redacted URI or status")
			}
		})
	}
}
