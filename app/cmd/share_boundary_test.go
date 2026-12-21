package cmd

import (
	"strings"
	"testing"
)

func TestShareScopedIPv6(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, server, want string
	}{
		{"interface", "fe80::1%en0", "hysteria2://[fe80::1%25en0]:443/"},
		{"space in interface", "hy2://[fe80::1%25Ethernet%202]/", "hysteria2://[fe80::1%25Ethernet%202]:443/"},
		{"explicit port", "[fe80::1%Ethernet 2]:8443", "hysteria2://[fe80::1%25Ethernet%202]:8443/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildShareURI(clientConfig{Server: tt.server})
			if err != nil || got != tt.want {
				t.Fatalf("生成结果为 %q，错误为 %v", got, err)
			}
			if again, err := buildShareURI(clientConfig{Server: got}); err != nil || again != got {
				t.Error("重新分享时接口名或端口发生了变化")
			}
		})
	}
}

func TestShareOptionalFields(t *testing.T) {
	t.Parallel()
	c := clientConfig{Server: "hy2://[::1]:8443/?insecure=false&sni=&obfs=plain"}
	if got, err := buildShareURI(c); err != nil || got != "hysteria2://[::1]:8443/" {
		t.Fatal("空字段和默认值应省略")
	}

	c.Server = "[::1]:8443"
	c.Auth = ":密:@?#%2F/+"
	c.Obfs.Type = "Gecko"
	c.Obfs.Gecko.Password = "密钥: &+%2B/?#="
	c.TLS.PinSHA256 = "DE:AD-BE:EF"
	c.TLS.ECH = "AAj+DQAEAAAAAA=="
	c.TLS.Insecure = true
	uri, err := buildShareURI(c)
	if err != nil || !strings.Contains(uri, "ech=AAj%2BDQAEAAAAAA%3D%3D") {
		t.Fatal("未能转义 ECH 配置")
	}
	parsed := clientConfig{Server: uri}
	if !parsed.parseURI() || parsed.Server != c.Server || parsed.Auth != c.Auth ||
		parsed.Obfs.Type != "gecko" || parsed.Obfs.Gecko.Password != c.Obfs.Gecko.Password ||
		parsed.TLS.PinSHA256 != "deadbeef" || parsed.TLS.ECH != c.TLS.ECH || !parsed.TLS.Insecure {
		t.Fatal("重新导入后认证、混淆或 TLS 字段不匹配")
	}
	if again, err := buildShareURI(clientConfig{Server: uri}); err != nil || again != uri {
		t.Error("重新分享时可选字段发生了变化")
	}
}

func TestShareRejectsLossyOptions(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, query string
	}{
		{"unsupported obfuscation", "obfs=private"},
		{"missing password", "obfs=gecko"},
		{"short password", "obfs=salamander&obfs-password=abc"},
		{"orphan password", "obfs-password=private"},
		{"plain with password", "obfs=plain&obfs-password=private"},
		{"empty normalized pin", "pinSHA256=%3A--"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "hy2://private@[::1]:443/?" + tt.query
			if s, err := summarizeShareURI(raw); err == nil || s != (shareURISummary{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("无效参数应返回空摘要和脱敏错误")
			}
			if u, err := buildShareURI(clientConfig{Server: raw}); err == nil || u != "" || strings.Contains(err.Error(), "private") {
				t.Fatal("不应静默丢弃无效参数或泄露输入")
			}
		})
	}
	c := clientConfig{Server: "127.0.0.1", Auth: "private"}
	c.Obfs.Type = "private"
	if u, err := buildShareURI(c); err == nil || u != "" || strings.Contains(err.Error(), "private") {
		t.Error("配置中的未知混淆类型不应降级为明文")
	}
	c.Obfs.Type = ""
	c.TLS.PinSHA256 = ":-:"
	if u, err := buildShareURI(c); err == nil || u != "" {
		t.Error("不应生成空的证书指纹")
	}
}
