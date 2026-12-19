package url

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	type args struct {
		rawURL string
	}
	tests := []struct {
		name    string
		args    args
		want    *URL
		wantErr bool
	}{
		{
			name: "no port",
			args: args{
				rawURL: "hysteria2://ganggang@icecreamsogood/",
			},
			want: &URL{
				Scheme: "hysteria2",
				User:   User("ganggang"),
				Host:   "icecreamsogood",
				Path:   "/",
			},
		},
		{
			name: "single port",
			args: args{
				rawURL: "hysteria2://yesyes@icecreamsogood:8888/",
			},
			want: &URL{
				Scheme: "hysteria2",
				User:   User("yesyes"),
				Host:   "icecreamsogood:8888",
				Path:   "/",
			},
		},
		{
			name: "multi port",
			args: args{
				rawURL: "hysteria2://darkness@laplus.org:8888,9999,11111/",
			},
			want: &URL{
				Scheme: "hysteria2",
				User:   User("darkness"),
				Host:   "laplus.org:8888,9999,11111",
				Path:   "/",
			},
		},
		{
			name: "range port",
			args: args{
				rawURL: "hysteria2://darkness@laplus.org:8888-9999/",
			},
			want: &URL{
				Scheme: "hysteria2",
				User:   User("darkness"),
				Host:   "laplus.org:8888-9999",
				Path:   "/",
			},
		},
		{
			name: "both",
			args: args{
				rawURL: "hysteria2://gawr:gura@atlantis.moe:443,7788-8899,10010/",
			},
			want: &URL{
				Scheme: "hysteria2",
				User:   UserPassword("gawr", "gura"),
				Host:   "atlantis.moe:443,7788-8899,10010",
				Path:   "/",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.args.rawURL)
			if (err != nil) != tt.wantErr {
				t.Errorf("Parse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Parse() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestServerAuthority(t *testing.T) {
	for _, tt := range []struct {
		name, authority, hostname, port string
	}{
		{"IPv6 default", "[2001:db8::1]", "2001:db8::1", ""},
		{"legacy IPv6", "2001:db8::1", "2001:db8::1", ""},
		{"legacy IPv6 loopback", "::1", "::1", ""},
		{"IPv6 maximum", "[::1]:65535", "::1", "65535"},
		{"zoned hopping", "[fe80::1%25en0]:1,65535-65000", "fe80::1%en0", "1,65535-65000"},
		{"zero and padding", "host:0,00443", "host", "0,00443"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "hy2://" + tt.authority + "/"
			u, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if u.Hostname() != tt.hostname || u.Port() != tt.port || u.String() != raw {
				t.Fatal("主机名、端口或链接往返结果不符")
			}
		})
	}
}

func TestMalformedServerURL(t *testing.T) {
	for _, raw := range []string{
		"hy2:opaque", "hysteria2:///path", "hy2://user@:443",
		"hy2://[::1", "hy2://[]:1", "hy2://[not-ip]:443", "hy2://[::1]]:443",
		"hy2://[fe80::1%25]:80", "hy2://[fe80::1%25zone%5D]:443", "hy2://host:80:443",
		"hy2://2001:db8::1:65536", "hy2://2001:db8::1:443,444",
		"hy2://host:", "hy2://host:65536", "hy2://[::1]:443,1-65536",
		"hy2://host:1,,2", "hy2://host:1,", "hy2://host:-1", "hy2://host:1-",
		"hy2://host:1-2-3", "hy2://host:999999999999999999999999",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := Parse(raw); err == nil {
				t.Fatal("未拒绝格式无效的服务器链接")
			}
		})
	}
}

func TestBareIPv6HasNoPort(t *testing.T) {
	u := URL{Host: "2001:db8::443"}
	if u.Hostname() != u.Host || u.Port() != "" {
		t.Fatal("将 IPv6 地址尾段误判为端口")
	}
}

func TestDiagnose(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  string
		want Diagnostic
	}{
		{"username token", "hy2://private-token@example.com/", Diagnostic{Valid: true, HasUserinfo: true}},
		{
			"credentials and query", "hysteria2://name:p%40ss@[::1]:443,500-600/private?auth=secret&obfs-password=key#label",
			Diagnostic{Valid: true, HasUserinfo: true, HasPassword: true, HasObfsPassword: true, HasQuery: true, IPv6: true, HasPort: true, PortHopping: true},
		},
		{"empty passwords", "hy2://name:@host?obfs%2Dpassword=", Diagnostic{Valid: true, HasUserinfo: true, HasPassword: true, HasObfsPassword: true, HasQuery: true}},
		{"no credentials", "hy2://example.com:443", Diagnostic{Valid: true, HasPort: true}},
		{"bare IPv6", "hysteria2://::1/", Diagnostic{Valid: true, IPv6: true}},
		{"bad authority", "hy2://private-token@[::1]:bad?auth=secret", Diagnostic{}},
		{"bad escape", "hy2://user:%zz@example.com", Diagnostic{}},
		{"bad query", "hy2://example.com?auth=secret%zz", Diagnostic{}},
		{"relative", "private-token", Diagnostic{}},
		{"wrong scheme", "https://user:pass@example.com", Diagnostic{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Diagnose(tt.raw); got != tt.want {
				t.Fatalf("诊断结果为 %+v，预期为 %+v", got, tt.want)
			}
		})
	}
}

func TestRedacted(t *testing.T) {
	if (*URL)(nil).Redacted() != "" {
		t.Fatal("空链接不应有输出")
	}
	if (&URL{Host: "private:private@host"}).Redacted() != "" {
		t.Fatal("不应输出包含凭据的主机字段")
	}
	for _, tt := range []struct {
		name, raw, want string
	}{
		{"token", "hy2://private%40token@host/?auth=private", "hy2://xxxxx@host"},
		{"password", "hysteria2://name:p%40ss@[::1]:443,500-600/private?obfs-password=key&token=value#label", "hysteria2://xxxxx@[::1]:443,500-600"},
		{"broken query", "hy2://host?auth=%zz&password=private", "hy2://host"},
		{"opaque", "custom:private-token?auth=private", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u, err := Parse(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			before := u.String()
			if u.Redacted() != tt.want || u.String() != before {
				t.Fatal("脱敏结果有误或原链接被修改")
			}
		})
	}
}

func TestParseErrorRedaction(t *testing.T) {
	for _, tt := range []struct{ name, raw string }{
		{"credentials", "hy2://private:private@[::1]:private?auth=private"},
		{"escape", "hy2://private:%zz@host"},
		{"host", "hy2://private@bad host"},
		{"zone", "hy2://private@fe80::1%25eth0:443"},
		{"path", "hy2://private@host/%zz"},
		{"fragment", "hy2://private@host/#%zz"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, parseURL := range []func(string) (*URL, error){Parse, ParseRequestURI} {
				_, err := parseURL(tt.raw)
				if err == nil {
					t.Fatal("未拒绝无效链接")
				}
				data, marshalErr := json.Marshal(err)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				for _, msg := range []string{err.Error(), fmt.Sprintf("%#v", err), string(data)} {
					if strings.Contains(msg, "private") || strings.Contains(msg, "%zz") {
						t.Fatal("错误信息包含原始输入")
					}
				}
			}
		})
	}
}
