package url

import (
	"reflect"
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

func TestRejectAmbiguousAuthority(t *testing.T) {
	for _, tc := range []struct{ name, authority string }{
		{"leading comma", "node.invalid:,1"},
		{"trailing comma", "node.invalid:1,"},
		{"empty segment", "node.invalid:1,,2"},
		{"extra dash", "node.invalid:1-2-3"},
		{"multiple ports", "node.invalid:1:2"},
		{"unexpected bracket", "node.invalid]:1"},
		{"nested bracket", "[[node.invalid]]:1"},
		{"encoded zone delimiter", "[node%25z%5D]:1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse("hy2://" + tc.authority); err == nil {
				t.Fatal("accepted ambiguous authority")
			}
		})
	}
}

func TestEscapedHopURLRoundTrip(t *testing.T) {
	const raw = "hy2://node.invalid:1,2-65535/a%2Fb?x=%2B+%26#%23"
	u, err := Parse(raw)
	if err != nil || u.Hostname() != "node.invalid" || u.Port() != "1,2-65535" ||
		u.Path != "/a/b" || u.Query().Get("x") != "+ &" || u.Fragment != "#" || u.String() != raw {
		t.Fatal("escaped components or port list changed")
	}
	for _, host := range []string{"node.invalid:1:2", "node.invalid:1,,2", "[node]:1:2"} {
		if name, port := splitHostPort(host); name != host || port != "" {
			t.Fatal("split an ambiguous authority")
		}
	}
}

func TestOptionalPortCompatibility(t *testing.T) {
	for _, tc := range []struct{ name, port string }{
		{"empty", ""},
		{"open start", "-123"},
		{"open end", "456-"},
		{"mixed", "-123,234,456-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "hy2://node.invalid:" + tc.port
			u, err := Parse(raw)
			if err != nil || u.Hostname() != "node.invalid" || u.Port() != tc.port || u.String() != raw {
				t.Fatal("optional port did not round trip")
			}
		})
	}
}

func TestScopedIPv6HopRoundTrip(t *testing.T) {
	const raw = "hy2://[fe80::1%25en0]:1,443-445,65535/?key=a%3Bb&key=%2B+%26#tag"
	u, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Hostname() != "fe80::1%en0" || u.Port() != "1,443-445,65535" || u.String() != raw {
		t.Fatalf("unexpected authority or encoding: %q", u)
	}
	if got := u.Query()["key"]; !reflect.DeepEqual(got, []string{"a;b", "+ &"}) {
		t.Fatalf("unexpected query values: %q", got)
	}
}

func TestParseQueryPreservesFirstError(t *testing.T) {
	for _, tc := range []struct{ name, bad string }{
		{"key", "%zz=x"},
		{"value", "bad=%zz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseQuery("a=1&" + tc.bad + "&b=2;3&&%61=4&flag")
			if err != EscapeError("%zz") {
				t.Errorf("first error = %v, want invalid escape %%zz", err)
			}
			want := Values{"a": {"1", "4"}, "flag": {""}}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("values = %v, want %v", got, want)
			}
		})
	}
}
