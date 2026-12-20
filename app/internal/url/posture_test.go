package url

import (
	"net/netip"
	"testing"
)

func TestCheckURL(t *testing.T) {
	const base = "hy2://node.invalid"
	literal := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: 1}).String()
	for _, tc := range []struct {
		name, raw string
		want      Posture
	}{
		{"empty", "", Empty},
		{"missing scheme", "//node.invalid", InvalidScheme},
		{"unknown scheme", "other://node.invalid", InvalidScheme},
		{"empty host", "hy2://:1", InvalidHost},
		{"space in host", "hy2://a b", InvalidHost},
		{"escaped percent in name", base + "%25x", InvalidHost},
		{"bracketed name", "hy2://[node.invalid]", InvalidHost},
		{"bracketed IPv4", "hy2://[192.0.2.1]:443", InvalidHost},
		{"empty zone", "hy2://[fe80::1%25]:443", InvalidHost},
		{"control in zone", "hy2://[fe80::1%25en\u00850]:443", InvalidHost},
		{"invalid host encoding", base + "%FF", InvalidHost},
		{"opaque", "hy2:opaque", InvalidHost},
		{"bad path escape", base + "/%a", InvalidEscape},
		{"bad host escape", base + "%2f", InvalidEscape},
		{"bad fragment escape", base + "#%xx", InvalidEscape},
		{"fragment control", base + "#\r", InvalidSyntax},
		{"partial query", base + "?a=b&x=%", InvalidQuery},
		{"query delimiter", base + "?a=b;c", InvalidQuery},
		{"bad separator", base + ":1,,2", InvalidPort},
		{"missing port", base + ":", InvalidPort},
		{"zero", base + ":0", InvalidPort},
		{"overflow", base + ":65536", InvalidPort},
		{"range overflow", base + ":1,2-65536", InvalidPort},
		{"reverse", base + ":2-1", InvalidPort},
		{"missing start", "hy2://[::1]:-443", InvalidPort},
		{"missing end in list", "hy2://[::1]:1,443-,65535", InvalidPort},
		{"zero in list", "hy2://[::1]:1-2,0", InvalidPort},
		{"upper boundary", "hy2://[::1]:1,65535-65535", OK},
		{"no port", base, OK},
		{"escaped delimiters", base + ":1,2-65535/a%2Fb?x=%26%2B#%23", OK},
		{"scoped literal", "hysteria2://[" + literal + "%25zone]:1,2-3", OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckURL(tc.raw); got != tc.want {
				t.Errorf("class = %s, want %s", got, tc.want)
			}
		})
	}
}
