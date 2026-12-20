package tproxy

import (
	"testing"
	"time"
)

func TestCheckRules(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []Rule
		want  Posture
	}{
		{"empty", nil, Empty},
		{"network", []Rule{{"other", 1, 0}}, InvalidNetwork},
		{"negative", []Rule{{"udp", -1, 0}}, InvalidPort},
		{"ephemeral", []Rule{{"tcp", 0, 0}}, InvalidPort},
		{"overflow", []Rule{{"tcp", 65536, 0}}, InvalidPort},
		{"udp timeout", []Rule{{"udp", 1, -1}}, InvalidTimeout},
		{"tcp timeout", []Rule{{"tcp", 1, time.Second}}, InvalidTimeout},
		{"same listener", []Rule{{"udp", 1, 0}, {"udp", 1, time.Second}}, DuplicateRule},
		{"shared number", []Rule{{"tcp", 1, 0}, {"udp", 1, 0}, {"udp", 65535, time.Second}}, OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckRules(tc.rules); got != tc.want {
				t.Errorf("class = %s, want %s", got, tc.want)
			}
		})
	}
}
