package mimic

import (
	"slices"
	"testing"
)

func TestConfigDiagnose(t *testing.T) {
	args := []string{"--token", "private-token"}
	for _, tt := range []struct {
		name string
		cfg  Config
		want Diagnostic
	}{
		{"disabled", Config{}, Diagnostic{ValidXDPMode: true}},
		{"automatic", Config{Enabled: true}, Diagnostic{Enabled: true, ValidXDPMode: true}},
		{"native", Config{Enabled: true, XDPMode: "native"}, Diagnostic{Enabled: true, XDPMode: "native", ValidXDPMode: true}},
		{
			"custom",
			Config{Enabled: true, Interface: "private-interface", Path: "/private/mimic", XDPMode: "skb", ExtraArgs: args},
			Diagnostic{Enabled: true, HasInterface: true, HasPath: true, XDPMode: "skb", ValidXDPMode: true, ExtraArgCount: 2},
		},
		{
			"unknown mode",
			Config{Enabled: true, XDPMode: "private-mode", ExtraArgs: args},
			Diagnostic{Enabled: true, ExtraArgCount: 2},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.cfg.Diagnose() != tt.want {
				t.Fatal("诊断结果不符或包含未脱敏的配置")
			}
			if !slices.Equal(args, []string{"--token", "private-token"}) {
				t.Fatal("诊断修改了额外参数")
			}
		})
	}
}
