package mimic

import (
	"slices"
	"strings"
	"testing"
)

type configSummary struct {
	Enabled       bool
	AutoInterface bool
	XDPMode       string
	CustomPath    bool
	ExtraArgCount int
	Issue         string
}

// Inspect syntax only. Never probe routes, look up a binary, or include
// interface names, paths or arbitrary arguments in diagnostics.
func summarizeConfig(cfg Config) configSummary {
	if !cfg.Enabled {
		return configSummary{}
	}
	s := configSummary{
		Enabled:       true,
		AutoInterface: cfg.Interface == "",
		CustomPath:    cfg.Path != "",
		ExtraArgCount: len(cfg.ExtraArgs),
	}
	// Linux interface names must fit in 16 bytes including the terminator.
	if name := cfg.Interface; len(name) >= 16 || name == "." || name == ".." ||
		strings.ContainsAny(name, "/:\x00 \t\n\r\v\f") {
		s.Issue = "invalid_interface"
		return s
	}
	switch cfg.XDPMode {
	case "":
		s.XDPMode = "auto"
	case "native", "skb":
		s.XDPMode = cfg.XDPMode
	default:
		s.Issue = "invalid_xdp_mode"
	}
	return s
}

func TestSummarizeConfig(t *testing.T) {
	args := []string{"--keepalive", "10"}
	for _, tc := range []struct {
		name string
		cfg  Config
		want configSummary
	}{
		{"disabled", Config{Interface: "bad/name", XDPMode: "bad", ExtraArgs: args}, configSummary{}},
		{"defaults", Config{Enabled: true}, configSummary{Enabled: true, AutoInterface: true, XDPMode: "auto"}},
		{
			"native",
			Config{Enabled: true, Interface: "enp0s3.10", XDPMode: "native", Path: "/custom/mimic", ExtraArgs: args},
			configSummary{Enabled: true, XDPMode: "native", CustomPath: true, ExtraArgCount: 2},
		},
		{
			"15 bytes",
			Config{Enabled: true, Interface: "abcdefghijklmno", XDPMode: "skb", ExtraArgs: args},
			configSummary{Enabled: true, XDPMode: "skb", ExtraArgCount: 2},
		},
		{
			"unknown mode",
			Config{Enabled: true, XDPMode: "unknown"},
			configSummary{Enabled: true, AutoInterface: true, Issue: "invalid_xdp_mode"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := summarizeConfig(tc.cfg); got != tc.want {
				t.Fatalf("summary = %+v, want %+v", got, tc.want)
			}
			if !slices.Equal(args, []string{"--keepalive", "10"}) {
				t.Fatal("inspection changed the shared arguments")
			}
		})
	}
}

func TestSummarizeConfigInvalidInterface(t *testing.T) {
	for _, tc := range []struct{ name, iface string }{
		{"current directory", "."},
		{"parent directory", ".."},
		{"path separator", "eth/0"},
		{"alias separator", "eth0:1"},
		{"space", "eth 0"},
		{"newline", "eth0\n"},
		{"NUL", "eth0\x00"},
		{"16 bytes", "abcdefghijklmnop"},
		{"multibyte overflow", strings.Repeat("é", 8)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := summarizeConfig(Config{Enabled: true, Interface: tc.iface})
			if got != (configSummary{Enabled: true, Issue: "invalid_interface"}) {
				t.Fatalf("unexpected summary: %+v", got)
			}
		})
	}
}

func TestStartDisabled(t *testing.T) {
	cfg := Config{Interface: "bad/name", Path: "/missing/mimic"}
	inst, err := Start(cfg, RoleClient, nil, nil, nil)
	if err != nil || inst != nil {
		t.Fatalf("disabled Start returned (%v, %v), want (nil, nil)", inst, err)
	}
	if err := inst.Close(); err != nil {
		t.Fatalf("closing disabled instance: %v", err)
	}
}
