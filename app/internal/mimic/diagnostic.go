package mimic

// Diagnostic describes a Mimic profile. Only recognized XDP mode names are
// safe to include. Paths, interface names and extra arguments are private.
type Diagnostic struct {
	Enabled       bool
	HasInterface  bool
	HasPath       bool
	XDPMode       string
	ValidXDPMode  bool
	ExtraArgCount int
}

// Diagnose inspects configuration only. It does not look up an executable,
// resolve an interface or start Mimic.
func (c Config) Diagnose() Diagnostic {
	d := Diagnostic{
		Enabled:       c.Enabled,
		HasInterface:  c.Interface != "",
		HasPath:       c.Path != "",
		ExtraArgCount: len(c.ExtraArgs),
	}
	switch c.XDPMode {
	case "", "native", "skb":
		d.XDPMode = c.XDPMode
		d.ValidXDPMode = true
	}
	return d
}
