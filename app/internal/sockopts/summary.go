package sockopts

// OptionSummary distinguishes an explicit zero value from an unset option.
type OptionSummary struct {
	Configured bool `json:"configured"`
	Supported  bool `json:"supported"`
}

type SocketOptionsSummary struct {
	BindInterface       OptionSummary `json:"bindInterface"`
	FirewallMark        OptionSummary `json:"fwmark"`
	FdControlUnixSocket OptionSummary `json:"fdControlUnixSocket"`
}

// Summary reports platform capabilities without opening a socket or retaining
// option values. A nil receiver has no configured options.
func (o *SocketOptions) Summary() SocketOptionsSummary {
	return SocketOptionsSummary{
		BindInterface:       OptionSummary{Configured: o != nil && o.BindInterface != nil, Supported: bindInterfaceFunc != nil},
		FirewallMark:        OptionSummary{Configured: o != nil && o.FirewallMark != nil, Supported: firewallMarkFunc != nil},
		FdControlUnixSocket: OptionSummary{Configured: o != nil && o.FdControlUnixSocket != nil, Supported: fdControlUnixSocketFunc != nil},
	}
}
