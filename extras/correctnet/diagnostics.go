package correctnet

import "sync/atomic"

// DiagnosticSnapshot 仅包含自动选择监听网络时的地址族判断结果。各计数独立采样。
type DiagnosticSnapshot struct {
	Wildcard uint64
	IPv4     uint64
	IPv6     uint64
}

type counters struct {
	wildcard atomic.Uint64
	ipv4     atomic.Uint64
	ipv6     atomic.Uint64
}

var diagnostics atomic.Pointer[counters]

// SetDiagnosticsEnabled 控制本包的进程级计数。默认关闭，关闭时丢弃本轮数据。
func SetDiagnosticsEnabled(enabled bool) {
	if !enabled {
		diagnostics.Store(nil)
	} else if diagnostics.Load() == nil {
		diagnostics.CompareAndSwap(nil, new(counters))
	}
}

// Diagnostics 返回计数副本，未启用时返回零值。
func Diagnostics() DiagnosticSnapshot {
	d := diagnostics.Load()
	if d == nil {
		return DiagnosticSnapshot{}
	}
	return DiagnosticSnapshot{
		Wildcard: d.wildcard.Load(),
		IPv4:     d.ipv4.Load(),
		IPv6:     d.ipv6.Load(),
	}
}
