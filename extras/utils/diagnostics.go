package utils

import "sync/atomic"

// DiagnosticSnapshot 仅包含端口集合的解析结果，单个与多个按归并后的区间数划分。各计数独立采样。
type DiagnosticSnapshot struct {
	Invalid  uint64
	Wildcard uint64
	Single   uint64
	Multiple uint64
}

type counters struct {
	invalid  atomic.Uint64
	wildcard atomic.Uint64
	single   atomic.Uint64
	multiple atomic.Uint64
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
		Invalid:  d.invalid.Load(),
		Wildcard: d.wildcard.Load(),
		Single:   d.single.Load(),
		Multiple: d.multiple.Load(),
	}
}
