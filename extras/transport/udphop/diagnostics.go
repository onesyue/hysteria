package udphop

import "sync/atomic"

// DiagnosticSnapshot 仅包含跳端口接收队列、底层读取、写入和切换结果。各计数独立采样。
type DiagnosticSnapshot struct {
	Queued       uint64
	QueueFull    uint64
	Oversized    uint64
	ReadTimeouts uint64
	ReadErrors   uint64
	Written      uint64
	WriteErrors  uint64
	Hops         uint64
	HopErrors    uint64
}

type counters struct {
	queued       atomic.Uint64
	queueFull    atomic.Uint64
	oversized    atomic.Uint64
	readTimeouts atomic.Uint64
	readErrors   atomic.Uint64
	written      atomic.Uint64
	writeErrors  atomic.Uint64
	hops         atomic.Uint64
	hopErrors    atomic.Uint64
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
		Queued:       d.queued.Load(),
		QueueFull:    d.queueFull.Load(),
		Oversized:    d.oversized.Load(),
		ReadTimeouts: d.readTimeouts.Load(),
		ReadErrors:   d.readErrors.Load(),
		Written:      d.written.Load(),
		WriteErrors:  d.writeErrors.Load(),
		Hops:         d.hops.Load(),
		HopErrors:    d.hopErrors.Load(),
	}
}
