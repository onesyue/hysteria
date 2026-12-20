package realm

import "sync/atomic"

// DiagnosticSnapshot 仅包含打洞连接的分流结果及打洞与 STUN 请求的发送结果。各计数独立采样。
type DiagnosticSnapshot struct {
	Forwarded       uint64
	PunchQueued     uint64
	PunchDropped    uint64
	STUNQueued      uint64
	STUNDropped     uint64
	ReadErrors      uint64
	PunchSent       uint64
	PunchSendErrors uint64
	STUNSent        uint64
	STUNSendErrors  uint64
}

type counters struct {
	forwarded       atomic.Uint64
	punchQueued     atomic.Uint64
	punchDropped    atomic.Uint64
	stunQueued      atomic.Uint64
	stunDropped     atomic.Uint64
	readErrors      atomic.Uint64
	punchSent       atomic.Uint64
	punchSendErrors atomic.Uint64
	stunSent        atomic.Uint64
	stunSendErrors  atomic.Uint64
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
		Forwarded:       d.forwarded.Load(),
		PunchQueued:     d.punchQueued.Load(),
		PunchDropped:    d.punchDropped.Load(),
		STUNQueued:      d.stunQueued.Load(),
		STUNDropped:     d.stunDropped.Load(),
		ReadErrors:      d.readErrors.Load(),
		PunchSent:       d.punchSent.Load(),
		PunchSendErrors: d.punchSendErrors.Load(),
		STUNSent:        d.stunSent.Load(),
		STUNSendErrors:  d.stunSendErrors.Load(),
	}
}
