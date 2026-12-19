// Package diagnostics 提供进程内的网络诊断计数。只统计固定类别，不采集地址、报文或错误内容。
package diagnostics

import (
	"sync"

	"github.com/apernet/hysteria/extras/v2/correctnet"
	"github.com/apernet/hysteria/extras/v2/realm"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
	"github.com/apernet/hysteria/extras/v2/utils"
)

// Snapshot 是各包计数的值副本。并发采样时各字段可能对应略有不同的时刻。
type Snapshot struct {
	Realm      realm.DiagnosticSnapshot
	UDPHop     udphop.DiagnosticSnapshot
	PortUnion  utils.DiagnosticSnapshot
	CorrectNet correctnet.DiagnosticSnapshot
}

var switchMu sync.Mutex

// SetEnabled 依次切换四个包的诊断开关。默认关闭，重复开启保留计数，关闭后清零。
func SetEnabled(enabled bool) {
	switchMu.Lock()
	defer switchMu.Unlock()
	realm.SetDiagnosticsEnabled(enabled)
	udphop.SetDiagnosticsEnabled(enabled)
	utils.SetDiagnosticsEnabled(enabled)
	correctnet.SetDiagnosticsEnabled(enabled)
}

// Read 获取快照，不清零计数。
func Read() Snapshot {
	return Snapshot{Realm: realm.Diagnostics(), UDPHop: udphop.Diagnostics(), PortUnion: utils.Diagnostics(), CorrectNet: correctnet.Diagnostics()}
}
