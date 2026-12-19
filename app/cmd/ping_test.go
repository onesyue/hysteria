package cmd

import (
	"math"
	"slices"
	"testing"
	"time"
)

func TestPingTargetForLog(t *testing.T) {
	t.Parallel()
	if pingTargetForLog("[::1]:443") != "[::1]:443" {
		t.Error("普通目标地址应保持不变")
	}
	if pingTargetForLog("hy2://private@example.invalid/?token=private") != "已隐藏" {
		t.Error("疑似分享链接的目标地址应隐藏")
	}
}

func TestPingStats(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		samples []time.Duration
		want    pingStats
	}{
		{"empty", nil, pingStats{}},
		{"invalid", []time.Duration{-1}, pingStats{}},
		{"one", []time.Duration{time.Second}, pingStats{1, time.Second, time.Second, time.Second}},
		{"mixed", []time.Duration{5, -1, 0, 4}, pingStats{3, 0, 3, 5}},
		{"fractional", []time.Duration{2, 3}, pingStats{2, 2, 2, 3}},
		{"large", []time.Duration{math.MaxInt64, math.MaxInt64}, pingStats{2, math.MaxInt64, math.MaxInt64, math.MaxInt64}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := slices.Clone(tt.samples)
			if got := summarizePing(tt.samples...); got != tt.want {
				t.Errorf("延迟摘要为 %+v，期望 %+v", got, tt.want)
			}
			if !slices.Equal(tt.samples, before) {
				t.Error("延迟摘要修改了输入样本")
			}
		})
	}
}
