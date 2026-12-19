package cmd

import (
	"testing"
	"time"
)

func TestSpeedtestStats(t *testing.T) {
	t.Parallel()
	stats := speedtestStats{Bytes: 250, Elapsed: 2 * time.Second}
	if got := stats.bytesPerSecond(); got != 125 {
		t.Errorf("每秒字节数为 %v，期望 125", got)
	}
	for _, tt := range []struct {
		name      string
		sizeBased bool
		size      uint32
		duration  time.Duration
		want      float64
	}{
		{"bytes", true, 1000, 0, 25},
		{"time", false, 0, 4 * time.Second, 50},
		{"zero bytes", true, 0, time.Second, 0},
		{"zero duration", false, 1000, 0, 0},
		{"negative duration", false, 0, -time.Second, 0},
		{"overrun", false, 0, time.Second, 100},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := stats.progress(tt.sizeBased, tt.size, tt.duration); got != tt.want {
				t.Errorf("进度为 %v，期望 %v", got, tt.want)
			}
		})
	}
}

func TestSpeedtestFormatSpeed(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		bytes    uint64
		elapsed  time.Duration
		useBytes bool
		want     string
	}{
		{"empty", 0, time.Second, false, "0.00 bps"},
		{"empty instant", 0, 0, true, "0.00 B/s"},
		{"instant", 5, 0, false, "0.00 bps"},
		{"negative duration", 5, -time.Second, true, "0.00 B/s"},
		{"exact threshold", 125, time.Second, false, "1000.00 bps"},
		{"bits", 1500, time.Second, false, "12.00 Kbps"},
		{"bytes", 1500, time.Second, true, "1.50 KB/s"},
		{"subsecond", 1000000, 500 * time.Millisecond, false, "16.00 Mbps"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatSpeed(tt.bytes, tt.elapsed, tt.useBytes); got != tt.want {
				t.Errorf("速率为 %q，期望 %q", got, tt.want)
			}
		})
	}
}
