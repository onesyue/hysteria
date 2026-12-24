package cmd

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/outbounds/speedtest"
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

func TestSpeedtestModeBoundaries(t *testing.T) {
	t.Parallel()
	skipped := speedtestOptions{duration: time.Second}
	if skipped.validate(false) == nil {
		t.Fatal("accepted a speed test with both directions skipped")
	}
	for _, tt := range []struct {
		name      string
		sizeBased bool
		size      uint32
		duration  time.Duration
		valid     bool
	}{
		{"zero duration", false, 1, 0, false},
		{"negative duration", false, 0, -1, false},
		{"zero size", true, 0, time.Second, false},
		{"size ignores duration", true, 1, -1, true},
		{"time ignores size", false, 1, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := speedtestOptions{size: tt.size, duration: tt.duration, download: true}
			err := opts.validate(tt.sizeBased)
			if (err == nil) != tt.valid {
				t.Fatalf("unexpected validation result %v", err)
			}
			if tt.valid && ((opts.size > 0) != tt.sizeBased || (opts.duration > 0) == tt.sizeBased) {
				t.Fatal("selected the wrong transfer mode")
			}
		})
	}
}

func TestSpeedtestSummary(t *testing.T) {
	t.Parallel()
	opts := speedtestOptions{size: 128, download: true, upload: true}
	c := diagnosticTestClient{dial: func() (net.Conn, error) { return speedtest.NewServerConn(), nil }}
	var stats speedtestSummary
	if err := opts.run(t.Context(), c, zap.NewNop(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Download == nil || stats.Upload == nil || stats.Download.Bytes != 128 || stats.Upload.Bytes != 128 {
		t.Fatal("missing final transfer totals")
	}

	var buf bytes.Buffer
	stats = speedtestSummary{Download: &speedtestStats{Bytes: 128}}
	if err := writeDiagnosticJSON(&buf, stats, nil); err != nil {
		t.Fatal(err)
	}
	if buf.String() != `{"status":"ok","stats":{"download":{"bytes":128,"elapsed_ns":0,"bytes_per_second":0}}}`+"\n" {
		t.Fatalf("unexpected summary %s", buf.String())
	}
}

func TestSpeedtestCancelBlockedTransfer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		conn, peer := net.Pipe()
		defer peer.Close()
		dials := 0
		c := diagnosticTestClient{
			dial:  func() (net.Conn, error) { dials++; return conn, nil },
			close: func() { _ = conn.Close() },
		}
		go func() {
			var b [1]byte
			_, _ = peer.Read(b[:])
			cancel()
		}()
		var stats speedtestSummary
		err := withDiagnosticClient(ctx, c, func(ctx context.Context, c client.Client) error {
			return (speedtestOptions{size: 128, download: true, upload: true}).run(ctx, c, zap.NewNop(), &stats)
		})
		if !errors.Is(err, context.Canceled) || dials != 1 || stats != (speedtestSummary{}) {
			t.Fatalf("cancellation returned %v after %d dials, stats %+v", err, dials, stats)
		}
	})
}
