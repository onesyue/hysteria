package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestPingWaitsForServerResponse(t *testing.T) {
	t.Parallel()
	config := clientConfig{Server: "[::1]:443", FastOpen: true}
	hyConfig, err := diagnosticClientConfig(&config)
	if err != nil {
		t.Fatal(err)
	}
	if hyConfig.FastOpen {
		t.Fatal("探测必须等待服务端确认连接")
	}
}

func TestPingDiagnosticFailure(t *testing.T) {
	t.Parallel()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tt := range []struct {
		name   string
		ctx    context.Context
		cause  error
		want   error
		status string
	}{
		{"transport timeout", t.Context(), os.ErrDeadlineExceeded, context.DeadlineExceeded, "timeout"},
		{"cancellation wins", canceled, os.ErrDeadlineExceeded, context.Canceled, "canceled"},
		{"server error", t.Context(), errors.New("private"), nil, "error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := diagnosticFailure(tt.ctx, fmt.Errorf("private: %w", tt.cause), "连接失败")
			if tt.want != nil && err != tt.want || tt.want == nil && err.Error() != "连接失败" {
				t.Fatalf("未得到预期的脱敏错误，得到 %v", err)
			}
			var buf bytes.Buffer
			if err := writeDiagnosticJSON(&buf, summarizePing(0), err); err != nil {
				t.Fatal(err)
			}
			want := `{"status":"` + tt.status + `","stats":{"count":1,"min_ns":0,"average_ns":0,"max_ns":0}}` + "\n"
			if buf.String() != want {
				t.Fatalf("零时长探测摘要异常，得到 %s", buf.String())
			}
		})
	}
}
