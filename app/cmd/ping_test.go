package cmd

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
)

func TestPingTargetForLog(t *testing.T) {
	t.Parallel()
	if pingTargetForLog("[::1]:443") != "[::1]:443" {
		t.Error("普通目标地址应保持不变")
	}
	for _, raw := range []string{"hy2://private@example.invalid/?token=private", "token=private", "user:private@host:443", "private\n:443", "token=private:443"} {
		if pingTargetForLog(raw) != "已隐藏" {
			t.Error("疑似包含凭据的目标地址应隐藏")
		}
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

type diagnosticTestClient struct {
	client.Client
	dial  func() (net.Conn, error)
	close func()
}

func (c diagnosticTestClient) TCP(string) (net.Conn, error) { return c.dial() }

func (c diagnosticTestClient) Close() error {
	c.close()
	return nil
}

func TestPingDiagnosticCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		closed := make(chan struct{})
		c := diagnosticTestClient{
			dial: func() (net.Conn, error) {
				<-closed
				return nil, net.ErrClosed
			},
			close: func() { close(closed) },
		}
		err := withDiagnosticClient(ctx, c, func(_ context.Context, c client.Client) error {
			_, err := c.TCP("example.invalid:443")
			return err
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked dial returned %v", err)
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	closed := 0
	c := diagnosticTestClient{close: func() { closed++ }}
	err := withDiagnosticClient(ctx, c, func(context.Context, client.Client) error {
		t.Fatal("started a canceled command")
		return nil
	})
	if err != context.Canceled || closed != 1 {
		t.Fatalf("pre-cancel returned %v, closed %d times", err, closed)
	}
}

func TestPingRejectsNonpositiveTimeout(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"0", "-1s"} {
		t.Run(value, func(t *testing.T) {
			cmd := &cobra.Command{}
			initNetworkDiagnosticFlags(cmd)
			if err := cmd.Flags().Set("timeout", value); err != nil {
				t.Fatal(err)
			}
			if err := runNetworkDiagnostic(cmd, zap.NewNop(), nil, nil); err == nil {
				t.Fatal("invalid timeout was accepted")
			}
		})
	}
}

func TestPingSummaryJSON(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := writeDiagnosticJSON(&buf, summarizePing(2, -1, 4), context.DeadlineExceeded); err != nil {
		t.Fatal(err)
	}
	if buf.String() != `{"status":"timeout","stats":{"count":2,"min_ns":2,"average_ns":3,"max_ns":4}}`+"\n" {
		t.Fatalf("unexpected summary %s", buf.String())
	}
}
