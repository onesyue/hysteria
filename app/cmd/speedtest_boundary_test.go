package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"

	hyErrors "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/outbounds/speedtest"
)

func TestSpeedtestDialFailure(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		cancel bool
		err    error
		want   string
	}{
		{"cancel during dial", true, errors.New("private"), context.Canceled.Error()},
		{"transport timeout", false, fmt.Errorf("private: %w", os.ErrDeadlineExceeded), context.DeadlineExceeded.Error()},
		{"server rejection", false, fmt.Errorf("private: %w", &hyErrors.DialError{Message: "private"}), "failed to connect (server may not support speed test)"},
		{"other failure", false, errors.New("private"), "failed to connect"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()
			c := diagnosticTestClient{dial: func() (net.Conn, error) {
				if tt.cancel {
					cancel()
				}
				return conn, tt.err
			}}
			opts := speedtestOptions{size: 1, download: true}
			var stats speedtestSummary
			err := opts.run(ctx, c, zap.NewNop(), &stats)
			if err == nil || err.Error() != tt.want || stats != (speedtestSummary{}) {
				t.Fatalf("错误分类或统计异常，得到 %v，%+v", err, stats)
			}
			if err := peer.SetReadDeadline(time.Now()); err == nil {
				t.Fatal("拨号失败时没有释放连接")
			}
		})
	}
}

func TestSpeedtestUploadTimeoutKeepsDownload(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		conn, peer := net.Pipe()
		defer peer.Close()
		// A broken cancellation path must fail the test instead of hanging it.
		fallback := time.AfterFunc(2*time.Second, func() { _ = peer.Close() })
		defer fallback.Stop()
		dials := 0
		c := diagnosticTestClient{dial: func() (net.Conn, error) {
			dials++
			if dials == 1 {
				return speedtest.NewServerConn(), nil
			}
			return conn, nil
		}}
		var stats speedtestSummary
		start := time.Now()
		opts := speedtestOptions{size: 128, download: true, upload: true}
		err := opts.run(ctx, c, zap.NewNop(), &stats)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("上传未按时退出，耗时 %v，错误为 %v", time.Since(start), err)
		}
		if stats.Download == nil || stats.Download.Bytes != 128 || stats.Upload != nil || dials != 2 {
			t.Fatal("超时后应只保留已完成的下载结果")
		}
	})
}

// Cancel just as the speed test switches from negotiation to timed I/O.
type cancelOnDeadlineConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c cancelOnDeadlineConn) SetReadDeadline(d time.Time) error {
	c.cancel()
	synctest.Wait()
	return c.Conn.SetReadDeadline(d)
}

func (c cancelOnDeadlineConn) SetWriteDeadline(d time.Time) error {
	c.cancel()
	synctest.Wait()
	return c.Conn.SetWriteDeadline(d)
}

func TestSpeedtestCancelAtTimedTransfer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		download bool
	}{
		{"download", true},
		{"upload", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				conn, peer := net.Pipe()
				defer peer.Close()
				go func() {
					// Accept the five-byte request, then stall the transfer.
					var req [5]byte
					if _, err := io.ReadFull(peer, req[:]); err == nil {
						_, _ = peer.Write([]byte{0, 0, 0})
					}
				}()
				c := diagnosticTestClient{dial: func() (net.Conn, error) {
					return cancelOnDeadlineConn{conn, cancel}, nil
				}}
				start := time.Now()
				opts := speedtestOptions{duration: time.Minute}
				stats, err := opts.runSingleTest(ctx, c, zap.NewNop(), tt.download)
				if !errors.Is(err, context.Canceled) || stats != nil || time.Since(start) != 0 {
					t.Fatalf("计时阶段覆盖了取消信号，耗时 %v，错误为 %v", time.Since(start), err)
				}
			})
		})
	}
}
