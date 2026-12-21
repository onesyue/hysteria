package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
	hyErrors "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	"github.com/apernet/hysteria/extras/v2/outbounds/speedtest"
)

var (
	skipDownload bool
	skipUpload   bool
	dataSize     uint32
	testDuration time.Duration
	useBytes     bool

	speedtestAddr = fmt.Sprintf("%s:%d", outbounds.SpeedtestDest, 0)
)

// speedtestCmd represents the speedtest command
var speedtestCmd = &cobra.Command{
	Use:   "speedtest",
	Short: "Speed test mode",
	Long:  "Perform a speed test through the proxy server. The server must have speed test support enabled.",
	Run:   runSpeedtestCmd,
}

func init() {
	initSpeedtestFlags()
	rootCmd.AddCommand(speedtestCmd)
}

func initSpeedtestFlags() {
	initNetworkDiagnosticFlags(speedtestCmd)
	speedtestCmd.Flags().BoolVar(&skipDownload, "skip-download", false, "Skip download test")
	speedtestCmd.Flags().BoolVar(&skipUpload, "skip-upload", false, "Skip upload test")
	speedtestCmd.Flags().DurationVar(&testDuration, "duration", 10*time.Second, "Duration for each direction in time-based mode")
	speedtestCmd.Flags().Uint32Var(&dataSize, "data-size", 0, "Data size in bytes (switches to size-based mode when set)")
	speedtestCmd.Flags().BoolVar(&useBytes, "use-bytes", false, "Use bytes per second instead of bits per second")
}

type speedtestOptions struct {
	size             uint32
	duration         time.Duration
	useBytes         bool
	download, upload bool
}

func (opts *speedtestOptions) validate(sizeBased bool) error {
	if !opts.download && !opts.upload {
		return errors.New("select at least one speed test direction")
	}
	if sizeBased {
		if opts.size == 0 {
			return errors.New("data size must be positive")
		}
		opts.duration = 0
	} else {
		if opts.duration <= 0 {
			return errors.New("duration must be positive")
		}
		opts.size = 0
	}
	return nil
}

type speedtestSummary struct {
	Download *speedtestStats `json:"download,omitempty"`
	Upload   *speedtestStats `json:"upload,omitempty"`
}

func runSpeedtestCmd(cmd *cobra.Command, args []string) {
	log := diagnosticLogger(cmd)
	log.Info("speed test mode")
	var summary speedtestSummary
	opts := speedtestOptions{
		size: dataSize, duration: testDuration, useBytes: useBytes,
		download: !skipDownload, upload: !skipUpload,
	}
	err := opts.validate(cmd.Flags().Changed("data-size"))
	if err == nil {
		err = runNetworkDiagnostic(cmd, log, func() {
			if opts.download {
				log.Info("performing download test")
			} else {
				log.Info("performing upload test")
			}
		}, func(ctx context.Context, c client.Client) error {
			return opts.run(ctx, c, log, &summary)
		})
	}
	if err == nil {
		log.Info("speed test complete")
	}
	finishDiagnostic(cmd, summary, err)
}

func (opts speedtestOptions) run(ctx context.Context, c client.Client, log *zap.Logger, summary *speedtestSummary) error {
	var err error
	if opts.download {
		summary.Download, err = opts.runSingleTest(ctx, c, log, true)
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.upload {
		if opts.download {
			log.Info("performing upload test")
		}
		summary.Upload, err = opts.runSingleTest(ctx, c, log, false)
	}
	return err
}

func (opts speedtestOptions) runSingleTest(ctx context.Context, c client.Client, log *zap.Logger, download bool) (*speedtestStats, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := "upload"
	if download {
		name = "download"
	}
	conn, err := c.TCP(speedtestAddr)
	if conn != nil {
		defer conn.Close()
	}
	if err != nil || conn == nil {
		message := "failed to connect"
		if hyErrors.Classify(err).Kind == hyErrors.KindDial {
			message = "failed to connect (server may not support speed test)"
		}
		return nil, diagnosticFailure(ctx, err, message)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Interrupt blocked requests and responses too, including the final
	// upload summary. Closing the QUIC stream must not race a Write.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	sc := &speedtest.Client{Conn: speedtestConn{Conn: conn, ctx: ctx}}
	// Progress runs on the reporter goroutine. Only the synchronous final
	// callback has authoritative totals, including the server's upload count.
	var progress, result speedtestStats
	cb := func(d time.Duration, b uint64, done bool) {
		if ctx.Err() != nil {
			return
		}
		if done {
			result = speedtestStats{Bytes: b, Elapsed: max(d, 0)}
			log.Info(name+" complete",
				zap.Uint64("bytes", b),
				zap.String("speed", formatSpeed(b, d, opts.useBytes)))
			return
		}
		progress.Bytes += b
		progress.Elapsed += d
		percent := progress.progress(opts.size > 0, opts.size, opts.duration)
		log.Info(name+"ing",
			zap.Uint64("bytes", b),
			zap.String("progress", fmt.Sprintf("%.2f%%", percent)),
			zap.String("speed", formatSpeed(b, d, opts.useBytes)))
	}
	if download {
		err = sc.Download(opts.size, opts.duration, cb)
	} else {
		err = sc.Upload(opts.size, opts.duration, cb)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, diagnosticFailure(ctx, err, name+" test failed")
	}
	log.Info(name + " test complete")
	return &result, nil
}

// The library sets its own timer after negotiation. If cancellation raced
// that change, restore the expired deadline before the next read or write.
type speedtestConn struct {
	net.Conn
	ctx context.Context
}

func (c speedtestConn) SetReadDeadline(t time.Time) error {
	return c.afterDeadline(c.Conn.SetReadDeadline(t))
}

func (c speedtestConn) SetWriteDeadline(t time.Time) error {
	return c.afterDeadline(c.Conn.SetWriteDeadline(t))
}

func (c speedtestConn) afterDeadline(err error) error {
	if c.ctx.Err() != nil {
		return c.Conn.SetDeadline(time.Now())
	}
	return err
}

type speedtestStats struct {
	Bytes   uint64        `json:"bytes"`
	Elapsed time.Duration `json:"elapsed_ns"`
}

func (s speedtestStats) MarshalJSON() ([]byte, error) {
	type stats speedtestStats
	return json.Marshal(struct {
		stats
		BytesPerSecond float64 `json:"bytes_per_second"`
	}{stats(s), s.bytesPerSecond()})
}

func (s speedtestStats) bytesPerSecond() float64 {
	if s.Elapsed <= 0 {
		return 0
	}
	return float64(s.Bytes) / s.Elapsed.Seconds()
}

func (s speedtestStats) progress(sizeBased bool, size uint32, duration time.Duration) float64 {
	current, target := float64(s.Elapsed), float64(duration)
	if sizeBased {
		current, target = float64(s.Bytes), float64(size)
	}
	if target <= 0 || current <= 0 {
		return 0
	}
	return min(current/target*100, 100)
}

func formatSpeed(bytes uint64, duration time.Duration, useBytes bool) string {
	speed := (speedtestStats{Bytes: bytes, Elapsed: duration}).bytesPerSecond()
	var units []string
	if useBytes {
		units = []string{"B/s", "KB/s", "MB/s", "GB/s"}
	} else {
		units = []string{"bps", "Kbps", "Mbps", "Gbps"}
		speed *= 8
	}
	unitIndex := 0
	for speed > 1000 && unitIndex < len(units)-1 {
		speed /= 1000
		unitIndex++
	}
	return fmt.Sprintf("%.2f %s", speed, units[unitIndex])
}
