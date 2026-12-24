package cmd

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
)

// pingCmd represents the ping command
var pingCmd = &cobra.Command{
	Use:   "ping address",
	Short: "Ping mode",
	Long:  "Perform a TCP ping to a specified remote address through the proxy server. Can be used as a simple connectivity test.",
	Run:   runPingCmd,
}

func init() {
	initNetworkDiagnosticFlags(pingCmd)
	rootCmd.AddCommand(pingCmd)
}

func initNetworkDiagnosticFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("summary-json", false, "Print a redacted JSON summary")
	cmd.Flags().Duration("timeout", 0, "Time limit for the handshake and test (no limit by default)")
}

func diagnosticLogger(cmd *cobra.Command) *zap.Logger {
	if summary, _ := cmd.Flags().GetBool("summary-json"); summary {
		return zap.NewNop()
	}
	return logger
}

func runPingCmd(cmd *cobra.Command, args []string) {
	log := diagnosticLogger(cmd)
	log.Info("ping mode")
	var stats pingStats
	if len(args) != 1 {
		finishDiagnostic(cmd, stats, errors.New("must specify one and only one address"))
		return
	}

	var start time.Time
	err := runNetworkDiagnostic(cmd, log, func() {
		log.Info("connecting", zap.String("addr", pingTargetForLog(args[0])))
		start = time.Now()
	}, func(ctx context.Context, c client.Client) error {
		conn, err := c.TCP(args[0])
		if conn != nil {
			defer conn.Close()
		}
		if !start.IsZero() {
			stats = summarizePing(time.Since(start))
		}
		if err != nil || conn == nil {
			return diagnosticFailure(ctx, err, "failed to connect")
		}
		if ctx.Err() == nil {
			log.Info("connected", zap.String("time", stats.Average.String()))
		}
		return ctx.Err()
	})
	if err != nil && stats.Count > 0 {
		finishDiagnostic(cmd, stats, err, zap.String("time", stats.Average.String()))
		return
	}
	finishDiagnostic(cmd, stats, err)
}

// Use a lazy client so Close can interrupt the handshake as well as TCP and
// stream I/O. The connection callback runs synchronously before the first TCP
// request, keeping handshake time out of ping measurements.
func runNetworkDiagnostic(cmd *cobra.Command, log *zap.Logger, connected func(), run func(context.Context, client.Client) error) error {
	timeout, _ := cmd.Flags().GetDuration("timeout")
	if cmd.Flags().Changed("timeout") && timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	ctx := cmd.Context()
	if err := ctx.Err(); err != nil {
		return err
	}
	config, err := readDiagnosticConfig(defaultViper)
	if err != nil {
		return err
	}
	hyConfig, err := diagnosticClientConfig(&config)
	if err != nil {
		return err
	}
	// Realm setup opens its packet socket eagerly. If the lazy client
	// never claims it (early cancellation or validation failure), release
	// the socket and its port mapping here.
	if _, isRealm, _ := config.parseRealmAddr(); isRealm {
		defer releaseUnusedRealmConn(hyConfig)
	}
	mimicInst := config.startMimic()
	defer mimicInst.Close()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	ready := false
	c, err := client.NewReconnectableClient(func() (*client.Config, error) {
		return hyConfig, nil
	}, func(_ client.Client, info *client.HandshakeInfo, _ int) {
		ready = true
		log.Info("connected to server",
			zap.String("addr", info.ServerAddr.String()),
			zap.Bool("udpEnabled", info.UDPEnabled),
			zap.Uint64("tx", info.Tx))
		connected()
	}, true)
	if err != nil {
		return errors.New("failed to initialize client")
	}
	err = withDiagnosticClient(ctx, c, run)
	if err != nil && !ready {
		return diagnosticFailure(ctx, err, "failed to initialize client")
	}
	return err
}

func diagnosticClientConfig(config *clientConfig) (*client.Config, error) {
	// Fast Open defers the server's response until the first read. Ping
	// never reads, and speedtest needs to distinguish a rejected dial.
	config.FastOpen = false
	hyConfig, err := config.Config()
	if err != nil {
		return nil, diagnosticConfigError(err)
	}
	return hyConfig, nil
}

// Keep cancellation and transport timeouts recognizable without forwarding
// error strings that may include the target or the server's response.
func diagnosticFailure(ctx context.Context, err error, message string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New(message)
}

func releaseUnusedRealmConn(config *client.Config) {
	// The single-use factory refuses a second claim. Never call another
	// factory here, as a regular client would open a fresh socket.
	if f, ok := config.ConnFactory.(*singleUseConnFactory); ok {
		if conn, err := f.New(config.ServerAddr); err == nil {
			_ = conn.Close()
		}
	}
}

func withDiagnosticClient(ctx context.Context, c client.Client, run func(context.Context, client.Client) error) error {
	// Join an in-progress Close before releasing the underlying transport.
	closeClient := sync.OnceFunc(func() { _ = c.Close() })
	defer closeClient()
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, closeClient)
	defer stop()
	err := run(ctx, c)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func pingTargetForLog(addr string) string {
	// Preserve ordinary targets, but never echo pasted credentials, query
	// strings, malformed authorities or control characters.
	host, port, err := net.SplitHostPort(addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || n == 0 {
		return "已隐藏"
	}
	if ip, err := netip.ParseAddr(host); err != nil || ip.Zone() != "" {
		for _, r := range host {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(".-_", r) {
				return "已隐藏"
			}
		}
	}
	return addr
}

type pingStats struct {
	Count   int           `json:"count"`
	Min     time.Duration `json:"min_ns"`
	Average time.Duration `json:"average_ns"`
	Max     time.Duration `json:"max_ns"`
}

// summarizePing ignores invalid samples and keeps zero-duration measurements.
func summarizePing(samples ...time.Duration) pingStats {
	var stats pingStats
	for _, d := range samples {
		if d < 0 {
			continue
		}
		if stats.Count == 0 || d < stats.Min {
			stats.Min = d
		}
		stats.Max = max(stats.Max, d)
		stats.Count++
	}
	if stats.Count == 0 {
		return stats
	}
	// Divide before summing so even very large durations cannot overflow the sum.
	n := time.Duration(stats.Count)
	var remainder time.Duration
	for _, d := range samples {
		if d >= 0 {
			stats.Average += d / n
			remainder += d % n
		}
	}
	stats.Average += remainder / n
	return stats
}
