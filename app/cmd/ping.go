package cmd

import (
	"errors"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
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
	rootCmd.AddCommand(pingCmd)
}

func runPingCmd(cmd *cobra.Command, args []string) {
	logger.Info("ping mode")

	if len(args) != 1 {
		logger.Fatal("must specify one and only one address")
	}
	addr := args[0]
	runPing(defaultViper, addr)
}

func runPing(v *viper.Viper, addr string) {
	config := readDiagnosticConfig(v)
	hyConfig, err := config.Config()
	if err != nil {
		logger.Fatal("加载客户端配置失败", zap.Error(diagnosticConfigError(err)))
	}

	mimicInst := config.startMimic()
	defer mimicInst.Close()

	c, info, err := client.NewClient(hyConfig)
	if err != nil {
		logger.Fatal("failed to initialize client", zap.Error(err))
	}
	defer c.Close()
	logger.Info("connected to server",
		zap.String("addr", info.ServerAddr.String()),
		zap.Bool("udpEnabled", info.UDPEnabled),
		zap.Uint64("tx", info.Tx))

	target := pingTargetForLog(addr)
	logger.Info("connecting", zap.String("addr", target))
	start := time.Now()
	conn, err := c.TCP(addr)
	stats := summarizePing(time.Since(start))
	if err != nil {
		if target != addr {
			err = errors.New("无法连接到指定目标")
		}
		logger.Fatal("failed to connect", zap.Error(err), zap.String("time", stats.Average.String()))
	}
	defer conn.Close()

	logger.Info("connected", zap.String("time", stats.Average.String()))
}

func pingTargetForLog(addr string) string {
	// A pasted URI can contain credentials in the authority, query or fragment.
	if strings.ContainsAny(addr, "@/?#") {
		return "已隐藏"
	}
	return addr
}

type pingStats struct {
	Count             int
	Min, Average, Max time.Duration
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
