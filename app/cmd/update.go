package cmd

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/app/v2/internal/utils"
	"github.com/apernet/hysteria/core/v2/client"
)

const (
	updateCheckInterval = 24 * time.Hour
)

// checkUpdateCmd represents the checkUpdate command
var checkUpdateCmd = &cobra.Command{
	Use:   "check-update",
	Short: "Check for updates",
	Long:  "Check for updates.",
	Run:   runCheckUpdateCmd,
}

func init() {
	rootCmd.AddCommand(checkUpdateCmd)
}

func runCheckUpdateCmd(cmd *cobra.Command, args []string) {
	logger.Info(
		"checking for updates",
		zap.String("version", appVersion),
		zap.String("platform", appPlatform),
		zap.String("arch", appArch),
		zap.String("channel", appType),
	)
	runCheckUpdate(defaultViper)
}

func runCheckUpdate(v *viper.Viper) {
	checker := utils.NewServerUpdateChecker(appVersion, appPlatform, appArch, appType)
	resp, err := checkedUpdate(checker.Check())
	if err != nil {
		logger.Fatal("failed to check for updates", zap.Error(err))
	}
	if resp.HasUpdate {
		logger.Info(
			"update available",
			zap.String("version", resp.LatestVersion),
			zap.String("url", resp.URL),
			zap.Bool("urgent", resp.Urgent),
		)
	} else {
		logger.Info("no update available")
	}
}

// Both update paths receive untrusted metadata. Never forward parser or
// transport errors containing a request URL to the logger.
func checkedUpdate(resp *utils.UpdateResponse, err error) (*utils.UpdateResponse, error) {
	if err != nil || resp == nil {
		return nil, errors.New("无法获取更新信息")
	}
	if !resp.HasUpdate {
		return resp, nil
	}
	version := resp.LatestVersion
	u, err := url.Parse(resp.URL)
	if version == "" || strings.TrimSpace(version) != version || strings.ContainsFunc(version, unicode.IsControl) ||
		err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil ||
		!validEndpointHost(u.Hostname(), strings.HasPrefix(u.Host, "[")) || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("更新信息中的版本或链接无效")
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return nil, errors.New("更新链接的端口无效")
		}
	}
	// Query values and fragments may contain private download parameters.
	if u.RawQuery != "" || u.Fragment != "" {
		safe := *resp
		u.RawQuery, u.Fragment, u.ForceQuery = "", "", false
		safe.URL = u.String()
		return &safe, nil
	}
	return resp, nil
}

// runCheckUpdateServer is the background update checking routine for server mode
func runCheckUpdateServer() {
	checker := utils.NewServerUpdateChecker(appVersion, appPlatform, appArch, appType)
	checkUpdateRoutine(checker)
}

// runCheckUpdateClient is the background update checking routine for client mode
func runCheckUpdateClient(hyClient client.Client) {
	checker := utils.NewClientUpdateChecker(appVersion, appPlatform, appArch, appType, hyClient)
	checkUpdateRoutine(checker)
}

func checkUpdateRoutine(checker *utils.UpdateChecker) {
	ticker := time.NewTicker(updateCheckInterval)
	for {
		logger.Debug(
			"checking for updates",
			zap.String("version", appVersion),
			zap.String("platform", appPlatform),
			zap.String("arch", appArch),
			zap.String("channel", appType),
		)
		resp, err := checkedUpdate(checker.Check())
		if err != nil {
			logger.Debug("failed to check for updates", zap.Error(err))
		} else if resp.HasUpdate {
			logger.Info(
				"update available",
				zap.String("version", resp.LatestVersion),
				zap.String("url", resp.URL),
				zap.Bool("urgent", resp.Urgent),
			)
		} else {
			logger.Debug("no update available")
		}
		<-ticker.C
	}
}
