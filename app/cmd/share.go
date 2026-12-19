package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/apernet/hysteria/app/v2/internal/utils"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

var (
	noText bool
	withQR bool
)

// shareCmd represents the share command
var shareCmd = &cobra.Command{
	Use:   "share",
	Short: "Generate share URI",
	Long:  "Generate a hysteria2:// URI from a client config for sharing",
	Run:   runShareCmd,
}

func init() {
	initShareFlags()
	rootCmd.AddCommand(shareCmd)
}

func initShareFlags() {
	shareCmd.Flags().BoolVar(&noText, "notext", false, "do not show URI as text")
	shareCmd.Flags().BoolVar(&withQR, "qr", false, "show URI as QR code")
}

func runShareCmd(cmd *cobra.Command, args []string) {
	runShare(defaultViper)
}

func runShare(v *viper.Viper) {
	if err := v.ReadInConfig(); err != nil {
		logger.Fatal("failed to read client config", zap.Error(err))
	}
	var config clientConfig
	if err := v.Unmarshal(&config); err != nil {
		logger.Fatal("failed to parse client config", zap.Error(err))
	}
	if _, err := config.Config(); err != nil {
		logger.Fatal("failed to load client config", zap.Error(err))
	}

	u := config.URI()

	if !noText {
		if err := writeShareText(os.Stdout, u); err != nil {
			logger.Fatal("分享链接输出失败", zap.Error(err))
		}
	}
	if withQR {
		utils.PrintQR(u)
	}
}

func writeShareText(w io.Writer, uri string) error {
	n, err := fmt.Fprintln(w, uri)
	if err != nil || n != len(uri)+1 {
		// A writer error can itself contain the URI.
		return errors.New("未能完整写入分享链接")
	}
	return nil
}
