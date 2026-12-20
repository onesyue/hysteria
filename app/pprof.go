//go:build pprof

package main

import (
	"fmt"
	_ "net/http/pprof"
	"os"
	"testing"

	"github.com/apernet/hysteria/app/v2/misc/pprofdiag"
)

const pprofListenAddr = ":6060"

var pprofServer pprofdiag.Server

func init() {
	// Tagged tests use their own ephemeral listeners.
	if testing.Testing() {
		return
	}
	if _, err := pprofServer.Start(pprofListenAddr); err != nil {
		fmt.Fprintf(os.Stderr, "!!! pprof disabled: %v\n", err)
		return
	}
	fmt.Printf("!!! pprof enabled, listening on %s\n", pprofListenAddr)
}
