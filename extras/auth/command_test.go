package auth

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCommandAuthenticatorBoundaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	path := filepath.Join(t.TempDir(), "auth")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s' \"$3\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := &CommandAuthenticator{Cmd: path}
	addr := &net.UDPAddr{}
	if ok, id := a.Authenticate(addr, "opaque", ^uint64(0)); !ok || id != "18446744073709551615" {
		t.Fatal("lost unsigned transmission rate")
	}
	if ok, id := a.Authenticate(nil, "opaque", 1); ok || id != "" {
		t.Fatal("accepted absent client address")
	}
	for _, input := range []string{"", "bad\xff", "bad\n"} {
		if ok, id := a.Authenticate(addr, input, 1); ok || id != "" {
			t.Fatal("accepted malformed credential")
		}
	}
}
