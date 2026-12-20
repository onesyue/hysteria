package auth

import (
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommandOutcomes(t *testing.T) {
	// Run the test executable with a filter matching no tests, then an
	// invalid filter to exercise a nonzero exit without invoking a shell.
	exe, err := os.Executable()
	require.NoError(t, err)
	want := Snapshot()
	a := &CommandAuthenticator{Cmd: exe}
	ok, _ := a.Authenticate(&net.UnixAddr{Name: "-test.run=^$"}, "", 0)
	require.True(t, ok)
	want.Accepted++
	ok, _ = a.Authenticate(&net.UnixAddr{Name: "-test.run=["}, "", 0)
	require.False(t, ok)
	want.Rejected++
	a.Cmd = ""
	ok, _ = a.Authenticate(&net.UnixAddr{}, "", 0)
	require.False(t, ok)
	want.BackendErrors++
	require.Equal(t, want, Snapshot())
}
