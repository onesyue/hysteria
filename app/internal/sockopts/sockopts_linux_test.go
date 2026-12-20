//go:build linux

package sockopts

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func Test_fdControlUnixSocketImpl(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")

	// The helper prints its first line only after listen succeeds.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python", "-u", "fd_control_unix_socket_test.py", sockPath)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()
	_, err = bufio.NewReader(stdout).ReadString('\n')
	require.NoError(t, err)

	so := SocketOptions{
		FdControlUnixSocket: &sockPath,
	}
	conn, err := so.ListenUDP()
	if !assert.NoError(t, err) {
		return
	}
	defer conn.Close()

	err = controlUDPConn(conn.(*net.UDPConn), func(fd int) (err error) {
		rcvbuf, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err != nil {
			return err
		}
		// The test server called setsockopt(fd, SOL_SOCKET, SO_RCVBUF, 2500),
		// and kernel will double this value for getsockopt().
		assert.Equal(t, 5000, rcvbuf)
		return err
	})
	assert.NoError(t, err)
}

func TestControlUDPConnNil(t *testing.T) {
	require.Error(t, controlUDPConn(nil, func(int) error {
		t.Fatal("空连接不应执行控制回调")
		return nil
	}))
	conn, err := net.ListenUDP("udp4", nil)
	require.NoError(t, err)
	defer conn.Close()
	require.Error(t, controlUDPConn(conn, nil))
}

func TestFDControlMissingSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.sock")
	opts := SocketOptions{FdControlUnixSocket: &path}
	conn, err := opts.ListenUDP()
	require.Nil(t, conn)
	require.ErrorIs(t, err, unix.ENOENT)
}
