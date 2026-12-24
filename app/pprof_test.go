package main

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/app/v2/misc/pprofdiag"
)

func TestPprofListenAddr(t *testing.T) {
	for _, tc := range []struct {
		addr    string
		exposed bool
	}{
		{"127.0.0.1:0", false},
		{"127.0.0.2:6060", false},
		{"[::1]:6060", false},
		{"[::ffff:127.0.0.1]:6060", false},
		{"LOCALHOST:6060", false},
		{":6060", true},
		{"0.0.0.0:6060", true},
		{"[::]:6060", true},
		{"192.0.2.1:65535", true},
		{"[2001:db8::1]:6060", true},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			bind, warning, err := pprofdiag.CheckListenAddr(tc.addr)
			require.NoError(t, err)
			if tc.addr == "LOCALHOST:6060" {
				require.Equal(t, "127.0.0.1:6060", bind)
			} else {
				require.Equal(t, tc.addr, bind)
			}
			if tc.exposed {
				require.Contains(t, warning, tc.addr)
				require.Contains(t, warning, "outside loopback")
			} else {
				require.Empty(t, warning)
			}
		})
	}
}

func TestPprofInvalidListenAddr(t *testing.T) {
	for _, addr := range []string{
		"", "localhost", "localhost:", "localhost:http", "localhost:-1", ":65536",
		"::1:6060", "[::1:6060", "127.0.0.1:80:90", "999.0.0.1:1", " 127.0.0.1:1",
		"bad host:6060", "localhost.example:6060",
		"localho\u017ft:6060", "[::1%bad\nzone]:6060",
	} {
		t.Run("addr="+addr, func(t *testing.T) {
			bind, warning, err := pprofdiag.CheckListenAddr(addr)
			require.Error(t, err)
			require.Empty(t, bind)
			require.Empty(t, warning)
			var server pprofdiag.Server
			t.Cleanup(func() { require.NoError(t, server.Stop()) })
			_, err = server.Start(addr)
			require.ErrorContains(t, err, "invalid pprof listen address")
		})
	}
}

func TestPprofRestart(t *testing.T) {
	var server pprofdiag.Server
	t.Cleanup(func() { require.NoError(t, server.Stop()) })
	require.NoError(t, server.Stop())
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := busy.Addr().String()
	_, err = server.Start(addr)
	require.NoError(t, busy.Close())
	require.Error(t, err)

	for range 2 {
		bound, err := server.Start(addr)
		require.NoError(t, err)
		require.Equal(t, addr, bound.String())
		_, err = server.Start("127.0.0.1:0")
		require.ErrorIs(t, err, pprofdiag.ErrAlreadyRunning)
		require.NoError(t, server.Stop())
		require.NoError(t, server.Stop())
	}
}

func TestPprofConcurrentStartStop(t *testing.T) {
	var server pprofdiag.Server
	t.Cleanup(func() { require.NoError(t, server.Stop()) })
	const workers = 8
	run := func(fn func() error) []error {
		start := make(chan struct{})
		results := make(chan error, workers)
		for range workers {
			go func() {
				<-start
				results <- fn()
			}()
		}
		close(start)
		errs := make([]error, workers)
		for i := range errs {
			errs[i] = <-results
		}
		return errs
	}

	errs := run(func() error {
		_, err := server.Start("127.0.0.1:0")
		return err
	})
	started := 0
	for _, err := range errs {
		if err == nil {
			started++
		} else {
			require.ErrorIs(t, err, pprofdiag.ErrAlreadyRunning)
		}
	}
	require.Equal(t, 1, started)
	for _, err := range run(server.Stop) {
		require.NoError(t, err)
	}
	bound, err := server.Start("127.0.0.1:0")
	require.NoError(t, err)
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + bound.String() + "/unregistered")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}
