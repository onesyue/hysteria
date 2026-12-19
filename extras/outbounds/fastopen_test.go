package outbounds

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func pendingFastOpen(t *testing.T) *fastOpenConn {
	t.Helper()
	conn, err := newFastOpenDialer(&net.Dialer{}).Dial("tcp", "unused.invalid")
	require.NoError(t, err)
	return conn.(*fastOpenConn)
}

func TestFastOpenConcurrentClose(t *testing.T) {
	c := pendingFastOpen(t)
	var wg sync.WaitGroup
	results := make(chan error, 16)
	for range cap(results) {
		wg.Go(func() {
			_ = c.SetDeadline(time.Time{})
			_ = c.SetReadDeadline(time.Time{})
			_ = c.SetWriteDeadline(time.Time{})
			results <- c.Close()
		})
	}
	wg.Wait()
	close(results)
	var successes int
	for err := range results {
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, net.ErrClosed)
		}
	}
	require.Equal(t, 1, successes)
	require.ErrorIs(t, c.SetDeadline(time.Time{}), net.ErrClosed)
	_, err := c.Write(nil)
	require.ErrorIs(t, err, net.ErrClosed)
}

func TestFastOpenCloseDuringDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := pendingFastOpen(t)
		late, peer := net.Pipe()
		defer peer.Close()
		c.dial = func(ctx context.Context, _, _ string, _ []byte) (net.Conn, error) {
			<-ctx.Done()
			return late, nil
		}
		results := make(chan error, 3)
		go func() { _, err := c.Read(make([]byte, 1)); results <- err }()
		for range 2 {
			go func() { _, err := c.Write([]byte{1}); results <- err }()
		}
		synctest.Wait()
		require.NoError(t, c.Close())
		for range 3 {
			require.ErrorIs(t, <-results, net.ErrClosed)
		}
		_, err := peer.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	})
}

func TestFastOpenPendingDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := pendingFastOpen(t)
		c.dial = func(ctx context.Context, _, _ string, _ []byte) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		result := make(chan error, 1)
		go func() { _, err := c.Read(make([]byte, 1)); result <- err }()
		synctest.Wait()
		require.NoError(t, c.SetDeadline(time.Now().Add(time.Second)))
		require.ErrorIs(t, <-result, os.ErrDeadlineExceeded)
		_, err := c.Write([]byte{1})
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, c.SetWriteDeadline(time.Time{}))
		go func() { _, err := c.Write([]byte{1}); result <- err }()
		synctest.Wait()
		require.NoError(t, c.SetWriteDeadline(time.Now().Add(time.Second)))
		require.ErrorIs(t, <-result, os.ErrDeadlineExceeded)
		_, err = c.Read(nil)
		require.ErrorIs(t, err, net.ErrClosed)
	})
}

func TestFastOpenPublishOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := pendingFastOpen(t)
		conn, peer := net.Pipe()
		defer peer.Close()
		defer c.Close()
		var calls int
		release := make(chan struct{})
		c.dial = func(_ context.Context, _, _ string, _ []byte) (net.Conn, error) {
			calls++
			<-release
			return conn, nil
		}
		result := make(chan error, 2)
		go func() { _, err := c.Write([]byte{1}); result <- err }()
		synctest.Wait()
		go func() { _, err := c.Write([]byte{2}); result <- err }()
		synctest.Wait()
		require.NoError(t, c.SetReadDeadline(time.Now().Add(-time.Second)))
		require.NoError(t, c.SetDeadline(time.Now().Add(time.Minute)))
		require.NoError(t, c.SetWriteDeadline(time.Time{}))
		close(release)
		b := make([]byte, 1)
		_, err := peer.Read(b)
		require.NoError(t, err)
		require.Equal(t, byte(2), b[0])
		require.NoError(t, <-result)
		require.NoError(t, <-result)
		require.Equal(t, 1, calls)
		start := time.Now()
		_, err = c.Read(b)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, time.Minute, time.Since(start))
	})
}

func TestFastOpenDialFailure(t *testing.T) {
	c := pendingFastOpen(t)
	failure := errors.New("dial failed")
	c.dial = func(context.Context, string, string, []byte) (net.Conn, error) {
		return nil, failure
	}
	_, err := c.Write([]byte{1})
	require.ErrorIs(t, err, failure)
	_, err = c.Read(nil)
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorIs(t, c.Close(), net.ErrClosed)
}

func TestFastOpenExpiredDuringDial(t *testing.T) {
	c := pendingFastOpen(t)
	late, peer := net.Pipe()
	defer peer.Close()
	c.dial = func(ctx context.Context, _, _ string, _ []byte) (net.Conn, error) {
		require.NoError(t, c.SetWriteDeadline(time.Unix(1, 0)))
		require.ErrorIs(t, context.Cause(ctx), os.ErrDeadlineExceeded)
		return late, nil
	}
	_, err := c.Write([]byte{1})
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	_, err = peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}
