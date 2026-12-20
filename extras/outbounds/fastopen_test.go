package outbounds

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFastOpenPendingRead(t *testing.T) {
	for _, tc := range []struct {
		name      string
		setBefore bool
	}{
		{"before read", true},
		{"during read", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, err := newFastOpenDialer(&net.Dialer{}).Dial("tcp", "127.0.0.1:443")
				require.NoError(t, err)
				defer c.Close()
				result := make(chan error, 1)
				read := func() {
					_, err := c.Read(make([]byte, 1))
					result <- err
				}
				deadline := time.Now().Add(time.Second)
				if tc.setBefore {
					require.NoError(t, c.SetReadDeadline(deadline))
				}
				go read()
				synctest.Wait()
				if !tc.setBefore {
					require.NoError(t, c.SetDeadline(deadline))
				}
				select {
				case err := <-result:
					require.ErrorIs(t, err, os.ErrDeadlineExceeded)
					require.Equal(t, deadline, time.Now())
				case <-time.After(2 * time.Second):
					t.Fatal("read ignored deadline before first write")
				}
				require.NoError(t, c.SetDeadline(time.Time{}))
				go read()
				synctest.Wait()
				require.Empty(t, result)
				require.NoError(t, c.Close())
				require.ErrorIs(t, <-result, net.ErrClosed)
			})
		})
	}
}

func TestFastOpenConcurrentClose(t *testing.T) {
	c, err := newFastOpenDialer(&net.Dialer{}).Dial("tcp", "127.0.0.1:443")
	require.NoError(t, err)
	const workers = 16
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			_ = c.SetReadDeadline(time.Now())
			_ = c.SetWriteDeadline(time.Time{})
			_ = c.SetDeadline(time.Time{})
		})
	}
	wg.Wait()
	results := make(chan error, workers)
	for range workers {
		wg.Go(func() { results <- c.Close() })
	}
	wg.Wait()
	close(results)
	var closed int
	for err := range results {
		if err == nil {
			closed++
		} else {
			require.ErrorIs(t, err, net.ErrClosed)
		}
	}
	require.Equal(t, 1, closed)
	require.ErrorIs(t, c.SetDeadline(time.Time{}), net.ErrClosed)
}

func TestFastOpenCancelDial(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(net.Conn) error
		want error
	}{
		{"close", net.Conn.Close, net.ErrClosed},
		{"write timeout", func(c net.Conn) error { return c.SetWriteDeadline(time.Now().Add(time.Second)) }, os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := make(chan struct{})
				d := &fastOpenDialer{dialContext: func(ctx context.Context, _, _ string, _ []byte) (net.Conn, error) {
					close(started)
					<-ctx.Done()
					return nil, ctx.Err()
				}}
				c, err := d.Dial("tcp", "example.test:80")
				require.NoError(t, err)
				result := make(chan error, 1)
				go func() {
					_, err := c.Write([]byte("first"))
					result <- err
				}()
				<-started
				require.NoError(t, tc.stop(c))
				require.ErrorIs(t, <-result, tc.want)
				_, err = c.Read(make([]byte, 1))
				require.ErrorIs(t, err, net.ErrClosed)
			})
		})
	}
}

func TestFastOpenCloseAfterFirstPayload(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	d := &fastOpenDialer{dialContext: func(ctx context.Context, _, _ string, b []byte) (net.Conn, error) {
		_, err := client.Write(b)
		<-ctx.Done()
		return client, err
	}}
	c, err := d.Dial("tcp", "example.test:80")
	require.NoError(t, err)
	defer c.Close()
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := c.Write([]byte("one"))
		done <- result{n, err}
	}()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, 3)
	_, err = io.ReadFull(peer, buf)
	require.NoError(t, err)
	require.Equal(t, "one", string(buf))
	require.NoError(t, c.Close())
	res := <-done
	require.Equal(t, len(buf), res.n)
	require.ErrorIs(t, res.err, net.ErrClosed)
	_, err = peer.Read(buf)
	require.ErrorIs(t, err, io.EOF)
}

func TestFastOpenConcurrentWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer peer.Close()
		started, release := make(chan struct{}), make(chan struct{})
		d := &fastOpenDialer{dialContext: func(ctx context.Context, _, _ string, b []byte) (net.Conn, error) {
			close(started)
			<-release
			_, err := client.Write(b)
			return client, err
		}}
		c, err := d.Dial("tcp", "example.test:80")
		require.NoError(t, err)
		defer c.Close()
		require.NoError(t, c.SetWriteDeadline(time.Now()))
		_, err = c.Write([]byte("expired"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, c.SetDeadline(time.Now().Add(time.Second)))

		results := make(chan error, 2)
		write := func(msg string) {
			n, err := c.Write([]byte(msg))
			if err == nil && n != len(msg) {
				err = io.ErrShortWrite
			}
			results <- err
		}
		go write("one")
		<-started
		go write("two")
		synctest.Wait()
		require.NoError(t, c.SetDeadline(time.Time{}))
		time.Sleep(2 * time.Second) // Advance the virtual clock beyond the cleared deadline.
		close(release)
		buf := make([]byte, 6)
		_, err = io.ReadFull(peer, buf)
		require.NoError(t, err)
		require.Equal(t, "onetwo", string(buf))
		require.NoError(t, <-results)
		require.NoError(t, <-results)
	})
}
