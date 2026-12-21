package speedtest

import (
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClientNilConnection(t *testing.T) {
	for _, c := range []*Client{nil, {}, {Conn: (*net.TCPConn)(nil)}} {
		require.ErrorIs(t, c.Download(1, 0, nil), net.ErrClosed)
		require.ErrorIs(t, c.Upload(1, 0, nil), net.ErrClosed)
	}
}

func TestClientSizeMode(t *testing.T) {
	for _, upload := range []bool{false, true} {
		for _, duration := range []time.Duration{0, -time.Second} {
			c := &Client{Conn: NewServerConn()}
			defer c.Conn.Close()
			run := c.Download
			if upload {
				run = c.Upload
			}
			const size = chunkSize + 1
			if duration == 0 {
				require.NoError(t, run(size, duration, nil))
				continue
			}
			var totals []uint64
			err := run(size, duration, func(_ time.Duration, n uint64, done bool) {
				if done {
					totals = append(totals, n)
				}
			})
			require.NoError(t, err)
			require.Equal(t, []uint64{size}, totals)
		}
	}
}

type rejectedDeadline struct {
	net.Conn
	err error
}

func (c rejectedDeadline) SetReadDeadline(time.Time) error  { return c.err }
func (c rejectedDeadline) SetWriteDeadline(time.Time) error { return c.err }

func TestClientDeadlineFailure(t *testing.T) {
	want := errors.New("deadline rejected")
	for _, upload := range []bool{false, true} {
		c := &Client{Conn: rejectedDeadline{NewServerConn(), want}}
		defer c.Conn.Close()
		run := c.Download
		if upload {
			run = c.Upload
		}
		require.ErrorIs(t, run(0, time.Second, nil), want)
	}
}

func TestClientProgressStopsBeforeReturn(t *testing.T) {
	for _, closeEarly := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()
			c := &Client{Conn: conn}
			tick := make(chan struct{})
			resume := make(chan struct{})
			final := make(chan uint64, 1)
			result := make(chan error, 1)
			go func() {
				result <- c.Download(1, 0, func(_ time.Duration, n uint64, done bool) {
					if done {
						final <- n
						return
					}
					close(tick)
					<-resume
				})
			}()
			_, err := io.ReadFull(peer, make([]byte, 5))
			require.NoError(t, err)
			require.NoError(t, writeDownloadResponse(peer, true, "OK"))
			<-tick
			if closeEarly {
				require.NoError(t, conn.Close())
			} else {
				_, err = peer.Write([]byte{1})
				require.NoError(t, err)
			}
			synctest.Wait()
			// Neither the final callback nor the return may overtake this tick.
			pending := len(final) == 0 && len(result) == 0
			close(resume)
			require.True(t, pending)
			if closeEarly {
				require.ErrorIs(t, <-result, io.ErrClosedPipe)
				require.Empty(t, final)
			} else {
				require.NoError(t, <-result)
				require.Equal(t, uint64(1), <-final)
			}
		})
	}
}

func TestClientTimedTransfer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, upload := range []bool{false, true} {
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()
			c := &Client{Conn: conn}
			run, respond := c.Download, writeDownloadResponse
			if upload {
				run, respond = c.Upload, writeUploadResponse
			}
			go func() {
				if _, err := io.ReadFull(peer, make([]byte, 5)); err == nil {
					_ = respond(peer, true, "OK")
				}
			}()
			var elapsed time.Duration
			err := run(0, time.Second/2, func(d time.Duration, _ uint64, done bool) {
				if done {
					elapsed = d
				}
			})
			require.NoError(t, err)
			require.Equal(t, time.Second/2, elapsed)
		}
	})
}
