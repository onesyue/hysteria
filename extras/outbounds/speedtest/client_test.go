package speedtest

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDownloadWaitsForProgressBeforeTotals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		entered := make(chan struct{})
		release := make(chan struct{})
		returned := make(chan error, 1)
		var totals []uint64
		go func() {
			returned <- (&Client{Conn: client}).Download(1, 0, func(_ time.Duration, n uint64, done bool) {
				if done {
					totals = append(totals, n)
					return
				}
				close(entered)
				<-release
			})
		}()

		_, err := io.CopyN(io.Discard, server, 5)
		require.NoError(t, err)
		require.NoError(t, writeDownloadResponse(server, true, ""))
		<-entered
		_, err = server.Write([]byte{1})
		require.NoError(t, err)
		synctest.Wait()
		require.Empty(t, totals)
		require.Empty(t, returned)
		close(release)
		require.NoError(t, <-returned)
		require.Equal(t, []uint64{1}, totals)
	})
}

func TestUploadSubMillisecondSummary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		var elapsed time.Duration
		var total uint64
		returned := make(chan error, 1)
		go func() {
			returned <- (&Client{Conn: client}).Upload(3, -1, func(d time.Duration, n uint64, done bool) {
				if done {
					elapsed, total = d, n
				}
			})
		}()
		_, err := io.CopyN(io.Discard, server, 5)
		require.NoError(t, err)
		require.NoError(t, writeUploadResponse(server, true, ""))
		const transfer = 500 * time.Microsecond
		<-time.After(transfer)
		_, err = io.CopyN(io.Discard, server, 3)
		require.NoError(t, err)
		require.NoError(t, writeUploadSummary(server, transfer, 3))
		require.NoError(t, <-returned)
		require.Equal(t, transfer, elapsed)
		require.Equal(t, uint64(3), total)
	})
}

// Simulate full chunks without transferring or allocating the wire maximum.
type measurementConn struct {
	net.Conn
	response       bytes.Buffer
	requested      uint32
	transferred    uint64
	deadline       time.Time
	deadlineErr    error
	partialTimeout bool
}

func (c *measurementConn) Read(p []byte) (int, error) {
	if c.response.Len() > 0 {
		return c.response.Read(p)
	}
	n, err := c.transfer(p)
	if err == nil && c.transferred == uint64(c.requested) {
		return n, io.EOF
	}
	return n, err
}

func (c *measurementConn) Write(p []byte) (int, error) {
	if c.requested == 0 {
		c.requested = binary.BigEndian.Uint32(p[1:])
		return len(p), nil
	}
	return c.transfer(p)
}

func (c *measurementConn) transfer(p []byte) (int, error) {
	if c.partialTimeout {
		c.transferred += 7
		return 7, context.DeadlineExceeded
	}
	c.transferred += uint64(len(p))
	if c.transferred > uint64(c.requested) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *measurementConn) SetReadDeadline(d time.Time) error {
	c.deadline = d
	return c.deadlineErr
}

func (c *measurementConn) SetWriteDeadline(d time.Time) error {
	c.deadline = d
	return c.deadlineErr
}

func TestMeasurementLimits(t *testing.T) {
	for _, tc := range []struct {
		name           string
		upload         bool
		duration       time.Duration
		want           uint32
		deadlineErr    error
		partialTimeout bool
	}{
		{"negative duration", false, -1, 3, nil, false},
		{"download maximum", false, time.Minute, math.MaxUint32, nil, false},
		{"upload maximum", true, time.Minute, math.MaxUint32, nil, false},
		{"partial read timeout", false, time.Minute, 7, nil, true},
		{"partial write timeout", true, time.Minute, 7, nil, true},
		{"read deadline failed", false, time.Minute, 0, net.ErrClosed, false},
		{"write deadline failed", true, time.Minute, 0, net.ErrClosed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &measurementConn{deadlineErr: tc.deadlineErr, partialTimeout: tc.partialTimeout}
			client := &Client{Conn: conn}
			run := client.Download
			if tc.upload {
				run = client.Upload
				require.NoError(t, writeUploadResponse(&conn.response, true, ""))
			} else {
				require.NoError(t, writeDownloadResponse(&conn.response, true, ""))
			}
			var totals []uint64
			err := run(3, tc.duration, func(_ time.Duration, n uint64, done bool) {
				if done {
					totals = append(totals, n)
				}
			})
			require.Equal(t, uint64(tc.want), conn.transferred)
			if tc.deadlineErr != nil {
				require.ErrorIs(t, err, tc.deadlineErr)
				require.Empty(t, totals)
				return
			}
			require.NoError(t, err)
			require.True(t, conn.deadline.IsZero())
			require.Equal(t, []uint64{uint64(tc.want)}, totals)
		})
	}
}
