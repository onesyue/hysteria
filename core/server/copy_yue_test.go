package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type sizedReader struct {
	remaining int
	sizes     []int
}

func (r *sizedReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	r.remaining--
	r.sizes = append(r.sizes, len(p))
	return len(p), nil
}

func TestCopyBufferLogGrowsAfterSustainedFullReads(t *testing.T) {
	src := &sizedReader{remaining: 8}
	if err := copyBufferLog(io.Discard, src, func(uint64) bool { return true }); err != nil {
		t.Fatal(err)
	}
	want := []int{4 << 10, 8 << 10, 16 << 10, 32 << 10, 64 << 10, 64 << 10, 64 << 10, 64 << 10}
	if !slices.Equal(src.sizes, want) {
		t.Fatalf("read buffer progression = %v, want %v", src.sizes, want)
	}
}

type oneByteReader struct{ done bool }

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	p[0] = 1
	return 1, nil
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestCopyBufferLogRejectsShortWrite(t *testing.T) {
	err := copyBufferLog(writerFunc(func(p []byte) (int, error) {
		return len(p) - 1, nil
	}), &oneByteReader{}, func(uint64) bool { return true })
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("error = %v, want io.ErrShortWrite", err)
	}
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(b []byte) (int, error) { return f(b) }

func TestCopyBufferInvalidReadCount(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
	}{
		{"negative", -1},
		{"oversize", (1 << copyBufMinShift) + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := readFunc(func([]byte) (int, error) { return tc.count, io.EOF })
			err := copyBufferCheck(io.Discard, src, func(uint64) error {
				t.Fatal("invalid read reached the meter")
				return nil
			})
			require.Error(t, err)
		})
	}
}

func TestCopyBufferFinalChunk(t *testing.T) {
	readErr := errors.New("read failed")
	src := readFunc(func(p []byte) (int, error) { return copy(p, "last"), readErr })
	var data bytes.Buffer
	err := copyBufferLog(&data, src, func(uint64) bool { return true })
	require.ErrorIs(t, err, readErr)
	require.Equal(t, "last", data.String())
}

type copyEndpoint struct {
	io.Reader
	io.Writer
}

type deadlineCopyEndpoint struct {
	copyEndpoint
	onReadDeadline func(time.Time) error
}

func (e deadlineCopyEndpoint) SetReadDeadline(t time.Time) error {
	if e.onReadDeadline != nil {
		return e.onReadDeadline(t)
	}
	return nil
}

func TestCopyStatsFreezeAtReturn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		logger TrafficLogger
		stats  *StreamStats
	}{
		{"legacy", &meterLogger{}, &StreamStats{}},
		{"verdict", &sentVerdictLogger{}, &StreamStats{}},
		{"legacy_opt_out", &meterLogger{optOut: true}, nil},
		{"verdict_opt_out", &sentVerdictLogger{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Hold the last upstream read until downstream EOF triggers
				// freeze() and interruptUpstream wakes serverRw via SetReadDeadline,
				// delivering a late buffered chunk before upDone joins.
				release := make(chan struct{})
				unblock := func(time.Time) error {
					select {
					case <-release:
					default:
						close(release)
					}
					return nil
				}
				up := readFunc(func(p []byte) (int, error) {
					<-release
					return copy(p, "late"), io.EOF
				})
				var forwarded bytes.Buffer
				server := deadlineCopyEndpoint{
					copyEndpoint:   copyEndpoint{up, io.Discard},
					onReadDeadline: unblock,
				}
				remote := copyEndpoint{bytes.NewReader(nil), &forwarded}
				err := copyTwoWayEx(context.Background(), "u", server, remote, tc.logger, tc.stats)
				synctest.Wait()
				require.NoError(t, err)
				if tc.stats != nil {
					require.Zero(t, tc.stats.Tx.Load())
					require.True(t, tc.stats.LastActiveTime.Load().IsZero())
				}
				if l, ok := tc.logger.(*meterLogger); ok {
					require.Zero(t, l.calls.Load())
				}
				require.Empty(t, forwarded.Bytes())
			})
		})
	}
}

func TestCopyStatsConcurrentDirections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		endpoint := func(data string) copyEndpoint {
			end := readFunc(func([]byte) (int, error) {
				<-release
				return 0, io.EOF
			})
			return copyEndpoint{io.MultiReader(bytes.NewBufferString(data), end), io.Discard}
		}
		stats := &StreamStats{}
		logger := &meterLogger{}
		done := make(chan error, 1)
		go func() {
			done <- copyTwoWayEx(context.Background(), "u", endpoint("upload"), endpoint("download"), logger, stats)
		}()
		// Sample the same fields a stream observer reads while both
		// directions can be updating them.
		for range 64 {
			_ = stats.Tx.Load()
			_ = stats.Rx.Load()
			_ = stats.LastActiveTime.Load()
		}
		synctest.Wait()
		close(release)
		require.NoError(t, <-done)
		require.Equal(t, uint64(6), stats.Tx.Load())
		require.Equal(t, uint64(8), stats.Rx.Load())
		require.False(t, stats.LastActiveTime.Load().IsZero())
		require.Equal(t, stats.Tx.Load(), logger.tx.Load())
		require.Equal(t, stats.Rx.Load(), logger.rx.Load())
	})
}
