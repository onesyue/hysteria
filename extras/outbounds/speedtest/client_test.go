package speedtest

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSizeModeNonPositiveDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, run := range []func(*Client, uint32, time.Duration, func(time.Duration, uint64, bool)) error{
			(*Client).Upload, (*Client).Download,
		} {
			for _, size := range []uint32{0, chunkSize + 1} {
				conn := NewServerConn()
				var totals []uint64
				err := run(&Client{Conn: conn}, size, -time.Second, func(_ time.Duration, n uint64, done bool) {
					if done {
						totals = append(totals, n)
					}
				})
				_ = conn.Close()
				require.NoError(t, err)
				require.Equal(t, []uint64{uint64(size)}, totals)

				conn = NewServerConn()
				err = run(&Client{Conn: conn}, size, 0, nil)
				_ = conn.Close()
				require.NoError(t, err)
			}
		}
	})
}

func TestProgressReporterJoinsTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		final := make(chan uint64, 1)
		p := startProgressReporter(func(_ time.Duration, n uint64, done bool) {
			if done {
				final <- n
				return
			}
			if n != 7 {
				t.Error("incorrect interval total")
			}
			close(started)
			<-release
		})
		p.counter.Add(7)
		<-started
		go p.finish(time.Second, 9)
		synctest.Wait()
		require.Empty(t, final)
		close(release)
		require.Equal(t, uint64(9), <-final)
		p.stop()
	})
}
