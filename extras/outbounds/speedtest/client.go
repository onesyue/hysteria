package speedtest

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
)

type Client struct {
	Conn net.Conn
}

func (c *Client) checkConn() error {
	if c == nil || c.Conn == nil {
		return net.ErrClosed
	}
	if v := reflect.ValueOf(c.Conn); v.Kind() == reflect.Pointer && v.IsNil() {
		return net.ErrClosed
	}
	return nil
}

// Download performs a download speed test.
// If duration > 0, runs for the specified duration (time-based mode).
// Otherwise, downloads exactly dataSize bytes (size-based mode).
// If non-nil, cb is called every second with interval stats, and once
// at the end with done=true reporting totals.
func (c *Client) Download(dataSize uint32, duration time.Duration, cb func(time.Duration, uint64, bool)) error {
	if err := c.checkConn(); err != nil {
		return err
	}
	reqSize := dataSize
	if duration > 0 {
		reqSize = math.MaxUint32
	}
	if err := writeDownloadRequest(c.Conn, reqSize); err != nil {
		return err
	}
	ok, msg, err := readDownloadResponse(c.Conn)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("server rejected download request: %s", msg)
	}

	if duration > 0 {
		if err := c.Conn.SetReadDeadline(time.Now().Add(duration)); err != nil {
			return err
		}
	}
	addBytes, stop := startProgressReporter(cb)
	defer stop()

	buf := make([]byte, chunkSize)
	startTime := time.Now()
	var totalBytes uint64
	remaining := dataSize

	for duration > 0 || remaining > 0 {
		readSize := uint32(chunkSize)
		if duration <= 0 && remaining < readSize {
			readSize = remaining
		}
		n, err := c.Conn.Read(buf[:readSize])
		totalBytes += uint64(n)
		addBytes(uint64(n))
		if duration <= 0 {
			remaining -= uint32(n)
		}
		if err != nil {
			if duration > 0 {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
			} else if remaining == 0 && err == io.EOF {
				break
			}
			return err
		}
	}

	if cb != nil {
		elapsed := time.Since(startTime)
		stop()
		cb(elapsed, totalBytes, true)
	}
	return nil
}

// Upload performs an upload speed test.
// If duration > 0, runs for the specified duration (time-based mode).
// Otherwise, uploads exactly dataSize bytes (size-based mode).
// If non-nil, cb is called every second with interval stats, and once
// at the end with done=true reporting totals. In size-based mode the
// final callback uses server-reported elapsed time and byte count.
func (c *Client) Upload(dataSize uint32, duration time.Duration, cb func(time.Duration, uint64, bool)) error {
	if err := c.checkConn(); err != nil {
		return err
	}
	reqSize := dataSize
	if duration > 0 {
		reqSize = math.MaxUint32
	}
	if err := writeUploadRequest(c.Conn, reqSize); err != nil {
		return err
	}
	ok, msg, err := readUploadResponse(c.Conn)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("server rejected upload request: %s", msg)
	}

	if duration > 0 {
		if err := c.Conn.SetWriteDeadline(time.Now().Add(duration)); err != nil {
			return err
		}
	}
	addBytes, stop := startProgressReporter(cb)
	defer stop()

	buf := make([]byte, chunkSize)
	startTime := time.Now()
	var totalBytes uint64
	remaining := dataSize

	for duration > 0 || remaining > 0 {
		writeSize := uint32(chunkSize)
		if duration <= 0 && remaining < writeSize {
			writeSize = remaining
		}
		n, err := c.Conn.Write(buf[:writeSize])
		totalBytes += uint64(n)
		addBytes(uint64(n))
		if duration <= 0 {
			remaining -= uint32(n)
		}
		if err != nil {
			if duration > 0 {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
			}
			return err
		}
	}

	elapsed := time.Since(startTime)
	if duration <= 0 {
		var received uint32
		elapsed, received, err = readUploadSummary(c.Conn)
		if err != nil {
			return err
		}
		totalBytes = uint64(received)
	}
	if cb != nil {
		stop()
		cb(elapsed, totalBytes, true)
	}
	return nil
}

func startProgressReporter(cb func(time.Duration, uint64, bool)) (addBytes func(uint64), stop func()) {
	if cb == nil {
		return func(uint64) {}, func() {}
	}
	var counter atomic.Uint64
	stopChan := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		t := time.Now()
		for {
			select {
			case <-stopChan:
				return
			case <-ticker.C:
				cb(time.Since(t), counter.Swap(0), false)
				t = time.Now()
			}
		}
	}()
	// Join any in-flight callback before reporting totals or returning an error.
	return func(n uint64) { counter.Add(n) }, sync.OnceFunc(func() {
		close(stopChan)
		<-done
	})
}
