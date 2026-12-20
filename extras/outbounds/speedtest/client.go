package speedtest

import (
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type Client struct {
	Conn net.Conn
}

// Download performs a download speed test.
// If duration > 0, runs for the specified duration (time-based mode).
// Otherwise, downloads exactly dataSize bytes (size-based mode).
// The callback cb is called every second with interval stats, and once
// at the end with done=true reporting totals.
func (c *Client) Download(dataSize uint32, duration time.Duration, cb func(time.Duration, uint64, bool)) error {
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

	buf := make([]byte, chunkSize)
	startTime := time.Now()
	if duration > 0 {
		if err := c.Conn.SetReadDeadline(startTime.Add(duration)); err != nil {
			return err
		}
		defer c.Conn.SetReadDeadline(time.Time{})
	}
	addBytes, stop := startProgressReporter(cb)
	defer stop()

	// Timed requests also have a finite length on the wire.
	remaining := reqSize
	for remaining > 0 {
		n, err := c.Conn.Read(buf[:min(remaining, chunkSize)])
		remaining -= uint32(n)
		addBytes(uint64(n))
		if err != nil {
			if duration > 0 {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
			}
			if remaining == 0 && err == io.EOF {
				break
			}
			return err
		}
	}

	elapsed := time.Since(startTime)
	stop()
	cb(elapsed, uint64(reqSize-remaining), true)
	return nil
}

// Upload performs an upload speed test.
// If duration > 0, runs for the specified duration (time-based mode).
// Otherwise, uploads exactly dataSize bytes (size-based mode).
// The callback cb is called every second with interval stats, and once
// at the end with done=true reporting totals. In size-based mode the
// final callback uses server-reported elapsed time and byte count.
func (c *Client) Upload(dataSize uint32, duration time.Duration, cb func(time.Duration, uint64, bool)) error {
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

	buf := make([]byte, chunkSize)
	startTime := time.Now()
	if duration > 0 {
		if err := c.Conn.SetWriteDeadline(startTime.Add(duration)); err != nil {
			return err
		}
		defer c.Conn.SetWriteDeadline(time.Time{})
	}
	addBytes, stop := startProgressReporter(cb)
	defer stop()

	// Timed requests also have a finite length on the wire.
	remaining := reqSize
	for remaining > 0 {
		n, err := c.Conn.Write(buf[:min(remaining, chunkSize)])
		remaining -= uint32(n)
		addBytes(uint64(n))
		if err != nil {
			if duration > 0 {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
			}
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}

	elapsed := time.Since(startTime)
	stop()
	if duration <= 0 {
		reported, received, err := readUploadSummary(c.Conn)
		if err != nil {
			return err
		}
		// The wire duration truncates sub-millisecond uploads to zero.
		// Use the local measurement when the summary lacks precision.
		if reported > 0 || received == 0 {
			elapsed = reported
		}
		cb(elapsed, uint64(received), true)
		return nil
	}
	cb(elapsed, uint64(reqSize-remaining), true)
	return nil
}

func startProgressReporter(cb func(time.Duration, uint64, bool)) (addBytes func(uint64), stop func()) {
	var counter uint64
	stopChan := make(chan struct{})
	done := make(chan struct{})
	last := time.Now()
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopChan:
				return
			case <-ticker.C:
				now := time.Now()
				elapsed := now.Sub(last)
				last = now
				cb(elapsed, atomic.SwapUint64(&counter, 0), false)
			}
		}
	}()
	// Join any in-flight callback before publishing totals or returning.
	stop = sync.OnceFunc(func() {
		close(stopChan)
		<-done
	})
	return func(n uint64) { atomic.AddUint64(&counter, n) }, stop
}
