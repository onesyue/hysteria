package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type failingFactory struct{ err error }

func (f failingFactory) New(net.Addr) (net.PacketConn, error) { return nil, f.err }

func TestLifecycleSocketFailure(t *testing.T) {
	l := new(Lifecycle)
	want := errors.New("socket unavailable")
	_, _, err := NewClient(&Config{ServerAddr: &net.UDPAddr{}, ConnFactory: failingFactory{want}, Lifecycle: l})
	if err != want || l.Snapshot() != (LifecycleSnapshot{SocketFailures: 1}) {
		t.Fatal("socket failure misclassified")
	}
}

func TestLifecycleConcurrentTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := new(Lifecycle)
		ctx, cancel := context.WithCancelCause(t.Context())
		s := l.start(ctx)
		other := l.start(t.Context())
		other.add(1, 0)
		m := &udpSessionManager{io: newMockUDPIO(t), m: make(map[uint32]*udpConn), lifecycle: s}
		u, err := m.NewUDP()
		if err != nil {
			t.Fatal("UDP creation failed")
		}
		s.add(1, 0)
		before := l.Snapshot()
		if before != (LifecycleSnapshot{ActiveSessions: 2, ActiveTCP: 2, ActiveUDP: 1}) {
			t.Fatal("missing active streams")
		}
		var wg sync.WaitGroup
		wg.Go(func() { cancel(&quic.ApplicationError{Remote: true}) })
		wg.Go(m.closeCleanup)
		wg.Go(func() { _ = u.Close() })
		wg.Go(func() {
			for range 100 {
				v := l.Snapshot()
				if v.ActiveSessions < 1 || v.ActiveTCP < 1 || v.ActiveUDP < 0 || v.ActiveTCP > v.ActiveSessions {
					t.Error("inconsistent snapshot")
					return
				}
			}
		})
		wg.Wait()
		synctest.Wait()
		s.add(-1, 0)
		s.close(context.Canceled)
		if _, err := m.NewUDP(); err == nil {
			t.Fatal("session admitted after shutdown")
		}
		if before.ActiveUDP != 1 || l.Snapshot() != (LifecycleSnapshot{ActiveSessions: 1, ActiveTCP: 1, RemoteCloses: 1}) {
			t.Fatal("late cleanup affected another session")
		}
		other.close(context.DeadlineExceeded)
		if l.Snapshot().TimeoutCloses != 1 {
			t.Fatal("missing timeout")
		}
	})
}

func TestFastOpenFailureClosesOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		want error
	}{
		{"rejected", []byte{1, 0, 0}, coreErrs.DialError{}},
		{"truncated", []byte{0}, io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			l := new(Lifecycle)
			s := l.start(t.Context())
			s.add(1, 0)
			c := &tcpConn{Orig: a, lifecycle: s}
			go func() { _, _ = b.Write(tc.wire); _ = b.Close() }()
			var wg sync.WaitGroup
			for range 2 {
				wg.Go(func() {
					if _, err := c.Read(make([]byte, 1)); !errors.Is(err, tc.want) {
						t.Error("response was not shared by both readers")
					}
				})
			}
			wg.Wait()
			if l.Snapshot().ActiveTCP != 0 || !c.closed {
				t.Fatal("failed fast open left a stream active")
			}
			_ = c.Close()
			if l.Snapshot().ActiveTCP != 0 {
				t.Fatal("double decrement")
			}
		})
	}
}

func TestFastOpenSuccessAndBlockedWriteClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		c := &tcpConn{Orig: a}
		go func() {
			_ = protocol.WriteTCPResponse(b, true, "")
			_, _ = b.Write([]byte("x"))
		}()
		var data [1]byte
		if _, err := c.Read(data[:]); err != nil || data[0] != 'x' {
			t.Fatal("first payload lost")
		}
		done := make(chan error, 1)
		go func() { _, err := c.Write(data[:]); done <- err }()
		synctest.Wait()
		_ = c.Close()
		if <-done == nil {
			t.Fatal("blocked write survived close")
		}
		if !errors.Is(c.SetDeadline(time.Time{}), net.ErrClosed) || !errors.Is(c.SetWriteDeadline(time.Time{}), net.ErrClosed) {
			t.Fatal("deadline reset was accepted after close")
		}
	})
}

func TestFastOpenTimeoutPreservesPartialResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		c := &tcpConn{Orig: a}
		defer c.Close()
		go func() { _, _ = b.Write([]byte{1}) }()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		var data [1]byte
		var timeout net.Error
		if _, err := c.Read(data[:]); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatal("expected read timeout")
		}
		_ = c.SetReadDeadline(time.Time{})
		// Without the saved rejection byte the rest looks like success + payload.
		go func() { _, _ = b.Write([]byte{0, 0, 0, 'x'}) }()
		if n, err := c.Read(data[:]); n != 0 || !errors.Is(err, coreErrs.DialError{}) {
			t.Fatal("partial rejection was parsed as a new response")
		}
	})
}
