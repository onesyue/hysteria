package server

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type lifecycleConn struct {
	*idleTestConn
	writes atomic.Int32
}

func (c *lifecycleConn) WriteTo(b []byte, _ string) (int, error) {
	c.writes.Add(1)
	return len(b), nil
}

type lifecycleIO struct {
	idleTestIO
	conn    *lifecycleConn
	dials   atomic.Int32
	check   func()
	dial    func()
	dialErr error
}

func (io *lifecycleIO) UDP(string) (UDPConn, error) {
	io.dials.Add(1)
	if io.dial != nil {
		io.dial()
	}
	return io.conn, io.dialErr
}

func (io *lifecycleIO) CheckUDP(string) error {
	if io.check != nil {
		io.check()
	}
	return nil
}

func TestUDPSessionConcurrentPackets(t *testing.T) {
	io := &lifecycleIO{conn: &lifecycleConn{idleTestConn: newIdleTestConn()}}
	events := &idleTestEvents{}
	sm := newUDPSessionManager(io, events, time.Minute, 1)
	sm.diagnostics = &Diagnostics{}

	const packets = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range packets {
		wg.Go(func() {
			<-start
			sm.feed(udpMsg(1))
		})
	}
	close(start)
	wg.Wait()
	sm.feed(udpMsg(2))
	sm.cleanup(false)
	sm.workers.Wait()

	if got := io.dials.Load(); got != 1 {
		t.Errorf("got %d dials for one slot", got)
	}
	if got := io.conn.writes.Load(); got != packets {
		t.Errorf("got %d writes, want %d", got, packets)
	}
	want := DiagnosticsSnapshot{UDPSessionsOpened: 1, UDPSessionsClosed: 1, UDPSessionLimitDrops: 1}
	if got := sm.diagnostics.Snapshot(); got != want || events.closedCount() != 1 {
		t.Errorf("unexpected session accounting %+v, close callbacks %d", got, events.closedCount())
	}
}

func TestUDPSessionCloseDuringAddressCheck(t *testing.T) {
	io := &lifecycleIO{conn: &lifecycleConn{idleTestConn: newIdleTestConn()}}
	events := &idleTestEvents{}
	sm := newUDPSessionManager(io, events, time.Minute, 1)
	sm.feed(udpMsg(1))
	entry := sm.m[1]
	started, resume := make(chan struct{}), make(chan struct{})
	io.check = func() {
		close(started)
		<-resume
	}
	done := make(chan error, 1)
	go func() {
		msg := udpMsg(1)
		msg.Addr = "other"
		_, err := entry.Feed(msg)
		done <- err
	}()
	<-started
	entry.CloseWithErr(net.ErrClosed)
	old := io.conn
	io.conn = &lifecycleConn{idleTestConn: newIdleTestConn()}
	sm.feed(udpMsg(1)) // The old packet must not affect the replacement.
	close(resume)
	err := <-done
	if !errors.Is(err, net.ErrClosed) || old.writes.Load() != 1 || io.conn.writes.Load() != 1 {
		t.Errorf("late policy result reached WriteTo: err=%v old=%d new=%d", err, old.writes.Load(), io.conn.writes.Load())
	}
	sm.cleanup(false)
	sm.workers.Wait()
}

func TestUDPSessionFailedDialTypedNil(t *testing.T) {
	// Returning a nil *lifecycleConn as UDPConn must not result in a Close call.
	io := &lifecycleIO{dialErr: net.ErrClosed}
	events := &idleTestEvents{}
	sm := newUDPSessionManager(io, events, time.Minute, 1)
	sm.feed(udpMsg(1))
	if sm.Count() != 0 || !sm.canAdmit(2) || events.closedCount() != 1 {
		t.Fatal("failed dial did not release its slot exactly once")
	}
}

func TestUDPSessionIdleDuringDial(t *testing.T) {
	io := &lifecycleIO{conn: &lifecycleConn{idleTestConn: newIdleTestConn()}}
	events := &idleTestEvents{}
	sm := newUDPSessionManager(io, events, time.Minute, 2)
	sm.diagnostics = &Diagnostics{}
	partial := udpMsg(1)
	partial.FragCount = 2
	sm.feed(partial)
	started, resume := make(chan struct{}), make(chan struct{})
	io.dial = func() {
		close(started)
		<-resume
	}
	done := make(chan struct{})
	go func() {
		sm.feed(udpMsg(2))
		close(done)
	}()
	<-started
	for _, entry := range sm.m {
		entry.Last.Set(time.Now().Add(-2 * time.Minute))
	}
	sm.cleanup(true)
	if sm.Count() != 1 || sm.canAdmit(2) || events.closedCount() != 1 {
		t.Error("cleanup must release the fragment but keep the closing dial reserved")
	}
	sm.feed(udpMsg(2)) // Must return without waiting for the closing dial.
	partial.SessionID = 3
	sm.feed(partial)
	if sm.canAdmit(4) {
		t.Error("capacity released before the late socket was closed")
	}
	close(resume)
	<-done
	select {
	case <-io.conn.closed:
	default:
		t.Error("late socket was not closed")
	}
	if io.conn.writes.Load() != 0 || !sm.canAdmit(4) || sm.diagnostics.Snapshot().UDPIdleCloses != 2 {
		t.Error("late dial forwarded a packet or failed to release its slot")
	}
	sm.cleanup(false)
	sm.workers.Wait()
}

func TestUDPSessionShutdownRejectsPackets(t *testing.T) {
	events := &idleCloseCallback{}
	sm := newUDPSessionManager(&idleTestIO{}, events, time.Minute, 1)
	sm.feed(udpMsg(1))
	events.onClose = func(id uint32) {
		if sm.canAdmit(id) || sm.canAdmit(id+1) {
			t.Error("admission reopened while shutdown was notifying the logger")
		}
		partial := udpMsg(id)
		partial.FragCount = 2
		sm.feed(partial)
	}
	sm.cleanup(false)
	sm.workers.Wait()
	if sm.Count() != 0 || sm.canAdmit(2) || events.closedCount() != 1 {
		t.Fatal("a packet resurrected the manager during shutdown")
	}
}
