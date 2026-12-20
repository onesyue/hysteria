package server

import (
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestUDPInvalidFragmentsBeforeAdmission(t *testing.T) {
	sm := newUDPSessionManager(&idleTestIO{}, &idleTestEvents{}, time.Minute, 1)
	defer sm.cleanup(false)
	for _, count := range []uint8{0, 2} {
		msg := udpMsg(1)
		msg.FragCount, msg.FragID = count, count
		wire := make([]byte, msg.Size())
		msg.Serialize(wire)
		logger := &countingTrafficLogger{allow: true}
		io := &udpIOImpl{
			Conn: &receiveOnceUDPConn{datagram: wire}, TrafficLogger: logger,
			CanAdmitSession: func(uint32) bool {
				t.Error("malformed fragment reached session admission")
				return true
			},
		}
		if got, err := io.ReceiveMessage(); got != nil || err == nil || logger.calls != 0 {
			t.Errorf("count=%d: packet=%v err=%v accounting calls=%d", count, got, err, logger.calls)
		}
		sm.feed(msg)
	}
	if sm.Count() != 0 {
		t.Fatal("malformed fragment reserved a session")
	}
}

func TestUDPIncompleteTrafficCannotPinSession(t *testing.T) {
	sm := newUDPSessionManager(&idleTestIO{}, &idleTestEvents{}, time.Minute, 1)
	defer sm.cleanup(false)
	partial := udpMsg(1)
	partial.FragCount = 2
	sm.feed(partial)
	sm.m[1].Last.Set(time.Now().Add(-2 * time.Minute))
	sm.feed(partial) // duplicate
	next := *partial
	next.PacketID++
	sm.feed(&next) // replacement without delivering a packet
	sm.cleanup(true)
	if sm.Count() != 0 || !sm.canAdmit(2) {
		t.Fatal("incomplete packets kept the only slot alive")
	}
}

type pendingHookIO struct {
	idleTestIO
	completeAt   int
	calls, dials int
}

func (io *pendingHookIO) Hook(packets [][]byte, _ *string) (bool, error) {
	io.calls++
	return len(packets) == io.completeAt, nil
}

func (io *pendingHookIO) UDP(addr string) (UDPConn, error) {
	io.dials++
	return io.idleTestIO.UDP(addr)
}

func TestUDPWaitingHookBounds(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		size, packets, calls int
		complete             bool
	}{
		{"packet limit", 1, 8, 8, false},
		{"byte limit", 32768, 2, 2, false},
		{"byte overflow", 32769, 2, 1, false},
		{"exact fit", 8192, 8, 8, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			io := &pendingHookIO{}
			if tt.complete {
				io.completeAt = tt.packets
			}
			sm := newUDPSessionManager(io, &idleTestEvents{}, time.Minute, 1)
			defer sm.workers.Wait()
			defer sm.cleanup(false)
			for range tt.packets {
				msg := udpMsg(1)
				msg.Data = make([]byte, tt.size)
				sm.feed(msg)
			}
			if io.calls != tt.calls {
				t.Fatalf("hook called %d times, want %d", io.calls, tt.calls)
			}
			if tt.complete {
				if sm.Count() != 1 || io.dials != 1 || len(sm.m[1].held) != 0 {
					t.Fatal("hook could not complete at the limit")
				}
				return
			}
			if sm.Count() != 0 || io.dials != 0 {
				t.Fatal("waiting hook retained the slot or dialed")
			}
			io.completeAt = 1
			sm.feed(udpMsg(2))
			if sm.Count() != 1 || io.dials != 1 {
				t.Fatal("freed slot was not reusable")
			}
		})
	}
}

type sessionIDEvents struct {
	idleTestEvents
	id uint32
}

func (e *sessionIDEvents) New(id uint32, _ string) { e.id = id }

func TestUDPSessionDoesNotRetainFirstFragment(t *testing.T) {
	events := &sessionIDEvents{}
	sm := newUDPSessionManager(&idleTestIO{}, events, time.Minute, 1)
	defer sm.workers.Wait()
	defer sm.cleanup(false)
	first := udpMsg(1)
	first.FragCount = 2
	last := *first
	last.FragID = 1
	sm.feed(first)
	first.SessionID++ // the receive buffer may now be reused
	sm.feed(&last)
	if events.id != last.SessionID {
		t.Fatalf("logged session %d, want %d", events.id, last.SessionID)
	}
}

type delayedHookIO struct {
	idleTestIO
	started, resume chan struct{}
}

func (io *delayedHookIO) Hook([][]byte, *string) (bool, error) {
	close(io.started)
	<-io.resume
	return true, nil
}

func TestUDPIdleEvictionDuringHook(t *testing.T) {
	io := &delayedHookIO{started: make(chan struct{}), resume: make(chan struct{})}
	events := &idleTestEvents{}
	sm := newUDPSessionManager(io, events, time.Minute, 1)
	defer sm.workers.Wait()
	defer sm.cleanup(false)

	done := make(chan struct{})
	go func() {
		sm.feed(udpMsg(1))
		close(done)
	}()
	<-io.started
	old := sm.m[1]
	old.Last.Set(time.Now().Add(-2 * time.Minute))
	sm.cleanup(true)
	// Reuse the same ID before the old hook returns.
	sm.feed(&protocol.UDPMessage{SessionID: 1, FragCount: 2, Addr: "test", Data: []byte{1}})
	close(io.resume)
	<-done
	if sm.m[1] == nil || sm.m[1] == old || old.conn != nil || events.closedCount() != 1 {
		t.Fatal("late hook result interfered with eviction or replacement")
	}
}
