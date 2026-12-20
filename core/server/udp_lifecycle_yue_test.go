package server

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func TestUDPDisconnectDiscardsQueuedDatagram(t *testing.T) {
	msg := udpMsg(1)
	b := make([]byte, protocol.MaxUDPSize)
	conn := &receiveOnceUDPConn{datagram: b[:msg.Serialize(b)]}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	logger := &countingTrafficLogger{allow: true}
	io := &udpIOImpl{Conn: conn, Context: ctx, TrafficLogger: logger}
	if got, err := io.ReceiveMessage(); got != nil || !errors.Is(err, context.Canceled) || logger.tx != 0 {
		t.Fatal("断开后不得接收或计费排队中的数据报")
	}
}

type blockingCloseEvents struct {
	idleTestEvents
	resume chan struct{}
}

func (l *blockingCloseEvents) Close(id uint32, err error) {
	l.idleTestEvents.Close(id, err)
	<-l.resume
}

func TestUDPIdleExpiryReservesSlotThroughCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		io := &idleTestIO{msgs: make(chan *protocol.UDPMessage, 1)}
		events := &blockingCloseEvents{resume: make(chan struct{})}
		sm := newUDPSessionManager(io, events, idleCleanupInterval, 1)
		done := make(chan error, 1)
		go func() { done <- sm.Run() }()
		io.msgs <- udpMsg(1)
		synctest.Wait()
		<-time.After(idleCleanupInterval)
		synctest.Wait()
		if sm.canAdmit(2) || events.closedCount() != 0 {
			t.Error("达到超时边界时不应提前过期")
		}
		<-time.After(idleCleanupInterval)
		synctest.Wait()
		if sm.canAdmit(1) || sm.canAdmit(2) || sm.Count() != 1 || events.closedCount() != 1 {
			t.Error("回调结束前应保留名额并在计费前拒绝新流量")
		}
		close(events.resume)
		synctest.Wait()
		if !sm.canAdmit(2) || sm.idleCleanupActive() {
			t.Error("回调结束后应释放名额并停止空闲计时器")
		}
		io.msgs <- udpMsg(2)
		synctest.Wait()
		close(io.msgs)
		<-done
		if sm.idleCleanupActive() || sm.Count() != 0 || events.closedCount() != 2 {
			t.Fatal("管理器退出后仍有会话或定时器")
		}
	})
}

// Refresh the other candidate after the scan, regardless of map iteration order.
type refreshOnClose struct {
	idleTestEvents
	sm *udpSessionManager
}

func (l *refreshOnClose) Close(id uint32, err error) {
	l.idleTestEvents.Close(id, err)
	if l.closedCount() == 1 {
		l.sm.feed(udpMsg(3 - id))
	}
}

func TestUDPExpiryRechecksActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := &refreshOnClose{}
		sm := newUDPSessionManager(&idleTestIO{}, events, time.Minute, 2)
		events.sm = sm
		defer sm.cleanup(false)
		sm.feed(udpMsg(1))
		sm.feed(udpMsg(2))
		for _, e := range sm.m {
			e.Last.Set(time.Now().Add(-2 * time.Minute))
		}
		sm.cleanup(true)
		if sm.Count() != 1 || events.closedCount() != 1 {
			t.Fatal("清理误关了扫描后恢复活跃的会话")
		}
	})
}

type delayedReadIO struct {
	idleTestIO
	*idleTestConn
	release chan struct{}
	sent    int
}

func (io *delayedReadIO) UDP(string) (UDPConn, error) { return io, nil }

func (io *delayedReadIO) ReadFrom(b []byte) (int, string, error) {
	<-io.closed
	<-io.release
	if io.sent != 0 {
		return 0, "", net.ErrClosed
	}
	return copy(b, "reply"), "example.test:53", nil
}

func (io *delayedReadIO) SendMessage([]byte, *protocol.UDPMessage) error {
	io.sent++
	return nil
}

func TestUDPDisconnectJoinsReceivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		io := &delayedReadIO{
			idleTestIO:   idleTestIO{msgs: make(chan *protocol.UDPMessage, 1)},
			idleTestConn: newIdleTestConn(),
			release:      make(chan struct{}),
		}
		events := &idleTestEvents{}
		sm := newUDPSessionManager(io, events, time.Minute, 1)
		io.msgs <- udpMsg(1)
		close(io.msgs)
		done := make(chan error, 1)
		go func() { done <- sm.Run() }()
		<-io.closed
		synctest.Wait()
		if len(done) != 0 {
			t.Error("接收协程尚未退出，管理器已返回")
		}
		close(io.release)
		if <-done == nil || sm.idleCleanupActive() || sm.Count() != 0 || events.closedCount() != 1 {
			t.Error("断开后清理未完成或丢失了接收错误")
		}
		synctest.Wait()
		if io.sent != 0 {
			t.Error("已关闭的会话仍转发了迟到的数据报")
		}
	})
}
