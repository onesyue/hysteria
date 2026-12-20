package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

// The second Accept is reached only after Serve registered the first client.
type registeredListener struct {
	serverListener
	first      *quic.Conn
	registered chan *quic.Conn
}

func (l *registeredListener) Accept(ctx context.Context) (*quic.Conn, error) {
	if l.first != nil {
		l.registered <- l.first
	}
	conn, err := l.serverListener.Accept(ctx)
	l.first = conn
	return conn, err
}

func TestServerShutdownDrainsEstablishedClients(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("../internal/integration_tests/test.crt", "../internal/integration_tests/test.key")
	if err != nil {
		t.Fatal("无法加载测试证书")
	}
	for _, mode := range []string{"peer", "cancel", "close"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			udp, err := net.ListenPacket("udp4", "localhost:0")
			if err != nil {
				t.Fatal("无法创建测试监听器")
			}
			srv, err := NewServer(&Config{
				Conn:          udp,
				TLSConfig:     TLSConfig{Certificates: []tls.Certificate{cert}},
				Authenticator: sessionLimitAuth{},
				AuthTimeout:   time.Minute,
			})
			if err != nil {
				_ = udp.Close()
				t.Fatal("无法创建测试服务")
			}
			defer srv.Close()
			s := srv.(*serverImpl)
			registered := make(chan *quic.Conn, 1)
			s.listener = &registeredListener{serverListener: s.listener, registered: registered}
			served := make(chan error, 1)
			go func() { served <- srv.Serve() }()
			client, err := quic.DialAddr(ctx, udp.LocalAddr().String(), &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{http3.NextProtoH3},
			}, nil)
			if err != nil {
				t.Fatal("测试连接建立失败")
			}
			defer client.CloseWithError(0, "")
			var conn *quic.Conn
			select {
			case conn = <-registered:
			case <-ctx.Done():
				t.Fatal("连接未登记")
			}
			drainCtx, stop := context.WithCancel(ctx)
			defer stop()
			done := make(chan error, 1)
			go func() { done <- srv.(GracefulServer).Shutdown(drainCtx) }()
			select {
			case err := <-served:
				if !errors.Is(err, quic.ErrServerClosed) {
					t.Fatal("监听器退出错误不符")
				}
			case <-ctx.Done():
				t.Fatal("排空未停止监听")
			}
			if !errors.Is(srv.Serve(), quic.ErrServerClosed) || conn.Context().Err() != nil {
				t.Fatal("排空时应拒绝新连接并保留现有连接")
			}
			select {
			case <-done:
				t.Fatal("现有连接尚未结束，排空却已返回")
			default:
			}

			var want error
			switch mode {
			case "peer":
				_ = client.CloseWithError(0, "")
			case "cancel":
				stop()
				want = context.Canceled
			case "close":
				if err := srv.Close(); err != nil {
					t.Fatal("立即关闭失败")
				}
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatal("排空返回错误不符")
				}
			case <-ctx.Done():
				t.Fatal("排空未按时返回")
			}
			select {
			case <-s.closeDone:
			case <-ctx.Done():
				t.Fatal("连接关闭后未完成后台清理")
			}
			if conn.Context().Err() == nil || len(s.conns) != 0 || srv.Close() != nil {
				t.Fatal("关闭后仍有活动连接或重复关闭失败")
			}
		})
	}
}

type failedCloseListener struct {
	entered chan struct{}
	err     error
}

func (l *failedCloseListener) Accept(ctx context.Context) (*quic.Conn, error) {
	close(l.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

func (l *failedCloseListener) Close() error { return l.err }

type shutdownResource struct {
	net.PacketConn
	calls  int
	err    error
	resume chan struct{}
}

func (r *shutdownResource) Close() error {
	r.calls++
	if r.resume != nil {
		<-r.resume
	}
	return r.err
}

func TestServerShutdownCanceledBeforeServe(t *testing.T) {
	socket := &shutdownResource{}
	s := newServerImpl(&Config{Conn: socket}, &shutdownResource{}, &failedCloseListener{}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(s.Shutdown(ctx), context.Canceled) || !errors.Is(s.Serve(), quic.ErrServerClosed) {
		t.Error("已取消的排空请求也必须立即阻止接收新连接")
	}
	if s.Close() != nil || s.Shutdown(t.Context()) != nil || socket.calls != 1 {
		t.Error("未开始监听时也应恰好释放一次资源")
	}
}

func TestServerShutdownBoundsWaitAndJoinsErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listener := &failedCloseListener{entered: make(chan struct{}), err: errors.New("监听关闭失败")}
		transport := &shutdownResource{err: errors.New("传输关闭失败")}
		socket := &shutdownResource{err: errors.New("套接字关闭失败")}
		cleanup := &shutdownResource{err: errors.New("清理失败"), resume: make(chan struct{})}
		s := newServerImpl(&Config{Conn: socket, Cleanup: cleanup}, transport, listener, nil)
		served := make(chan error, 1)
		go func() { served <- s.Serve() }()
		<-listener.entered

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if !errors.Is(s.Shutdown(ctx), context.DeadlineExceeded) {
			t.Error("超时后排空应有界返回")
		}
		if !errors.Is(<-served, quic.ErrServerClosed) {
			t.Error("关闭监听器失败时仍须唤醒接收循环")
		}
		results := make(chan error, 3)
		go func() { results <- s.Close() }()
		go func() { results <- s.Close() }()
		go func() { results <- s.Shutdown(t.Context()) }()
		synctest.Wait()
		if len(results) != 0 || cleanup.calls != 1 {
			t.Error("清理阻塞时关闭调用不应提前返回或重复执行")
		}
		close(cleanup.resume)
		for range cap(results) {
			err := <-results
			for _, cause := range []error{listener.err, transport.err, socket.err, cleanup.err} {
				if !errors.Is(err, cause) {
					t.Error("并发关闭丢失了底层错误")
				}
			}
		}
		if transport.calls != 1 || socket.calls != 1 || cleanup.calls != 1 {
			t.Error("底层资源必须恰好关闭一次")
		}
	})
}
