package diagnostics

import (
	"net"
	"sync"
	"testing"

	"github.com/apernet/hysteria/extras/v2/correctnet"
	"github.com/apernet/hysteria/extras/v2/realm"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
	"github.com/apernet/hysteria/extras/v2/utils"
)

type sink struct{ net.PacketConn }

func (sink) ReadFrom([]byte) (int, net.Addr, error)    { return 0, nil, net.ErrClosed }
func (sink) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (sink) Close() error                              { return nil }

func TestSnapshotLifecycle(t *testing.T) {
	t.Setenv("HYSTERIA_UDPHOP_DEBUG", "false")
	relay, err := realm.NewPunchPacketConn(sink{}, 1)
	if err != nil {
		t.Fatal("无法创建合成连接")
	}
	defer relay.Close()
	hop, err := udphop.NewUDPHopPacketConn(&udphop.UDPHopAddr{Ports: []uint16{1}}, udphop.HopIntervalConfig{}, func() (net.PacketConn, error) { return sink{}, nil })
	if err != nil {
		t.Fatal("无法创建合成传输")
	}
	defer hop.Close()
	exercise := func() {
		_, _, _ = relay.ReadFrom(nil)
		_, _ = hop.WriteTo(nil, nil)
		utils.ParsePortUnion("*")
		_, _ = correctnet.ListenPacket("ip:65536", "")
	}
	exercise()
	if Read() != (Snapshot{}) {
		t.Fatal("默认开启了计数")
	}
	SetEnabled(true)
	defer SetEnabled(false)
	exercise()
	SetEnabled(true)
	got := Read()
	if got.Realm.ReadErrors != 1 || got.UDPHop.Written != 1 || got.PortUnion.Wildcard != 1 || got.CorrectNet.Wildcard != 1 {
		t.Fatal("跨包快照与事件不符")
	}
	got.PortUnion.Wildcard = 0
	if Read().PortUnion.Wildcard != 1 {
		t.Fatal("修改副本影响了计数")
	}
	SetEnabled(false)
	exercise()
	SetEnabled(true)
	if Read() != (Snapshot{}) {
		t.Fatal("重新启用后仍然保留上一轮计数")
	}
}

func TestConcurrentSnapshot(t *testing.T) {
	SetEnabled(true)
	defer SetEnabled(false)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				utils.ParsePortUnion("1")
				_ = Read()
			}
		})
	}
	wg.Wait()
	if Read().PortUnion.Single != 800 {
		t.Fatal("并发计数不一致")
	}
	for range 4 {
		wg.Go(func() {
			for range 50 {
				SetEnabled(false)
				utils.ParsePortUnion("1")
				_ = Read()
				SetEnabled(true)
			}
		})
	}
	wg.Wait()
}
