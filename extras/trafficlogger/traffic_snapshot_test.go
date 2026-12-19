package trafficlogger

import (
	"encoding/json"
	"math"
	"net/http"
	"sync"
	"testing"
)

func TestUnsupportedStatsServer(t *testing.T) {
	type other struct{ TrafficStatsServer }
	for _, s := range []TrafficStatsServer{nil, (*trafficStatsServerImpl)(nil), other{}} {
		if got, ok := SnapshotTraffic(s); ok || got != (TrafficSnapshot{}) {
			t.Error("不支持的实现返回了流量快照")
		}
		if got, ok := LookupUser(s, "a"); ok || got != (UserSnapshot{}) {
			t.Error("不支持的实现返回了用户快照")
		}
	}
}

func TestTrafficSnapshotLifecycle(t *testing.T) {
	s := NewTrafficStatsServer("test")
	if got, ok := SnapshotTraffic(s); !ok || got != (TrafficSnapshot{}) {
		t.Fatal("初始快照应全部为零")
	}
	s.LogOnlineState("a", true)
	s.LogOnlineState("a", true)
	s.LogOnlineState("b", true)
	s.LogTraffic("a", 1, 2)
	s.LogTraffic("c", 3, 4)
	s.LogTraffic("d", 0, 0)
	check := func(id string, want UserSnapshot, found bool) {
		t.Helper()
		if got, ok := LookupUser(s, id); ok != found || got != want {
			t.Fatalf("用户快照为 %+v、%t，期望 %+v、%t", got, ok, want, found)
		}
	}
	check("a", UserSnapshot{Connections: 2, Tx: 1, Rx: 2}, true)
	check("b", UserSnapshot{Connections: 1}, true)
	check("c", UserSnapshot{Tx: 3, Rx: 4}, true)
	check("d", UserSnapshot{}, true)
	check("absent", UserSnapshot{}, false)
	before, ok := SnapshotTraffic(s)
	if !ok || before != (TrafficSnapshot{ActiveUsers: 2, Tx: 4, Rx: 6}) {
		t.Fatal("应按用户去重，并计入离线用户流量")
	}
	s.LogOnlineState("a", false)
	s.LogOnlineState("b", false)
	w := statsRequest(s, "GET", "/traffic?clear=true", "test", "")
	if w.Body.String() != `{"a":{"tx":1,"rx":2},"c":{"tx":3,"rx":4},"d":{"tx":0,"rx":0}}` {
		t.Fatal("查询改变了流量记录")
	}
	check("a", UserSnapshot{Connections: 1}, true)
	check("b", UserSnapshot{}, false)
	check("c", UserSnapshot{}, false)
	if got, ok := SnapshotTraffic(s); !ok || got != (TrafficSnapshot{ActiveUsers: 1}) {
		t.Fatal("清零应保留在线用户")
	}
}

func TestLookupPreservesKick(t *testing.T) {
	s := NewTrafficStatsServer("")
	w := statsRequest(s, "POST", "/kick", "", "[\"a\",\"a\"]\n")
	if w.Code != http.StatusOK {
		t.Fatal("合法请求被拒绝")
	}
	if _, ok := LookupUser(s, "a"); ok {
		t.Error("待踢出用户不应凭空产生记录")
	}
	if s.LogTraffic("a", 0, 0) || !s.LogTraffic("a", 2, 3) {
		t.Fatal("踢出标记应只在第一次流量事件时生效")
	}
	if got, ok := LookupUser(s, "a"); !ok || got != (UserSnapshot{Tx: 2, Rx: 3}) {
		t.Error("踢出后的流量记录错误")
	}
}

func TestSnapshotByteOverflow(t *testing.T) {
	s := NewTrafficStatsServer("")
	s.LogTraffic("a", math.MaxUint64, 1)
	s.LogTraffic("b", 1, 2)
	if got, ok := LookupUser(s, "a"); !ok || got.Overflow {
		t.Error("恰好达到上限不应标记溢出")
	}
	if got, ok := SnapshotTraffic(s); !ok || got != (TrafficSnapshot{Tx: math.MaxUint64, Rx: 3, Overflow: true}) {
		t.Error("合计溢出应保留上限和另一方向的字节数")
	}
	statsRequest(s, "GET", "/traffic?clear=true", "", "")
	s.LogTraffic("a", 1, math.MaxUint64)
	s.LogTraffic("a", 2, 1)
	s.LogTraffic("a", 1, 0)
	if got, ok := LookupUser(s, "a"); !ok || got != (UserSnapshot{Tx: 4, Rx: math.MaxUint64, Overflow: true}) {
		t.Error("用户溢出标记应保留至清零")
	}
	if got, ok := SnapshotTraffic(s); !ok || !got.Overflow {
		t.Error("合计快照遗漏用户溢出")
	}
	statsRequest(s, "GET", "/traffic?clear=true", "", "")
	if got, ok := SnapshotTraffic(s); !ok || got != (TrafficSnapshot{}) {
		t.Error("清零后仍有溢出或残余字节")
	}
}

func TestConcurrentTrafficClear(t *testing.T) {
	s := NewTrafficStatsServer("")
	const writers, rounds = 8, 100
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			s.LogOnlineState("a", true)
			for range rounds {
				s.LogTraffic("a", 1, 2)
				if got, ok := SnapshotTraffic(s); !ok || got.ActiveUsers != 1 || got.Rx != 2*got.Tx {
					t.Error("并发快照不一致")
					return
				}
				if user, ok := LookupUser(s, "a"); !ok || user.Connections < 1 || user.Rx != 2*user.Tx {
					t.Error("并发用户快照不一致")
					return
				}
			}
			s.LogOnlineState("a", false)
		})
	}
	var total trafficStatsEntry
	drain := func() {
		w := statsRequest(s, "GET", "/traffic?clear=true", "", "")
		var entries map[string]trafficStatsEntry
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &entries) != nil || entries == nil {
			t.Error("无法读取清零响应")
			return
		}
		total.Tx += entries["a"].Tx
		total.Rx += entries["a"].Rx
	}
	for range rounds {
		drain()
	}
	wg.Wait()
	drain()
	if total.Tx != writers*rounds || total.Rx != 2*writers*rounds {
		t.Fatalf("并发清零丢失或重复计数，合计为 %+v", total)
	}
	if _, ok := LookupUser(s, "a"); ok {
		t.Error("全部下线并清零后仍有记录")
	}
}
