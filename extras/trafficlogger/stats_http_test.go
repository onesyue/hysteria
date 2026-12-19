package trafficlogger

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func statsRequest(s TrafficStatsServer, method, path, auth, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestStatsHTTP(t *testing.T) {
	const zero = `{"a":{"tx":0,"rx":0}}`
	for _, tc := range []struct {
		name, method, path, auth string
		status                   int
		body                     string
	}{
		{"未授权清零", "GET", "/traffic?clear=true", "", 401, ""},
		{"错误凭据", "GET", "/online", "wrong", 401, ""},
		{"错误方法", "POST", "/traffic?clear=true", "test", 404, ""},
		{"未知路径", "GET", "/stats", "test", 404, ""},
		{"无效清零参数", "GET", "/traffic?clear=bad", "test", 200, zero},
		{"零字节", "GET", "/traffic", "test", 200, zero},
		{"返回清零前数据", "GET", "/traffic?clear=1", "test", 200, zero},
		{"同一用户多条连接", "GET", "/online", "test", 200, `{"a":2}`},
		{"空流列表", "GET", "/dump/streams", "test", 200, "{\"streams\":[]}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTrafficStatsServer("test")
			s.LogOnlineState("absent", false)
			s.LogOnlineState("a", true)
			s.LogOnlineState("a", true)
			s.LogTraffic("a", 0, 0)
			w := statsRequest(s, tc.method, tc.path, tc.auth, "")
			if w.Code != tc.status {
				t.Fatalf("状态码为 %d，期望 %d", w.Code, tc.status)
			}
			if tc.body != "" && (w.Header().Get("Content-Type") != "application/json; charset=utf-8" || w.Body.String() != tc.body) {
				t.Errorf("响应格式或内容错误，期望 %s", tc.body)
			}
			want := zero
			if tc.status == http.StatusOK && tc.path == "/traffic?clear=1" {
				want = "{}"
			}
			if statsRequest(s, "GET", "/traffic", "test", "").Body.String() != want {
				t.Error("请求后的流量记录不符合预期")
			}
		})
	}
}

func TestStatsCounterLimits(t *testing.T) {
	s := NewTrafficStatsServer("").(*trafficStatsServerImpl)
	s.LogTraffic("a", math.MaxUint64-1, 1)
	s.LogTraffic("a", 2, 2)
	s.LogTraffic("b", 1, math.MaxUint64)
	s.LogTraffic("b", 0, 1)
	w := statsRequest(s, "GET", "/traffic?clear=true", "", "")
	if w.Body.String() != `{"a":{"tx":18446744073709551615,"rx":3},"b":{"tx":1,"rx":18446744073709551615}}` {
		t.Errorf("字节数溢出后未按方向保留上限，得到 %s", w.Body)
	}
	s.OnlineMap["a"] = math.MaxInt
	s.LogOnlineState("a", true)
	w = statsRequest(s, "GET", "/online", "", "")
	if w.Body.String() != `{"a":`+strconv.Itoa(math.MaxInt)+`}` {
		t.Errorf("连接数溢出，得到 %s", w.Body)
	}
}

func TestKickRejectsMalformedBatch(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"空请求", ""},
		{"空值", "null"},
		{"空元素", `["a",null]`},
		{"非字符串", `["a",1]`},
		{"第二个数组", `["a"] []`},
		{"尾部杂项", `["a"]x`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTrafficStatsServer("")
			w := statsRequest(s, "POST", "/kick", "", tc.body)
			if w.Code != http.StatusBadRequest || !s.LogTraffic("a", 0, 0) || !s.LogTraffic("", 0, 0) {
				t.Error("无效请求应整体拒绝且不影响用户")
			}
		})
	}
}

type statsWriter struct {
	*httptest.ResponseRecorder
	check func()
}

func (w statsWriter) Write(data []byte) (int, error) {
	w.check()
	return w.ResponseRecorder.Write(data)
}

func TestStatsUnlockBeforeWrite(t *testing.T) {
	s := NewTrafficStatsServer("").(*trafficStatsServerImpl)
	for _, path := range []string{"/online", "/traffic", "/traffic?clear=true"} {
		t.Run(path, func(t *testing.T) {
			w := statsWriter{httptest.NewRecorder(), func() {
				if !s.Mutex.TryLock() {
					t.Fatal("写出响应时仍持有计数锁")
				}
				s.Mutex.Unlock()
			}}
			s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		})
	}
}
