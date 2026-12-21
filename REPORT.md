# UDP 会话生命周期与空闲回收

## 变更与验收

基线为 `c932cb7`。沿用 `YUE_FORK.md` 第 14 条的每连接上限。满表拒绝新编号，同一编号串行处理数据包。关闭期间丢弃迟到的钩子、地址检查和拨号结果，成功返回的套接字关闭后才释放名额。管理器退出时停止准入。空闲扫描在达到期限的首个时钟周期回收，关闭前复查活动时间。

修复前，竞态检测发现同一名额触发 3 次拨号、关闭后写包、退出时重新准入和空闲回收晚一轮。测试改用虚拟时钟和通道同步。独立审阅指出拨号失败可能返回带类型的空指针，现仅接管拨号成功的连接，已补回归测试并通过复核。

## 验证

- 定向竞态测试连跑 20 次通过。本机 Go 1.27.1 竞态测试及 Linux Go 1.27.2 测试均通过整个 `core` 模块，各 11 个有测试的包、359 个测试及子测试，零跳过。包括真实认证连接的容量测试。
- 供应链检查和 5 项自测、安装脚本契约、格式、Go 静态检查、增量 lint、差异及暂存区密钥扫描通过。gopls 服务未识别新增文件，命令行检查通过。源码提交签名验证通过，与前进至 `1d362ce` 的 `origin/master` 试合并无冲突。
- 车道账本中，`codex-hy2-w10-udp-session-gc` 独占三个 Go 文件和本报告的写入，`gates` 只读核对门禁，`review` 只读独立审阅。下方标记指向已验证的源码提交，报告单独签名。

## 实际执行的验证命令

```sh
# 修复前复现
go test -race -count=1 -timeout=60s ./core/server -run 'TestUDP(IdleCleanup|SessionConcurrentPackets|SessionCloseDuring|SessionShutdown)'

# 最终候选
gofumpt -w -extra core/server/udp{,_idle_cleanup_yue_test,_lifecycle_yue_test}.go
go test -race -count=20 -timeout=60s ./core/server -run 'TestUDP(IdleCleanup|SessionConcurrentPackets|SessionCloseDuring|SessionIdleDuring|SessionFailedDial|SessionShutdown)'
TZ=UTC go test -race -v -count=1 -timeout=5m ./core/...
docker run --rm --name codex-hy2-w10-udp-session-gc -v "$PWD:/src:ro" -v "$(go env GOMODCACHE):/go/pkg/mod:ro" -w /src/core -e GOPROXY=off -e TZ=UTC golang:1.27.2-bookworm go test -v -count=1 -timeout=5m ./...
python3 scripts/ci/check_supply_chain.py
python3 -m unittest scripts.ci.test_check_supply_chain
bash -n scripts/install_server.sh && test "$(cat scripts/_redirects)" = "/ /install_server.sh 301"
python hyperbole.py format-check
gopls check core/server/udp.go core/server/udp_idle_cleanup_yue_test.go core/server/udp_lifecycle_yue_test.go
go vet ./core/...
golangci-lint run --new-from-rev=origin/master ./core/...
git diff --cached --check
gitleaks git --staged --redact --no-banner
git verify-commit HEAD
git merge-tree --write-tree origin/master HEAD
```

LANE-DONE be3cb963fd6b9a1c8b4896f74317d8b0531269d2
