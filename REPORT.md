# UDP 分片与 NAT 会话表

本车道基于 `origin/master@9606f9d7aeb3`。服务端的网络地址转换（NAT）会话表仍按每条已认证连接限制，默认 256 个槽，满表拒绝新会话。未完成的分片占一个槽，后续仅完整报文或回包刷新空闲时间。旧钩子返回时不能重新打开已淘汰的会话。拨号回调仅捕获会话编号，避免长期引用首片。

- 客户端入队、服务端准入及计费前过滤无效分片。单包仍忽略两个编号。重组时拒绝同一在途包的冲突分片数，并在 65,535 字节内为每个缺片预留至少一字节。
- 等待 UDP 钩子时，每会话最多 8 包、64 KiB 载荷。8 包对应内置嗅探器的窗口。边界上可以完成，超出预算或用尽预算仍要求等待就关闭该会话并释放槽。自定义钩子需遵守这个新限制。
- 全仓格式门在基线报出 3 个文件。单独的格式提交只应用检查器要求的排版变化。

## 验证

- Go 1.27.1 本机定向测试与整个 `core` 的竞态检测通过（11 个包，354 个测试及子测试，无跳过）。独立审阅未发现阻断项。供应链检查及 5 项自测、安装脚本契约、格式、`go vet`、增量 lint、差异和暂存区密钥扫描通过。
- Linux arm64、Go 1.27.2、UTC 下，`core` 11 个包和 `app` 16 个包通过。按仓库默认配置跳过需特权的 `TestUDPPortRedirectIntegration`，未计为通过。
- `extras` 首轮 14 个包通过，仅 `tinydoh.TestResolver` 外部请求遇到 EOF，单包复测也遇到 EOF。本机复测通过。Linux 下将原测试编译为独立二进制，分别在 HTTP/1.1 和默认配置下复验，均通过。未修改解析器或测试。

本机验证命令如下。最初的回归测试在修复前复现了问题，首轮服务端测试有未使用的导入，补齐并发测试后单独复现。

```sh
go test -count=1 ./core/internal/frag ./core/client ./core/server -run 'Test(DefraggerRejectsImpossiblePackets|DefraggerSinglePacketBounds|UDPInvalidFragments|UDPIncompleteTraffic|UDPWaitingHook)'
go test -count=1 ./core/server -run 'Test(UDPInvalidFragments|UDPIncompleteTraffic|UDPWaitingHook|UDPSessionDoesNotRetain|UDPIdleEviction)'
gofumpt -w -extra core/internal/frag/frag{,_diagnostics_test}.go core/client/udp{,_test}.go core/server/{config,server,udp,udp_bounds_yue_test,udp_idle_cleanup_yue_test}.go
go test -count=1 ./core/internal/frag ./core/client ./core/server -run 'Test(Frag|Defragger|UDP)'
python3 scripts/ci/check_supply_chain.py
python3 -m unittest scripts.ci.test_check_supply_chain
bash -n scripts/install_server.sh && test "$(cat scripts/_redirects)" = "/ /install_server.sh 301"
UV_COMPILE_BYTECODE=1 uv sync --frozen
env PATH="$PWD/.venv/bin:$PATH" TZ=UTC go test -race -v -count=1 -timeout=5m ./core/...
gofumpt -w -extra extras/realm/hardening_test.go app/cmd/diag_yue_test.go app/internal/mimic/mimic_test.go
.venv/bin/python hyperbole.py format-check
go vet ./core/... ./extras/... ./app/...
golangci-lint run --new-from-rev=origin/master ./core/... ./extras/... ./app/...
git diff --cached --check
gitleaks git --staged --redact --no-banner
```

全量 lint 返回非零。默认显示 76 条，取消截断后基线和候选均为 393 条，按文件和诊断内容逐条排序比较完全一致，增量检查为零。基线由 `git archive origin/master` 在本工作树内解包。两份代码分别执行以下命令。

```sh
golangci-lint run ./core/... ./extras/... ./app/...
golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./core/... ./extras/... ./app/...
```

Linux 使用工作区锁定的 `quic-go v0.65.1-yue.4` 和只读 Go 模块缓存。测试命令如下。

```sh
mkdir -p .lane
uv export --frozen --no-dev --no-emit-project -o .lane/requirements.txt
uv pip install --target .lane/linux-python --python-platform aarch64-manylinux_2_28 --python-version 3.11 --only-binary :all: --require-hashes -r .lane/requirements.txt
docker run --rm --name codex-hy2-w7-udp-frag-nat-table -v "$PWD:/src" -v "$(go env GOMODCACHE):/go/pkg/mod:ro" -w /src -e PYTHONPATH=/src/.lane/linux-python -e GOPROXY=off -e TZ=UTC golang:1.27.2-bookworm bash -ec '
ln -s /usr/bin/python3 /usr/local/bin/python
python -m compileall -q .lane/linux-python
go version
result=0
for mod in core extras app; do
  args=()
  if [[ $mod == core ]]; then args=(-timeout=5m); fi
  (cd "$mod" && go test -v -count=1 "${args[@]}" ./...) >".lane/$mod.log" 2>&1 || result=1
  grep -E "^(ok[[:space:]]|FAIL|--- FAIL|--- SKIP)" ".lane/$mod.log" || true
done
exit "$result"
'
docker run --rm -v "$PWD:/src:ro" -v "$(go env GOMODCACHE):/go/pkg/mod:ro" -w /src/extras -e GOPROXY=off -e TZ=UTC golang:1.27.2-bookworm go test -v -count=1 ./outbounds/tinydoh
TZ=UTC go test -v -count=1 ./extras/outbounds/tinydoh
docker run --rm -v "$PWD:/src" -v "$(go env GOMODCACHE):/go/pkg/mod:ro" -w /src/extras -e GOPROXY=off -e TZ=UTC golang:1.27.2-bookworm bash -ec 'go test -c -o ../.lane/tinydoh.test ./outbounds/tinydoh && GODEBUG=http2client=0 ../.lane/tinydoh.test -test.v -test.count=1'
docker run --rm -v "$PWD/.lane/tinydoh.test:/tinydoh.test:ro" -e TZ=UTC golang:1.27.2-bookworm /tinydoh.test -test.v -test.count=1
```
