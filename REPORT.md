# 混淆密钥与帧边界

车道 `codex-hy2-w10-obfs-config-validate` 从 `c932cb7` 起步，主车道独写 `extras/obfs` 和本报告。gates 只核对仓库门禁，review 独立只读审阅。末行指向已验证的签名源码提交，后一笔签名提交只添加本报告。

## 验收与结果

- Salamander 和 Gecko 统一接受 4 至 1024 字节的预共享密钥。协议没有规定上限，本次选取 1024 字节以限制初始化复制和逐包哈希的成本。密钥长度不合规时在复制前返回错误。
- Salamander 拒绝空载荷和超过 2048 字节的线帧。Gecko 拒绝保留位置位、越界填充、空末片及不合法的空片组合。保留旧端极小包的空前片兼容性。读缓冲区过小时丢弃整包，空缓冲区立即报错。
- 独立审阅提示小尺寸配置的兼容性变化。Gecko 发出的长头分片严格遵守配置上限，整包超过 `8 × (MaxPacketSize − 13)` 字节时在写入前返回 `io.ErrShortBuffer`。短头包沿用 Salamander 上限。
- 新用例在修复前复现了异常标志、过长帧和空末片被接受。修复后本机竞态测试通过 33 项，Linux 容器中 extras 全部 15 个包通过，均无跳过。定向测试覆盖长度端点、独立收发端往返、缓冲区哨兵、畸形帧后恢复和重组状态清理。
- 供应链及 5 项自测、脚本契约、格式、vet、增量 lint、差异与暂存区密钥扫描通过。已检查新增测试的关闭错误。密钥扫描误报既有常量，保留原行排版后通过，未加豁免。gopls 仅提示旧循环可简化。源码与 `origin/master@1d362ce` 试合并无冲突。

## 验证命令

从仓库根目录执行。相同命令只列一次，本机日志位于 `.lane-check/`。

```sh
TZ=UTC go test -count=1 -run '^(TestObfsKeyBoundaries|TestSalamanderObfuscator|TestSalamanderWireCompatibility|FuzzSalamanderBuffers)$' ./extras/obfs
TZ=UTC go test -count=1 -run '^(TestGeckoFrameBoundaries|TestDecodeFrameRejectsInvalid)$' ./extras/obfs
TZ=UTC go test -count=1 -run '^(TestGeckoFrameBoundaries|TestDecodeFrameRejectsInvalid|TestGeckoRoundTripSmallLongHeader|TestGeckoPaddingWithinBounds)$' ./extras/obfs
gofumpt -w -extra extras/obfs/{salamander,salamander_test,gecko,gecko_test,gecko_frame,gecko_frame_test}.go
TZ=UTC go test -count=1 -run '^(TestGeckoFragmentCapacity|TestGeckoReadBoundaries|TestGeckoRejectsInvalidPacketSize)$' ./extras/obfs
mkdir -p .lane-check
TZ=UTC go test -race -count=1 -v ./extras/obfs > .lane-check/race.log 2>&1
nohup docker run --rm --name codex-hy2-w10-obfs-config-validate -v "$PWD:/src" -v "$(go env GOMODCACHE):/go/pkg/mod:ro" -w /src/extras -e GOPROXY=off -e TZ=UTC golang:1.27.2-bookworm go test -v -count=1 ./... >.lane-check/linux.log 2>&1 </dev/null &
pid=$!
echo "$pid" > .lane-check/linux.pid
wait "$pid"
python3 -B scripts/ci/check_supply_chain.py
python3 -B -m unittest scripts.ci.test_check_supply_chain
bash -n scripts/install_server.sh && test "$(cat scripts/_redirects)" = "/ /install_server.sh 301"
gofumpt -w -extra extras/obfs/salamander.go
git diff --ignore-all-space --exit-code --ignore-blank-lines -- extras/obfs/salamander.go
python3 -B hyperbole.py format-check
gopls check extras/obfs/{conn_test,gecko,gecko_frame,gecko_frame_test,gecko_test,salamander,salamander_test}.go
go vet ./extras/...
golangci-lint run --new-from-rev=c932cb7af203100e1d9cf2891a75d559fc2a1fc5 ./extras/...
git diff --check
git diff --cached --check
gitleaks git --staged --redact --no-banner
git verify-commit HEAD
git merge-tree --write-tree origin/master HEAD
```

LANE-DONE e57e9f4965db8c96c50b37900c05a1e59c0af376
