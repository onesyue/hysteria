# ACL 规则编译与并发匹配

基线为 `origin/master@c932cb7`。末行标记指向已验证的源码和测试提交，后一笔签名提交只添加本报告。

- 访问控制列表（ACL）在没有解析结果时也能匹配 IP 字面量。无效地址切片按缺失处理，缓存和追踪结果一致。GeoIP 按值保存规范化网段，消除嵌套网段对二分查找的干扰。
- 域名规则和请求统一处理 Punycode 与 Unicode，通配符改为迭代匹配。拒绝空白表达式、含空标签的域名和无效 GeoIP 前缀。省略表达式仍表示无条件匹配。错误保留来源，缺省时标注规则下标。测试覆盖跨协议、闭区间端点、端口 0 和 65535。
- 每次匹配返回独立的重定向地址。仓库没有原地热重载入口，测试在并发读期间重新编译并原子替换成功的规则集，验证旧请求、加载器复用地址和失败替换的隔离。

## 验证

修复前定向测试复现了地址与域名漏配、错误定位缺失、嵌套前缀漏配、重定向地址共享和缓存不一致。修复后全部通过，独立审阅提出的无效 IP 缓存问题已复核关闭。

Linux 容器内 `extras` 全部 15 个包通过。本机 Go 1.27.1 竞态检测通过 3 个包，命令行 ACL 测试通过 13 项。以上均无跳过。供应链检查与 5 项自测、安装脚本契约、格式、静态检查、增量 lint、差异与暂存区密钥扫描通过。gopls 只有未修改行的 3 条类型参数简化提示。

从仓库根目录运行的回归和门禁命令如下。相同命令只列一次，省略本机日志重定向。

```sh
mkdir -p .lane-check
gofumpt -w -extra extras/outbounds/acl/{compile,expr_compile,matchers_v2geo}_test.go
go test -count=1 ./extras/outbounds/acl -run 'Test(CompiledRuleBoundaries|InvalidRuleLocation|ConcurrentRecompile|GeoIPOverlappingPrefixes|GeoIPInvalidPrefix)$'
gofumpt -w -extra extras/outbounds/acl/{compile,compile_test,expr_compile,expr_compile_test,expr_env,expr_funcs,matchers,matchers_test,matchers_v2geo,matchers_v2geo_test}.go
go test -count=1 ./extras/outbounds/acl -run '^TestLiteralHostCacheConsistency$'
gofumpt -w -extra extras/outbounds/acl/{expr_compile,expr_compile_test,matchers_v2geo_test}.go
go test -count=1 ./extras/outbounds/acl -run 'Test(LiteralHostCacheConsistency|GeoIPOverlappingPrefixes)$'
TZ=UTC go test -race -v -count=1 ./extras/outbounds/acl/... ./extras/outbounds
TZ=UTC go test -count=1 -v ./app/cmd -run ACL
nohup docker run --rm --name codex-hy2-w9-acl-rule-compiler -v "$PWD:/src" -v "$(go env GOMODCACHE):/go/pkg/mod:ro" -w /src/extras -e GOPROXY=off -e TZ=UTC golang:1.27.2-bookworm go test -v -count=1 ./... >.lane-check/linux.log 2>&1 < /dev/null &
pid=$!
echo "$pid" > .lane-check/linux.pid
wait "$pid"
python3 scripts/ci/check_supply_chain.py
python3 -m unittest scripts.ci.test_check_supply_chain
bash -n scripts/install_server.sh && test "$(cat scripts/_redirects)" = "/ /install_server.sh 301"
python3 hyperbole.py format-check
go vet ./extras/... ./app/cmd
golangci-lint run --new-from-rev=origin/master ./extras/... ./app/cmd
git diff --check
git diff --cached --check
gitleaks git --staged --redact --no-banner
```

LANE-DONE 11d32d70fde13b830cf47669fd54a38eff16be79
