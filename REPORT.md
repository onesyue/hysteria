# Salamander packet handling

Base `9606f9d`. The wire format and eight-byte salt are unchanged. The codec
keeps one private copy of the pre-shared key. The packet wrapper ignores empty
writes, rejects payloads over 2040 bytes before sending and reports short
writes. A one-byte read margin detects truncated datagrams. Reads discard
malformed frames and frames too large for the caller, preserve transport
errors and reject an empty destination immediately.

Seven regression cases failed before the fix. Tests also cover key ownership,
buffer boundaries, shared concurrent use and the existing byte-wise wire
reference. The repository format check required gofumpt-only changes in three
pre-existing tests under `app/cmd`, `app/internal/mimic` and `extras/realm`.

## Local checks

Checks ran from the repository root on macOS arm64 with Go 1.27.1 and
gofumpt v0.11.0. The lint baseline was the uncommitted diff against `9606f9d`.

```sh
python3 -B scripts/ci/check_supply_chain.py
python3 -B -m unittest scripts.ci.test_check_supply_chain
gofumpt -w -extra extras/realm/hardening_test.go app/cmd/diag_yue_test.go app/internal/mimic/mimic_test.go
python hyperbole.py format-check
go test -count=1 -run '^TestSalamander(WriteTo|ReadFrom)$' ./extras/obfs
go test -race -count=1 ./extras/obfs
go test -run '^$' -fuzz '^FuzzSalamanderBuffers$' -fuzztime=10s -parallel=4 ./extras/obfs
go test -run '^$' -bench '^BenchmarkSalamander' -benchmem -benchtime=100ms -count=5 ./extras/obfs
gopls check extras/obfs/{conn,salamander,salamander_test,salamander_bench_test,salamander_conn_test}.go
golangci-lint run --new-from-rev=HEAD ./core/... ./extras/... ./app/...
git diff --cached --check
gitleaks git --staged --redact --no-banner
```

The supply-chain guard and five guard tests passed. Formatting, race detection,
standalone gopls and changed-line lint passed. Fuzzing completed 297,180
executions. All 60 benchmark samples reported 0 B/op and 0 allocs/op.
At 1200 payload bytes the median on Apple M5 was 342.8 ns/op to encode
and 350.8 ns/op to decode. These are local measurements only.

## Linux verification

The local `golang:1.27.2-bookworm` container used arm64, UTC, the workspace's
pinned module cache, Python 3.11 and the versions in `uv.lock`.
After an interrupted download the remaining Python wheel was checked against
its locked SHA-256 digest and installed offline.

```sh
go vet ./core/... ./extras/... ./app/...
go test -race -count=1 ./extras/obfs
(cd core && go test -v -count=1 -timeout=5m ./...)
(cd extras && go test -v -count=1 ./...)
(cd extras && go test -count=1 -v ./outbounds/tinydoh)
(cd app && go test -v -count=1 ./...)
```

Vet, the race run, core and app passed. The app suite skipped the opt-in
privileged `TestUDPPortRedirectIntegration`. The sole extras failure was
an external DNS-over-HTTPS EOF in `TestResolver`. The targeted package
rerun passed on both macOS and the same Linux container. All Salamander
tests passed on the initial Linux run.
