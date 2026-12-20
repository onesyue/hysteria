# QUIC idle timeout, keepalive and teardown

Base `origin/master` at `c932cb7af203`. Only the lane branch is a push target.

- The app checks the core timing limits before resolving or binding sockets. Zero still selects 30s idle, 10s client keepalive and disabled server keepalive. Nonzero bounds remain 4–120s and 2–60s, inclusive. The transport caps the requested keepalive at half the negotiated idle timeout.
- The client snapshot reflects Chrome mode’s fixed 30s idle parameter. A custom client idle timeout takes effect with `quic.disableChromeParrot: true`. A real silent peer reproduced the socket leak. Connection loss now releases the transport, socket and UDP sessions once, without another request.
- Server connection loss interrupts blocked TCP copies and hook writes. Closing only the peer’s read side still lets the upload drain. A datagram received during cancellation is discarded before admission or accounting.

## Verification

Before the fix, the socket stayed open, all three blocked target cases timed out, the canceled datagram was delivered, and a snapshot showed 4s for a 30s transport. The new tests cover those failures and invalid durations just outside the accepted ranges. Independent review confirmed the connection and stream cancellation paths are separate.

```sh
UV_COMPILE_BYTECODE=1 uv sync --frozen
source .venv/bin/activate
python3 scripts/ci/check_supply_chain.py
python3 -m unittest scripts.ci.test_check_supply_chain
python hyperbole.py format-check
go vet ./core/... ./extras/... ./app/...
golangci-lint run --new-from-rev=c932cb7 --timeout=4m ./core/... ./extras/... ./app/...
gopls check core/server/{server.go,perf_leap_20261215_yue_test.go,quic_teardown_test.go}
go test -race -count=1 -timeout=2m -run 'TestIdleTimeoutReleasesClientSocket|TestIdleSnapshotMatchesTransport|TestQUICCancel|TestQUICIdleSettingsBeforeNetworkSetup|TestServerKeepAlive|TestClientStatsAndClose|TestDiagnosticsAcrossReconnect|TestRealQUICCloseCancelsBothTrafficWaits|TestClientServerServerShutdown' ./core/client ./core/server ./core/internal/integration_tests ./app/cmd
go test -race -count=1 -timeout=2m -run 'TestQUICCancel|TestHandleTCPStreamSkipsStreamStatsWhenOptedOut|TestClientServerTCPClose|TestRealQUICCloseCancelsBothTrafficWaits|TestClientServerServerShutdown' ./core/server ./core/internal/integration_tests
go test -race -count=1 -timeout=2m ./core/client ./core/server ./app/cmd
git diff --cached --check
gitleaks git --staged --redact --no-banner
```

Passed on macOS arm64 with Go 1.27.1. The supply-chain guard and all five guard tests passed. Formatting, vet, staged checks and the lint ratchet were clean. All listed race tests passed. A fresh gopls check resolved stale editor diagnostics and reported only a pre-existing benchmark modernization hint.

## Linux suite

Go 1.27.2 on Linux arm64, UTC. Vendored the workspace for the isolated container. The pinned QUIC module resolves to the CI revision `ca38fdbf531717f32b081ed040e436bef4538c3b`. The image uses the locked Python dependencies.

```sh
go mod download -json github.com/onesyue/quic-go@v0.65.1-yue.4
mkdir -p .lane-w8
uv export --frozen --no-dev --no-emit-project -o .lane-w8/requirements.txt
uv pip install --target .lane-w8/python --python-platform aarch64-unknown-linux-gnu --python-version 3.11 -r .lane-w8/requirements.txt
go work vendor -o .lane-w8/vendor
docker run --rm -e TZ=UTC -e GOFLAGS=-mod=vendor -e PYTHONPATH=/work/python -v "$PWD:/src:ro" golang:1.27.2-bookworm bash -c 'set -eu
mkdir /work
cp -R /src/app /src/core /src/extras /src/go.work /src/go.work.sum /work/
cp -R /src/.lane-w8/vendor /work/vendor
cp -R /src/.lane-w8/python /work/python
ln -s /usr/bin/python3 /usr/local/bin/python
cd /work
python -m compileall -q python
python -c "import socks, flask, requests, cryptography.x509"
go version
result=0
(cd core && go test -v -count=1 -timeout=5m ./...) || result=1
(cd extras && go test -v -count=1 ./...) || result=1
(cd app && go test -v -count=1 ./...) || result=1
exit "$result"'
```

All three module commands exited 0. 599 top-level tests passed across 42 packages (11 core, 15 extras, 16 app). Four packages had no tests. The sole skip was `TestUDPPortRedirectIntegration`, which requires an opt-in privileged firewall namespace outside this lane.
