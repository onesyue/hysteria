# Brutal pacing and loss boundaries

Base `9606f9d` · `lane/codex-hy2-w7-brutal-pacing-edge`

- Brutal now keeps the most recent five one-second slots. Late packets count only inside that window. Slot counters saturate and totals cannot wrap. The 50-packet threshold, 80% ACK floor and opt-out remain intact.
- The window uses the pacer's bounded whole bytes per second, including its rounding. Integer arithmetic handles the longest RTT and caps the result at the signed byte limit. The startup window fits at least one datagram. The shared pacer moves an exact zero deadline forward by 1 ns to preserve the immediate-send sentinel.
- Tests exercise total loss, sample expiry, time zero, oversized counters, RTT extremes, client/server bandwidth conversion and the full unsigned peer rate sent to HTTP authentication. Five new core regressions failed on the original implementation and passed after the fix.
- The repository format gate required mechanical gofumpt changes in three existing tests, isolated in `76e13a7`.

## Verification

Go 1.27.2 and installed gofumpt v0.11.0. The supply-chain check, 11 Python tests, installer checks, formatting, targeted race tests and vet passed. golangci-lint reported zero new issues. Independent review found no blocking issues.

- Linux arm64 passed 564 top-level tests in 42 packages. The privileged firewall test `TestUDPPortRedirectIntegration` was skipped and remains unverified.
- Darwin arm64 race tests passed for core and app. In extras, the external DNS-over-HTTPS request in `TestResolver` returned EOF and a connection reset. The failed package passed in isolation with the same race flags. No race reports.

```sh
export GOTOOLCHAIN=go1.27.2
UV_COMPILE_BYTECODE=1 uv sync --locked --offline
export PATH="$PWD/.venv/bin:$PATH" TZ=UTC
python3 scripts/ci/check_supply_chain.py
python3 -m unittest scripts.ci.test_check_supply_chain
(cd app/misc && python -m unittest test_socks5)
bash -n scripts/install_server.sh
test "$(cat scripts/_redirects)" = "/ /install_server.sh 301"
gofumpt -extra -w extras/realm/hardening_test.go app/cmd/diag_yue_test.go app/internal/mimic/mimic_test.go
python hyperbole.py format-check
go test -count=1 ./core/internal/congestion/...
go test -race -count=1 -run 'Test(ClientBrutalBandwidth|ServerBrutalBandwidth|HTTPAuthenticator|Brutal.*|Pacer.*)$' ./app/cmd ./core/internal/congestion/{brutal,common} ./extras/auth
go test -race -count=1 -run 'Test(DiagACL|SummarizeConfig|Realm.*|Punch.*|STUN.*|PortMapper.*|Discover.*|ServerPuncher.*|NilUDPAddress)$' ./app/cmd ./app/internal/mimic ./extras/realm
go vet ./app/... ./core/... ./extras/...
golangci-lint run --new-from-rev=9606f9d7aeb36e81b3a47244937f0882c9e6cbe5 --timeout=5m ./app/... ./core/... ./extras/...
for module in core extras app; do
  (cd "$module" && go test -race -v -count=1 -timeout=5m ./...)
done
(cd extras && go test -race -count=1 -v -timeout=5m ./outbounds/tinydoh)
git diff --cached --check
git diff --cached | gitleaks stdin --redact --no-banner
```

Linux ran in `golang:1.27.2-bookworm` with UTC and a disposable workspace copy. The container used the following staged dependencies as workspace `vendor` and `PYTHONPATH`, with `python` pointing to Python 3.11.

```sh
go work vendor -o .lane-w7/vendor
uv export --frozen --no-dev --no-emit-project --output-file .lane-w7/requirements.txt
uv pip install --python-version 3.11 --python-platform aarch64-manylinux_2_28 --target .lane-w7/python-linux --only-binary :all: --require-hashes -r .lane-w7/requirements.txt
# In the container
(cd core && go test -v -count=1 -timeout=5m ./...)
(cd extras && go test -v -count=1 ./...)
(cd app && go test -v -count=1 ./...)
```

**Parked** — `extras/auth/command.go:19` narrows the advertised unsigned rate to a platform `int` for external commands. Command authentication is outside the pacing change.
