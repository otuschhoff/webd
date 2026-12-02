# webd refactoring review and execution plan

**Baseline:** `590578b`, reviewed 2026-11-30. This is a review, not an implementation. The two untracked lint configuration files were present before the review; neither was changed.

**Recommendation:** Make the quality baseline reproducible and add targeted regression tests first. Fix HTTP lifecycle and response handling and the operator timer/file-update defects before undertaking broad cleanup. Bound response memory before optimizing request-level allocations. The route matcher, IPv4 lookup and client-IP extraction already measured zero allocations in their existing benchmarks.

## Scope and baseline

The review covered both binaries, shared logging/schema/TLS helpers, the CLI and its config/reload/setup/ACME/timer paths, the reverse proxy and file server, tests, and documented configuration/build workflows. The checkout has five Go packages and 39 tracked Go files (11,171 lines including tests). Go review skills were applied to lint, error handling, safety, concurrency/context, Cobra, style/layout, testing, benchmarking and staged refactoring. `gopls` 0.24.0 was used for workspace inspection, server diagnostics and selected references.

| Check | Result |
|---|---|
| `go build ./...`; `go vet ./...` | Passed on Darwin/arm64, Go 1.27.4. Standalone `go vet` is narrower than the configured `govet` run. |
| `go test -count=1 -coverprofile=… ./...` | Passed: 12.2% total statement coverage; CLI 5.3%, server 32.9%, shared app and both commands 0%. |
| `go test -race -count=1 ./...` | Passed on Darwin; it does not exercise the untested daemon lifecycle. |
| `CGO_ENABLED=0 GOOS=linux go build ./...` | Passed. This is a cross-build, not a Linux runtime test. Linux+cgo/libacl, real systemd, chroot and live ACME were not exercised. |
| `golangci-lint` 2.15.0, supplied config | Stock binary failed to load NilAway. The pinned custom build succeeded and reported **412 diagnostics** on Darwin and **412** on Linux with cgo disabled. Counts include tests and formatter checks; they are not counts of confirmed defects. |
| NilAway-only rerun with the actual `webd` module prefix | One report on `isClientIPv4Allowed` indexing a potentially nil slice. The loop is bounded by `len(ranges)-1` and never indexes a nil or empty slice; treat this as an analyzer false positive, not a demonstrated panic. |
| `go mod tidy -diff` | Disagrees only on `github.com/a-h/templ`, which is directly imported and should not be marked indirect. |
| `govulncheck` 1.1.4 | No reachable known findings for the scanned native build; 17 advisories in required modules were reported as not reached. This does not cover local implementation defects or every build variant. |

### Lint triage

Build the custom linter from the repository root and capture machine-readable output without per-rule or duplicate-message caps:

```sh
lint_dir="$(mktemp -d)"
golangci-lint config verify
golangci-lint custom --destination "$lint_dir"
"$lint_dir/golangci-lint-report" run --max-issues-per-linter=0 \
  --max-same-issues=0 --output.json.path="$lint_dir/baseline.json" ./...
```

| Category | Configured native findings |
|---|---|
| Error handling | `errcheck` 17, `errorlint` 6, `wrapcheck` 42 |
| Control flow and design | `gocognit` 30, `nestif` 21, `gochecknoglobals` 11, `gocritic` 4, `nonamedreturns` 4, `ireturn` 1 |
| Correctness and safety checks | `govet` 35, `gosec` 72, `forcetypeassert` 5, `staticcheck` 1, `unconvert` 1, `unparam` 3, `unused` 1 |
| Policy and formatting | `forbidigo` 85, `revive` 56, `gofumpt` 13, `gci` 4 |

Prioritize unchecked writes/close errors that affect persisted state, unexpected nil/type assumptions, and lifecycle issues. Do not blanket-convert the 85 `forbidigo` results to logging: some are intended CLI output, not diagnostics. For filesystem and TLS lint results, review each call site's actual trust and ownership policy rather than fixing flags or permissions mechanically. Preserve the syslog tags and access-line format unless their consumers explicitly approve a change.

## Findings and remediation

**Priority** reflects operational impact, not lint count. “Code review” means the behavior follows from the source; a regression test or platform check remains part of implementation.

| ID | Priority | Finding and impact | Remediation and acceptance |
|---|---|---|---|
| Q1 | P1 | The lint workflow is not reproducible with the stock tool. The custom config and lint config are untracked at review time. The NilAway and GCI prefixes name `github.com/otuschhoff/webd`, but [the module is `webd`](go.mod#L1). Stock failure and the changed NilAway result demonstrate the gap. | Approve and track the pinned custom build recipe; correct the tool settings against the actual module path, not by renaming the module. Validate native and Linux coverage. Gate new diagnostics, publish full counts separately, and ratchet the baseline down by rule. |
| S1 | P1 | [Daemon lifecycle](internal/server/server.go#L98): return on the first listener error does not stop or wait for the other listener or the SIGHUP goroutine. `signal.Stop` does not close the channel; the deferred route close captures the initial snapshot, not the current one. Process exit currently masks some cleanup failures. [Main](cmd/webd/main.go#L22) and `Run` also initialize separate loggers and can report the same failure. | Give one owner responsibility for listeners, reload, active routes and logger lifetime. Use a cancellable supervisor, bounded shutdown, an explicit WebSocket drain/close policy, typed atomic route publication, and a single fatal error log. Test partial startup failure, cancellation, reload during shutdown and cleanup exactly once. |
| S2 | P1 | Both [inbound servers](internal/server/server.go#L140) lack `ReadHeaderTimeout` and an explicit idle-timeout policy; [the upstream transport](internal/server/handler.go#L223) has dial and TLS limits but no response-header deadline. Hanging or slow connections can retain resources well beyond the useful request lifetime. | Define bounded inbound header/idle and upstream header budgets; account for dial fallback across multiple addresses. Test slow headers, a stalled upstream and healthy streaming/WebSocket behavior. Do not impose a blanket response-body deadline on streams. |
| S3 | P1 | [Opt-in HTML rewriting](internal/server/server.go#L720) reads the entire upstream body and [copies it again during mutation](internal/server/server.go#L826). Peak heap grows with response size and concurrency even if no rewrite is ultimately needed. Response status, validators and range semantics also need review when the representation changes. | Choose and document an explicit byte cap and oversized-response policy. If passing through, replay the buffered prefix and stream the remainder with correct close ownership. Skip unsuitable responses; when bytes change, keep length and representation metadata consistent. Test small, oversized, unknown-length, encoded and partial responses, errors and close ownership. |
| S4 | P1 | [Local file serving](internal/server/local_file_handler.go#L54) checks a resolved path, then opens it by pathname; the directory index and listing are separately opened. The containment check is not attached to the operation that reads the file. | Use root-relative filesystem operations (`os.Root` is available at the declared Go floor) for normal files, index lookup and listings. Define root-handle ownership across reloads. Add benign fixtures for normal paths, internal links, and rejection of files or index entries outside the configured root. |
| S5 | P1 | [Access recorder](internal/server/server.go#L1000) hides flushing from `http.ResponseController` and overwrites its logged status even when a later final `WriteHeader` is ignored by the underlying server. The middleware can affect response streaming, not just logging. | Add `Unwrap` and preserve supported HTTP writer capabilities; track the first final status while allowing informational responses. Preserve hijacking and distinguish successful upgrade from default 200 in the log. Test incremental flush, informational plus final responses, repeated final writes, and WebSockets with real local HTTP connections. |
| S6 | P2 | [IPv4 range coalescing](internal/server/server.go#L530) computes `last.End+1` in `uint32`. At the maximum address this wraps to zero; leaving overlapping intervals breaks the lookup's sorted non-overlapping invariant and can lead to incorrect denies. | Separate overlap from adjacency (or widen before adding). Table-test maximum endpoint, contained intervals, adjacent intervals and disjoint gaps; preserve lookup's zero-allocation baseline. |
| S7 | P2 | [Route trie insertion](internal/server/server.go#L370) can set the fallback to the redirect itself if it sees a handler first. The sort compares only prefix length, while [the README](README.md#L131) says a route has exactly one target and the existing [root fallback test](internal/server/route_trie_test.go#L57) deliberately exercises dual targets. [Runtime validation](internal/server/config.go#L130) skips handler checks once a redirect is accepted. | Characterize dual-target and duplicate-normalized-prefix behavior, including the root compatibility case. Get approval for precedence and path-boundary semantics, then make selection deterministic and validate both targets consistently. Update schema, source-to-runtime tests and docs in the same behavior change. |
| S8 | P2 | The [TLS pinning callback](internal/server/handler.go#L279) uses `VerifyPeerCertificate` alongside custom verification; `gosec` G123 identifies a session-resumption hazard if a client session cache is introduced. This is not a demonstrated current bypass: this builder does not configure a client session cache. The [access log](internal/server/server.go#L969) also labels a forwarded value as client IP while the [route policy](internal/server/handler.go#L152) uses the connection peer. | Lock in the TLS invariant with tests and prefer `VerifyConnection` for checks that must run on resumptions. Separately decide the trusted-proxy and logging policy before altering forwarded-header behavior. Keep the existing route allow-list based on the connection peer unless a reviewed contract changes it. |
| O1 | P1 | [ACME timer add](internal/cli/letsencrypt_timer.go#L61) parses the interval, but [the unit renderer](internal/cli/letsencrypt_timer.go#L410) emits `OnCalendar=daily`. Documented custom schedules do not determine the generated schedule, including after modify. | Pass the validated schedule into the renderer; decide calendar vs elapsed semantics, including startup and missed-run behavior. Test default, multiple explicit intervals and modify with a fake command runner. Verify generated units on Linux before deployment. |
| O2 | P1 | [Setup](internal/cli/setup.go#L407) and [reload timer installation](internal/cli/reload_timer.go#L200) write managed files directly. A failed write can leave a truncated file; atomic rename alone does not make a multi-file install transactional. [Setup](internal/cli/setup.go#L71) also changes account state before all later stages are complete. | Validate and stage first; atomically replace managed files with correct modes and ownership, and define recovery for multi-file, account and service-state changes. Handle close/write errors before activation. Test failures at stage boundaries against temp files and fake service commands; use disposable Linux integration for real unit/account behavior. |
| O3 | P2 | [Linux ACL helpers](internal/cli/acl_linux.go#L22) create new named entries rather than updating an existing UID; the [directory ACL path](internal/cli/acl_linux.go#L73) follows the same pattern. Mask/effective permissions and repeatability need Linux verification. | Preserve unrelated entries, update the matching UID idempotently and verify effective access. Test duplicate invocation and restrictive masks on a libacl-capable filesystem; maintain a separate non-cgo build gate. |
| O4 | P2 | [ACME orchestration](internal/cli/letsencrypt.go#L105) logs best-effort service cleanup, and [persisted timer config](internal/cli/letsencrypt_timer.go#L350) applies defaults without validating the whole contract before side effects. Custom output paths are documented; their existence is not itself a defect. | Validate the persisted options and paired paths before issuance and document the intended privileged path/ownership policy without removing supported custom paths implicitly. Track whether this invocation started the service; preserve the primary failure and surface actionable cleanup failures. Use local fakes for issuance and service management. |
| O5 | P2 | [Cobra command registration](internal/cli/args.go#L29) uses `NoArgs` inconsistently; output handling mixes direct printing and Cobra writers, and lint found unchecked output writes. | Add fresh-root command tests for args, flags, output streams and exit behavior. Use `OutOrStdout`/`ErrOrStderr` consistently, reject stray args where invalid, and distinguish command results from operational logs. Keep supported CLI output stable unless approved. |
| M1 | P2 | Complexity concentrates in [source validation](internal/cli/config.go#L620) (148), [runtime validation](internal/server/config.go#L94) (152), [ACME](internal/cli/letsencrypt.go#L55) (79), [transport build](internal/server/handler.go#L223) (77), and [route construction](internal/server/server.go#L246) (41), according to `gocognit`. Coverage also reports 0% for daemon `Run`, CLI reload/setup entry points, timer execution and HTML rewrite. | Extract same-package units along real responsibilities after characterization. Separate source syntax, runtime invariants, pure planning and effects. Share only rules with identical semantics. Add small consumer-owned seams for listeners, filesystem, commands and clocks; avoid a DI framework or gratuitous package splits. |
| M2 | P3 | [Runtime JSON loading](internal/server/config.go#L62) decodes to a generic tree and then to a typed config. [Schema normalization](internal/app/schema.go#L384) serializes and decodes the already JSON-typed tree again. This is reload/startup churn, not a request hot path. | Benchmark realistic `LoadJSON` sizes first. If material, give schema validation a path for an already-decoded JSON instance, keeping source YAML/typed callers and validation behavior intact. |
| M3 | P3 | [Syslog construction](internal/app/log.go#L95) loses the underlying dial causes; startup can exit silently if logger setup fails. Elsewhere, result-affecting errors and best-effort cleanup are not consistently distinguished. | Wrap errors at the operation boundary, preserve `errors.Is`/`errors.As`, report terminal errors once, and provide stderr fallback for logging initialization errors. Separate actionable write, close and service errors from non-actionable cleanup. Add failure-path tests and keep log format migration separate. |

## Allocation baseline and optimization order

Existing benchmarks were run serially on Darwin/arm64 with Go 1.27.4:

```sh
go test ./internal/server -run '^$' -bench '.' -benchmem -count=6 -benchtime=100ms -cpu=1
```

The allocation values below were stable across all six samples. They describe the existing fixtures, not production throughput, heap residency or the effect of a proposed change.

| Existing benchmark | B/op | Allocations/op |
|---|---:|---:|
| Route trie match; IPv4 lookup; client IP (all variants) | 0 | 0 |
| Range normalization (build-time fixture) | 32,824 | 3 |
| Forwarded headers, without / with existing header | 208 / 272 | 8 / 10 |
| Proxy director, without / with existing header | 280 / 344 | 11 / 13 |
| Access-line builder / `Sprintf` comparison | 192 / 360 | 1 / 6 |
| Full access middleware / manual benchmark comparison | 242 / 210 | 5 / 4 |

1. **Control peak heap first (S3).** Add end-to-end proxy benchmarks for pass-through and rewritten HTML at multiple sizes, including unknown length. Profile `alloc_space` and `inuse_space` under concurrency. Make the bounded-memory behavior executable as a test; do not infer a production RSS improvement from a microbenchmark.
2. **Measure response-buffer boxing.** [The pool](internal/server/server.go#L65) puts a `[]byte` into an interface (`SA6002`). Add a warm pool round-trip and full response-copy benchmark; a pointer-backed design is worth adopting only if it reduces end-to-end allocation without `unsafe`, extra copies or unbounded retention. Fixed-size buffers should not retain arbitrary large backing arrays. One explicit experiment target: at least one fewer allocation per warm round-trip before considering rollout.
3. **Profile headers and access middleware.** Add a real proxy benchmark; the director/header microbenchmarks do not model request cloning, backend I/O or all middleware costs. After header and writer contracts are frozen, test hoisting route-invariant calculations or removing proven duplicate work. Leave the existing access-line builder in place unless a measured change beats it. Candidate gate: at least one fewer allocation on the targeted path, stable output and no material latency regression.
4. **Investigate startup and listing only if material.** The trie [allocates a child map per node](internal/server/server.go#L370), and [directory listing](internal/server/local_file_handler.go#L168) materializes rows and lowercases names during sorting. Profile route construction/retained heap and directory sizes independently. Try lazy child maps or precomputed sort keys only after measuring; preserve deterministic ordering and distinguish allocation tradeoffs from CPU savings.

Use the same toolchain, hardware, fixtures and Go settings before/after. Re-run selected benchmarks serially with `-count=10`, save outputs, and compare with `benchstat`. Use `go test` memory profiles and `go tool pprof -alloc_space` / `-alloc_objects` to attribute churn; use `-inuse_space` for retention. Use targeted `-gcflags='webd/internal/server=-m=2'` only to explain measured allocations. Keep the zero-allocation helpers at zero. Do not add pooling, change GC settings or swap data structures just to satisfy a lint result.

## Phase 0 verification

The [quality workflow](.github/workflows/quality.yml) runs Linux tests with
and without cgo, and the [pinned lint script](scripts/lint.sh) publishes full
diagnostics and counts by rule for Linux and macOS. Its merge-base gate
checks changed lines; review the full report for diagnostics outside the diff.

With Go 1.27.4 and cgo disabled, both Darwin/arm64 (native) and Linux/amd64
(cross-analysis) returned the same full baseline of **401** diagnostics and
**zero on Phase 0 changed lines**. Both formatters and NilAway now use the
actual module path. The historical 412 count above predates that adjustment.

| Analyzer | Darwin/arm64 and Linux/amd64, each |
|---|---:|
| `errcheck`, `errorlint`, `wrapcheck` | 17, 6, 42 |
| `forbidigo`, `revive`, `gci`, `gofumpt` | 85, 56, 2, 3 |
| `gochecknoglobals`, `gocognit`, `gocritic`, `nestif`, `nonamedreturns`, `ireturn` | 11, 30, 4, 21, 4, 1 |
| `gosec`, `govet`, `forcetypeassert`, `nilaway` | 72, 35, 5, 1 |
| `staticcheck`, `unconvert`, `unparam`, `unused` | 1, 1, 3, 1 |

Characterization covers localhost HTTP and HTTPS routing, configured upstream
dialing, certificate retention after a failed reload, response body ownership,
file index/listing behavior, normal IPv4 coalescing, CLI argument and output
contracts, source-to-runtime conversion, timer rendering and persistence,
managed files, and fake `systemctl daemon-reload` outcomes. Tests use local
fixtures and do not install services or modify accounts.

Tests for the **new** behavior in the next phases should land with their fixes:
daemon shutdown and missing-cert bootstrap, header deadlines, streaming and
upgrade behavior, bounded rewrites, maximum IPv4 endpoints, timer activation,
account rollback, native ACL masks, and ACME service cleanup. Some require
injectable listeners, system paths, an issuer, or disposable Linux fixtures.
Linux Actions jobs were configured and validated with `actionlint`; they
were not run from this macOS checkout.

## Phase 1 verification

| Finding | Implemented behavior and regression coverage |
|---|---|
| S1 | Bind both listeners before serving; roll back the first bind if the second fails. Cancellation or listener failure stops both listeners and the reload worker. Drain ordinary requests for up to 10 seconds, force-close remaining connections, and close upgraded tunnels. Route and certificate reloads retain their last good state on failure. Tests exercise startup rollback, peer-listener failure, graceful and forced drain, cancellation during reload, retired transport cleanup, and TLS bootstrap. |
| S2 | Set inbound request-header and HTTP keep-alive idle limits (10s/90s), and upstream dial and response-header limits (30s each). Address fallback shares one dial budget. Tests exercise stalled headers, idle HTTP, and dial cancellation; established WebSockets have no idle or lifetime limit. |
| S3 | Rewrite only eligible full HTML responses through a 1 MiB input cap. Pass known oversized bodies through without reading them and replay the bounded prefix for unknown oversized bodies. Tests cover the boundary, pass-through, validators, range and encoding eligibility, and upstream body ownership on read/close errors. |
| S4 | File requests own a short-lived `os.Root` for file reads, index resolution, and listing metadata. Tests cover normal files, ranges, HEAD, listings, relative links within the root, and rejection of targets outside it. |
| S5 | Preserve the first final access-log status, informational responses, flushing, and hijacking. Loopback tests verify incremental SSE, a real WebSocket handshake and frame exchange over TLS past HTTP timeouts, correct 101 logging, and tunnel closure at shutdown. |
| S6 | Widen range adjacency arithmetic and test overlap, containment, adjacency, and gaps at the maximum IPv4 endpoint. The lookup benchmark still reports 0 B/op and 0 allocs/op. |

Verified with build, vet, three shuffled race-test runs, the Go 1.25.4 test suite, and a Linux/amd64 cross-build. The pinned custom lint gate reported zero changed-line diagnostics against `9f5f5ac` on Darwin/arm64 and for Linux/amd64 cross-analysis; both full runs reported 389 diagnostics, down from 401. Native Linux runtime and cgo/libacl jobs were not run locally.

## Phase 2 verification

| Finding | Implemented behavior and regression coverage |
|---|---|
| O1 | A one-day ACME interval uses a persistent daily calendar schedule. Other intervals use elapsed scheduling starting one interval after activation without catch-up. Tests cover interval parsing and overflow, schedule rendering, and add/modify rollback. |
| O2 | Setup and both timer commands stage managed changes before publication. On reported publication or activation failures, they attempt to restore files and applicable systemd state. Tests cover account and version planning, preservation of independently changed destinations, and timer recovery after failed reload or restart. Replacements are atomic per file, not across the set; see the [operator recovery procedure](README.md#recovering-from-setup-or-timer-errors). |
| O3 | Linux/libacl updates an existing named UID entry rather than duplicating it. Tests verify file reads, directory traversal, repeatability, and preservation of unrelated effective permissions under a restrictive mask. The non-cgo variant still builds and passes its tests. |
| O4 | ACME validates direct and saved options before issuance, retains `--no-postfix-acl` in timer settings, and stages the issued certificate/key pair. HTTP-01 challenge files use validated names, exclusive creation, and checked cleanup. Tests verify that only a service started by the current invocation is stopped and that primary and cleanup errors are both reported. |
| O5 | Fresh Cobra command trees reject stray arguments, separate results and help from diagnostics, and report output write failures. Command and subprocess tests cover the existing 0/1 exit codes and help/version without syslog. |

Build, vet, and three shuffled race-test runs passed on Darwin/arm64. On
disposable Linux/arm64 with Go 1.25.4, `go test -race -shuffle=on
-tags=integration ./...` passed with libacl, and `CGO_ENABLED=0 go test
-shuffle=on ./...` passed. The tagged test checks generated reload, daily ACME,
and elapsed ACME units with `systemd-analyze verify`. A separate container
smoke test verified setup restores local accounts and removes the newly
published unit and current-version link when `daemon-reload` fails. With a
stubbed successful `daemon-reload`, Linux NSS resolved the installed account
and group membership, and rerunning setup made no managed changes.

The pinned Darwin/arm64 non-cgo lint run reported zero changed-line diagnostics
against `acb0771` and 217 diagnostics in the full report. Live systemd
activation and live ACME issuance were not exercised. S7 and S8 remain
outside this phase pending policy approval.

## Phase 3 verification

| Work | Implemented behavior and regression coverage |
|---|---|
| M1: validation | Source and runtime validation now have separate route and handler helpers. Characterization tests preserve first-error ordering and messages, redirect compatibility, IPv4 checks, and source-to-runtime output. The schemas and accepted formats did not change. |
| M1: ACME | Separate renewal planning from service orchestration, issuance, and publication. Local tests cover resolved defaults, operation ordering, service cleanup, and a failed certificate/key installation. No live ACME issuance was run. |
| M1: proxy construction | Separate route assembly and transport construction by responsibility. Tests cover route output, transport reuse and cleanup, upstream trust modes, and the absence of a TLS client session cache. Route precedence, proxy trust, and TLS policy are unchanged; S7 and S8 remain separate decisions. |
| M3: errors | Preserve syslog dial and close causes. Fall back to stderr if daemon startup diagnostics cannot reach syslog, and report reload failures once while preserving exit behavior for partial signal success. Test with local writers and fake signal delivery. |
| Lint and module metadata | Reduce complexity in the touched paths without changing lint policy. Document the existing no-session-cache invariant locally at the relocated TLS pin callback. `go mod tidy` marks `templ` direct without changing versions, checksums, or the Go floor. |

On Darwin/arm64 with Go 1.27.4, `go build ./...`, `go vet ./...`, and
`go test -race -shuffle=on -count=3 ./...` passed. On disposable
Linux/arm64 with Go 1.25.4, `go test -race -shuffle=on -tags=integration ./...`
passed with libacl and systemd fixtures, and `CGO_ENABLED=0 go test -shuffle=on
./...` passed. The pinned Darwin non-cgo lint gate reported zero findings on
changed lines against `38b94b7` and 199 findings in the full scan. Module
verification passed, `go mod tidy -diff` was empty, and `govulncheck ./...`
reported no reachable findings in the scanned build. Heap optimization
remains Phase 4 work.

## Phase 4 verification

Phase 4 measured the existing bounds from S3 and reduced allocation churn
without changing HTTP, logging, routing, or config contracts. Measurements
below are medians from ten alternating runs against `58ffd5c`, using the same
benchmarks, Go 1.27.4, and Darwin/arm64 (Apple M1 Max).

| Fixture | Time/op before → after | Bytes/op before → after | Allocations/op before → after |
|---|---:|---:|---:|
| Warm 32 KiB response pool | 29.91 → 8.74 ns | 24 → 0 B | 1 → 0 |
| 64 KiB proxy copy | 109.2 → 107.1 µs | 7.861 → 7.822 KiB | 108 → 101 |
| 4 KiB HTML rewrite | 62.46 → 64.07 µs | 22.97 → 22.93 KiB | 128 → 121 |
| 1 MiB HTML rewrite | 1.524 → 1.491 ms | 3.161 → 3.142 MiB | 165 → 146 |
| 2 MiB HTML, known length | 1.592 → 1.579 ms | 7.882 → 7.844 KiB | 108 → 101 |
| 2 MiB HTML, unknown length | 2.434 → 2.440 ms | 2.149 → 2.149 MiB | 1,172 → 1,165 |
| Forwarded headers, no existing `Forwarded` | 531.2 → 341.5 ns | 208 → 192 B | 8 → 2 |
| Forwarded headers, existing `Forwarded` | 558.3 → 374.4 ns | 272 → 256 B | 10 → 4 |
| Runtime JSON, 32 routes | 615.8 → 509.1 µs | 276.4 → 237.6 KiB | 7,638 → 6,707 |
| Runtime JSON, 512 routes | 9.290 → 7.416 ms | 4.468 → 3.651 MiB | 120,000 → 105,600 |
| Directory listing, 256 files | 939.2 → 747.2 µs | 256.0 → 196.7 KiB | 7,257 → 3,113 |

None of the five full-proxy latency differences was statistically significant.
The proxy copies share one fixed-size buffer pool with no slice-header boxing.
Forwarding uses a single backing array, with each header's capacity clipped so
an append cannot corrupt its neighbor. Existing values, escaping and root
prefix removal are covered by regression tests. Access-log middleware stayed
at five allocations/op; the access-line builder was not changed.

Runtime schema validation reuses the already-decoded JSON instance. Typed CLI
configuration still takes the normalization path, and the server still
decodes and validates the typed config separately. Tests compare acceptance and
error output for both schema paths. Listings compute the same lowercase sort
key once per row; the directory-first ordering, link handling, and rendered
names are unchanged.

The four-worker unknown-length HTML profiles attributed roughly 97–98% of
sampled allocation bytes to `io.ReadAll`. This path still allocates about
2.17 MiB/op in the concurrent fixture; the existing regression test enforces
that only a 1 MiB + 1 byte prefix is read before streaming the remainder.
In these two runs, the largest heap observed at a GC was 16 MiB before and
15 MiB after; the end-of-run sampled `inuse_space` was about 4.5 and 2.0 MiB.
Those are process-wide fixture snapshots, not true peaks or evidence of
lower production RSS or retention. The bounded HTML implementation was left
alone rather than adding a second pool for large bodies.

The isolated 512-route trie build allocated 67.65 KiB/op and 1,387
allocations/op. This bounds the fixture's trie construction retention, not
the total retained route set with transports. The trie was left unchanged:
it is built on startup/reload, and its match path, IPv4 lookup and client-IP
helpers still allocate zero. No proxy-trust or precedence changes were made.

### Reproducing the measurements

From the Phase 4 tree, copy the new benchmark file into a detached baseline
worktree, build the same test binary in each tree, and alternate samples
without concurrent builds or benchmarks. Use a fresh output directory.

```sh
m=$(mktemp -d)
git worktree add --detach "$m/base" 58ffd5c
cp internal/server/heap_bench_test.go "$m/base/internal/server/"
(cd "$m/base" && go test -c ./internal/server -o "$m/old.test")
go test -c ./internal/server -o "$m/new.test"
bench='ProxyResponse|ProxyBufferRoundTrip|LoadRuntimeJSON|DirectoryListing|RouteTrie|ForwardedHeaders|AccessLogMiddleware|IPv4RangeContains|ClientIP'
for i in 1 2 3 4 5 6 7 8 9 10; do
  for v in old new; do
    "$m/$v.test" -test.run '^$' -test.bench "$bench" -test.benchmem \
      -test.benchtime=100ms -test.cpu=1 >> "$m/$v.txt"
  done
done
benchstat "$m/old.txt" "$m/new.txt"
for v in old new; do
  GODEBUG=gctrace=1 "$m/$v.test" -test.run '^$' \
    -test.bench '^BenchmarkConcurrentOversizedHTML$' -test.benchmem \
    -test.cpu=4 -test.benchtime=600ms -test.memprofile="$m/$v.mem" \
    2> "$m/$v.gc"
  go tool pprof -top -alloc_space "$m/$v.mem"
  go tool pprof -top -alloc_objects "$m/$v.mem"
  go tool pprof -top -inuse_space "$m/$v.mem"
done
```

Final checks: native build, vet, three shuffled race-suite runs and a
four-worker benchmark race smoke test; Linux/arm64 Go 1.25.4 build, vet and
shuffled tests both without cgo and with cgo, libacl and the race detector.
Pinned Darwin `golangci-lint` reported zero changed-line findings and 198
full-tree findings.

## S7 verification: route precedence follow-up

The approved precedence rules are implemented for both YAML and runtime
JSON. One redirect and one handler may share a normalized path, whether
declared together or separately. A paired redirect matches only the exact
normalized path, including `/`; descendants use the handler unless a more
specific route matches. Redirect-only routes still match descendants.
Non-root routes match at a path-segment boundary. The allow-list of the
selected target is enforced against the connection peer; denial does not
cause fallback.

Both config loaders reject duplicate targets of the same kind at a
normalized path. The source loader checks after glob expansion and template
resolution. Runtime validation checks a paired handler instead of skipping
it, and source conversion keeps handler-only options off the generated
redirect entry. Tests cover reversed declaration order, root aliases,
trailing slashes, siblings, nested routes, schema validation, YAML-to-JSON
round trips, and retention of active routes on a rejected reload.

Before upgrading, resolve duplicate targets such as `/api` and `/api/`
and replace intentional byte-prefix matches with explicit route paths.
Keep the previous binary and matching config together for rollback. An
invalid config reload does not replace the active route set.

Build, vet, and shuffled race tests passed on Darwin/arm64 Go 1.27.4.
Linux/arm64 Go 1.25.4 passed build, vet, and shuffled tests without cgo,
and with cgo, libacl, and the race detector.
Pinned Darwin lint reported zero changed-line findings and 196 full-tree
findings. Ten alternating samples against `0c300e2` on Darwin/arm64
Go 1.27.4 kept the trie benchmark at zero allocations/op; median time was
369.6 ns before and 358.6 ns after (`p=0.001`). S7 did not change TLS or
forwarded-header trust policy.

## S8 verification: upstream TLS and proxy trust

Pinned upstream TLS uses `VerifyConnection` to check the parsed leaf's
validity, hostname, and exact pin on full and resumed handshakes. Production
still does not enable a client session cache. A loopback TLS 1.3 test enables
a cache only in the fixture, forces a new connection, and confirms that
verification runs on both handshakes. The system-root and custom-root modes
retain standard TLS verification.

The approved policy is direct-peer attribution. Proxy requests replace
inbound forwarding claims with a single hop built from the peer address,
incoming authority, and connection scheme. Headers are generated after
hop-by-hop cleanup. The upstream Host override is independent of the
forwarded authority. Access-log format and route IP allow-lists are unchanged;
access logs now take the address from the connection, including WebSocket
start and completion events. Deployments behind a proxy will see that proxy's
address. No config migration is required. Reverting the S8 commit restores
the old attribution and pinning callback; review downstream reliance on
forwarding headers before doing so.

Verification passed on Darwin/arm64 Go 1.27.4 (build, vet, and three
shuffled race runs) and Linux/arm64 Go 1.25.4 (build, vet, and shuffled
tests without cgo and with cgo, libacl, and the race detector). The pinned
Darwin lint gate found zero changed-line findings and 195 full-tree
findings. `govulncheck` found no reachable vulnerabilities in the scanned
build.

## HTML allocation follow-up

The full-proxy benchmark initially returned 502 at `4bf1eb0`: the route
builder installed `Rewrite` on a proxy that already had a `Director`.
`3e75e57` fixes the initialization and exercises the actual route builder in
the HTTP forwarding and WebSocket tunnel tests. Both sides of the allocation
comparison include that fix.

On Linux/arm64 (OrbStack on Apple M1 Max), `io.ReadAll` accounted for 99% of
sampled allocation bytes in the Go 1.25.4 four-worker oversized,
unknown-length fixture. Bounded doubling reduced churn for that case, but was
rejected for unknown lengths: on Go 1.27.1 it increased bytes allocated for
the 600 KiB response from 1.973 to 2.639 MiB/op (+34%) and median benchmark
time per operation from 2.078 to 2.391 ms (+15%). The final implementation leaves
unknown lengths on the standard reader.

For eligible known lengths, the allocation hint includes a sentinel byte and
starts at no more than 32 KiB. It reserves more only after filling the
initial buffer. The actual read limit remains 1 MiB + 1 byte even if the
length is understated. Known oversized responses still stream without a
prefix read. Tests protect pass-through bytes, metadata, read errors returned
with data (including the sentinel), and close ownership. There is no new pool
or change to GC settings.

| Go | Known HTML size | Allocated bytes/op, before → after | Allocations/op | Time/op |
|---|---:|---:|---:|---:|
| 1.25.4 | 4 KiB | 25.72 → 18.35 KiB (−29%) | 117 → 111 | 60.74 → 48.97 µs |
| 1.25.4 | 1 MiB | 6.055 → 2.082 MiB (−66%) | 173 → 134.5 | 5.145 → 1.925 ms |
| 1.27.1 | 4 KiB | 23.92 → 18.26 KiB (−24%) | 120 → 111 | 57.39 → 51.30 µs |
| 1.27.1 | 1 MiB | 3.169 → 2.082 MiB (−34%) | 160 → 134 | 2.802 → 1.941 ms |

Values are medians of eight alternating samples. The 256-byte fixture had
no detected timing regression. Some unchanged controls showed timing
differences in the 100 ms run (copy on Go 1.25.4 and oversized unknown
HTML on Go 1.27.1) that were not significant in the earlier matched 150 ms
run; no latency claim is made for those paths.

To reproduce, use the same Linux machine and Go toolchain for both binaries.
In a disposable copy of the final tree, keep the same benchmark file for
both builds; replace only `internal/server/server.go` with the version in
`3e75e57` for `before.test`, then restore the final file for `after.test`.
Build each with `go test -c -o /tmp/<name>.test ./internal/server`, then run:

```bash
for sample in {1..8}; do
  for variant in before after; do
    "/tmp/$variant.test" -test.run='^$' \
      -test.bench='^Benchmark(ProxyResponse|ConcurrentOversizedHTML)$' \
      -test.cpu=4 -test.benchtime=100ms -test.benchmem >> "$variant.txt"
  done
done
benchstat before.txt after.txt

/tmp/before.test -test.run='^$' -test.bench='^BenchmarkConcurrentOversizedHTML$' \
  -test.cpu=4 -test.benchtime=2s -test.memprofile=/tmp/html.mem
go tool pprof -top -alloc_space /tmp/before.test /tmp/html.mem
go tool pprof -top -inuse_space /tmp/before.test /tmp/html.mem
```

These are loopback fixture results, not estimates of production GC CPU,
peak live heap, RSS, or p99 latency. The end-of-run heap sample does not
capture concurrent peak retention. Use representative deployment traffic
to assess those metrics before further heap work.

Verification: Darwin Go 1.27.4 build, vet, and three shuffled race runs;
Linux Go 1.25.4 build, vet, and shuffled tests without cgo and with cgo,
libacl, and the race detector. Pinned Darwin lint reported no changed-line
findings and 195 full-tree findings.

## Daemon integration-test follow-up

`TestDaemonConfigAndReload` starts the production server entry point in a
child test process. Temporary runtime JSON and a locally trusted TLS
certificate exercise the real HTTPS listener, route selection, and
upstream transport. It checks exact redirect precedence, segment boundaries,
path and query forwarding, and replacement of a spoofed forwarding header
with the direct peer. It sends `SIGHUP` after atomic config replacement and
checks that invalid routes leave both previous targets live and that valid
routes replace them. `SIGTERM` must result in a clean exit.

The fixture uses ephemeral loopback ports and sends signals only to its
child. It does not exercise the installed CLI's UID checks, privileged
ports, syslog, or systemd. The separate `integration` tag keeps these
process tests out of ordinary unit runs. Both Linux quality jobs run the
smoke test, and the pinned lint job includes tagged Go files.

```bash
go test -race -tags=integration -run '^TestDaemonConfigAndReload$' -count=1 ./internal/server
CGO_ENABLED=0 GOFLAGS=-tags=integration bash scripts/lint.sh 3bd32d6 /tmp/webd-integration-lint
```

Verification: eight shuffled race runs of the tagged server suite on
macOS; untagged and tagged runs on Linux Go 1.25.4, both without cgo and
with cgo, libacl, and the race detector. Tagged lint reported zero changed-line
findings. As a negative control, an overlay using the pre-fix route builder
from `4bf1eb0` made the startup forwarding assertion fail with the original
502. No production code changed.

### Proxy workload follow-up

The standard-library upgrade bridge holds two `io.Copy` buffers while an
HTTPS-fronted tunnel is idle; the HTTP response buffer pool is not involved.
The tracked connection now supplies 16 KiB fallback buffers without replacing
the bridge or pooling buffers across tunnels. It leaves `io.Copy` fast paths
available when the underlying endpoints support them. Established WebSockets
still have no idle or lifetime deadlines and still close on daemon shutdown.

For parsed 403/404 requests, a baseline allocation profile pointed to the
access-log middleware and `http.Error`, among other costs. Access logging now
passes the formatted line directly to `log.Logger.Output`, avoiding variadic
boxing, and reserves less unused space in typical records. The router extracts
the direct IP for authorization only when a matching route has an allow-list.
The response body, headers, access logs, and denial diagnostic are unchanged.
An alternative stack-buffer formatter for the denial diagnostic reduced the
allocation count but increased bytes per 403, so it was discarded. Malformed
requests rejected by `net/http` before routing are outside these measurements.

Final medians versus `9507487`: Linux/arm64, Go 1.25.4, Apple M1 Max,
eight alternating runs per revision.

| Fixture | Bytes before → after | Allocations/op before → after |
|---|---:|---:|
| 64 idle TLS WebSockets | 109.96 → 78.01 KiB live heap/tunnel | — |
| Parsed 404 | 280 → 232 B/op | 7 → 6 |
| Allow-list 403 | 328 → 280 B/op | 10 → 9 |
| 512 B proxied response | 13.51 → 13.47 KiB/op | 109 → 108 |
| 256 KiB streaming POST | 47.80 → 47.59 KiB/op | 111 → 110 |
| 8 MiB streaming POST | 47.26 → 46.90 KiB/op | 111 → 110 |

No statistically clear change in proxy HTTP throughput or in allocated
bytes/op for the proxied requests. Upload allocations did not grow with the
body size in this fixture; no upload buffering, limits, or timeout changes
were needed. A separate pipe-backed test checks that the backend receives
bytes before upload completion, verifies byte fidelity, and exercises client
cancellation. Route-level HTML rewriting remains opt-in.

To reproduce, copy `internal/server/workload_bench_test.go` into a disposable
`9507487` checkout and compile both revisions with
`CGO_ENABLED=0 go test -c ./internal/server`. Alternate the binaries on the
same idle host, using these flags and separate outputs for `benchstat`:

```sh
./server.test -test.run '^$' -test.bench 'RejectedRequest|LoggedProxy' -test.benchmem -test.benchtime 225ms
./server.test -test.run '^$' -test.bench IdleWebSockets -test.benchtime 1x
```

The rejection fixture formats and writes log records to an in-process sink,
not syslog. The WebSocket snapshot includes both loopback peers, is taken
after a GC while all tunnels are parked, and is followed by a frame exchange.
It measures live heap, not peak RSS, stack memory, or bulk WebSocket throughput.

### Go 1.26 proxy workload follow-up

Linux/arm64 Go 1.26.0, Apple M1 Max; medians of eight alternating runs per
variant. The access logger now appends escaped path and query directly into
the record rather than allocating a combined URI. Opaque targets still use
`URL.RequestURI`; parity tests cover escaped paths, a forced empty query,
fallback escaping, and special request targets. No records are suppressed.

| Rejection | In-process sink: B/op before → after | Local syslog: B/op before → after |
|---|---:|---:|
| 404 | 232 → 208 | 416 → 392 |
| 403 | 280 → 256 | 648 → 624 |

Each rejection saved one allocation with either sink. The syslog fixture uses
the standard library writer and a draining Unix datagram socket, not the
production journal. System calls were the largest flat CPU sample bucket;
there was no statistically clear syslog latency change.

| Tunnel fallback buffer | Live heap / idle tunnel | 64 B echo | 256 KiB echo round trip |
|---|---:|---:|---:|
| 16 KiB (kept) | 78.26 KiB | 7.190 µs | 311.9 µs |
| 8 KiB | 62.31 KiB | 7.127 µs | 357.9 µs (+15%) |
| 4 KiB | 54.25 KiB | 7.169 µs | 429.1 µs (+38%) |

The smaller tunnel buffers also increased allocations during bulk transfers.
The separate 8 KiB HTTP response pool experiment saved 2–3% allocated bytes
for 64 KiB and 2 MiB responses without reducing allocation count, and slowed
the 64 KiB transfer by 3.3%, so the 32 KiB pool was kept.

The mixed fixture holds 64 TLS WebSockets open while sending 80 parsed 404s,
14 allow-list 403s, five 512 B requests, and one 8 MiB upload. In all eight
final runs, the six successful proxied requests across two routes used one
ordinary upstream connection; the first request after a route reload opened
one replacement. All 64 existing tunnels still echoed a frame after reload.
This does not justify changing pool limits or retaining transports across
reloads. Upload buffering and deadlines are unchanged.

To reproduce, build with `CGO_ENABLED=0 go test -c ./internal/server`, then
alternate binaries under the same toolchain and machine:

```sh
./server.test -test.run '^$' -test.bench 'RejectedRequest|ActiveTunnel' -test.benchmem -test.benchtime 225ms
./server.test -test.run '^$' -test.bench 'IdleWebSockets|MixedProxy' -test.benchtime 1x
./server.test -test.run '^$' -test.bench 'ProxyResponse/(copy|copy_2MiB)$' -test.benchmem -test.benchtime 225ms
```

For buffer comparisons, change only the fallback allocation in
`internal/server/tunnel.go` or `proxyBufferSize` in `internal/server/server.go`
between builds. The live-heap samples include both loopback peers; they are
not daemon-only RSS, stack usage, or production frame p99 measurements.

### Fixed router rejection responses

The router now reuses the fixed 403 and 404 bodies instead of formatting them
through `http.Error`. It preserves status, headers, body bytes, and access and
denial logs. In particular, it clears a stale `Content-Length` but leaves
`Content-Encoding` alone. Other error responses and the syslog sink are unchanged.

Linux/arm64 Go 1.26.0 on Apple M1 Max, eight alternating samples versus
`ef7dc28`:

| Fixture | B/op before → after | Allocations/op before → after |
|---|---:|---:|
| 404, in-process sink | 208 → 192 | 5 → 4 |
| 403, in-process sink | 256 → 240 | 8 → 7 |
| 404, local Unix syslog | 392 → 376 | 11 → 10 |
| 403, local Unix syslog | 624 → 608 | 20 → 19 |

The in-process 404 fixture was about 6% faster; the other timing differences
were inconclusive. To reproduce, compile both revisions with Go 1.26.0 and
`CGO_ENABLED=0 go test -c ./internal/server`, then alternate their binaries:

```sh
./server.test -test.run '^$' -test.bench '^BenchmarkRejectedRequest(Syslog)?$' -test.benchmem -test.benchtime 225ms
```

### Denial log formatting experiment (not adopted)

Replacing the 403 diagnostic's `log.Printf` with `strconv.AppendQuote` into
a stack buffer and `log.Output` preserved the exact log line, but allocated
more bytes. The byte-to-string conversion materialized a full message where
`log.Printf` formats into a reusable buffer. The original formatter remains
in production. The quoting regression test covers control characters, UTF-8,
invalid bytes, and long paths.

Linux/arm64 Go 1.26.0 (`CGO_ENABLED=0`), Apple M1 Max, ten alternating samples
against `4f37c90`, using the rejection benchmark command above:

| 403 fixture | B/op baseline → candidate | Allocations/op baseline → candidate |
|---|---:|---:|
| In-process sink | 240 → 304 (+27%) | 7 → 5 |
| Local Unix syslog | 608 → 672 (+11%) | 19 → 17 |

The in-process 403 was about 10% faster (`p=0.019`), but local syslog timing
did not show a clear change (`p=0.853`). The unchanged 404 path served as a
control. Fewer allocation calls did not justify the extra bytes per 403.

### Daemon-only WebSocket memory

On Linux with `/proc/self/smaps_rollup` available and an open-file limit of
at least 2048 per process (the driver holds both peers), run:

```sh
CGO_ENABLED=0 go test -tags=integration -run '^$' \
  -bench '^BenchmarkDaemonIdleWebSockets$' -benchtime=1x -count=8 ./internal/server
```

Each sample starts a fresh process running the production server with local TLS
and test loggers. The driver and plaintext upstream run outside that process.
The child samples live Go heap (`HeapAlloc` after forced GC) and current process
RSS (`Rss` from `smaps_rollup`) before the first upgrade and again with all
tunnels open. A frame round trip on every tunnel before and after the second
sample verifies that both forwarding directions have started and remain usable.
No profiler or control endpoint is added to the production daemon.

Linux/arm64 Go 1.26.0 (`CGO_ENABLED=0`), Apple M1 Max, eight fresh processes
per connection count (median and observed range in KiB per tunnel):

| Open tunnels | Live heap delta | RSS delta |
|---:|---:|---:|
| 64 | 53.73 (53.63–53.94) | 126.34 (119.81–135.19) |
| 256 | 53.27 (53.25–53.31) | 105.63 (104.14–111.38) |
| 512 | 53.16 (53.15–53.17) | 105.90 (99.50–109.97) |

These are `(open - baseline) / tunnels`, not peak RSS, kernel socket memory,
or a memory budget. The baseline is a listening process without traffic, so
the delta includes first-use costs. RSS also includes resident stacks and heap
pages that the runtime has not returned to the OS. Compare revisions using
the same connection count, kernel, Go toolchain, and runtime settings; don't
compare these numbers directly to the earlier three-peer heap fixture. CI
checks the sampling path with four tunnels, without a memory threshold.

#### Retained-heap profiles and one-sided buffer experiment

The Linux benchmark can optionally write paired heap profiles from the child
process. Use an existing output directory and keep it private: profiles contain
allocation stack traces and executable metadata.

```sh
profiles="$(mktemp -d)"
CGO_ENABLED=0 go test -tags=integration -c -o "$profiles/server.test" ./internal/server
WEBD_BENCH_HEAP_DIR="$profiles" GODEBUG=memprofilerate=16384 \
  "$profiles/server.test" -test.run '^$' \
  -test.bench '^BenchmarkDaemonIdleWebSockets$/^512$' -test.benchtime=1x
for sample in "$profiles"/webd-daemon-*; do
  go tool pprof -top -inuse_space -base "$sample/heap-1.pb.gz" \
    "$profiles/server.test" "$sample/heap-2.pb.gz"
done
```

In three Linux/arm64 Go 1.26.0 runs, `copyTunnel` accounted for 59–61% of the
sampled live heap increase at 512 tunnels. Disable profile output and use the
default sampling rate when comparing memory and timing; profile generation
itself can affect the measurements.

Against `2a7e107`, reducing only the client-to-upstream fallback buffer from
16 to 8 KiB reduced median daemon live heap from 53.16 to 45.16 KiB/tunnel and
RSS delta from 102.59 to 93.56 KiB/tunnel (ten interleaved Linux/arm64 Go 1.26.0
samples). The 256 KiB echo exchange regressed from 329.9 to 342.4 µs (+3.78%,
`p=0.015`); the small exchange showed no clear change. Keep both 16 KiB
defaults: the local echo fixture does not establish a deployment traffic
asymmetry that would justify the trade-off.

#### Fixed rejection header allocation

The parsed router 403/404 path now allocates one array for the two fixed
header values. Each value has its own capacity-limited slice, and each
response owns its array; tests cover both append and cross-response isolation.
Response and audit semantics are unchanged.

Ten interleaved Linux/arm64 Go 1.26.0 samples against `2a7e107`, using the
rejection benchmark command above:

| Fixture | Allocations/op before → after | B/op (unchanged) |
|---|---:|---:|
| 404, in-process sink | 4 → 3 | 192 |
| 403, in-process sink | 7 → 6 | 240 |
| 404, local Unix syslog | 10 → 9 | 376 |
| 403, local Unix syslog | 19 → 18 | 608 |

Neither local syslog fixture showed a clear timing change. The deployed logging
sink was not available for profiling; no changes were made to syslog or audit
event delivery.

#### Access-log line sizing and recorder reuse

Both access record types now reserve the line from the actual formatted field
lengths, including agent quoting, without a second quoting pass. The middleware
also reuses response recorders after the handler has returned and completion
logging and tunnel cleanup have finished. The deferred cleanup also runs on
panic and clears request and connection references before returning a recorder
to the pool. Upgrade copies operate on the hijacked connection, not the
recorder; reverse-proxy delayed flushing is stopped before the handler returns.
This reduces request allocation churn, not the live heap held by open tunnels.

In nine interleaved samples, sizing alone saved 16 B per parsed rejection with
no change in allocation count. In a separate ten-sample rotation, recorder reuse
alone saved 48 B and one allocation per rejection. Combined results against
`258dc98` (Linux/arm64, Apple M1 Max host, Go 1.26.0, cgo disabled, 10 logical
CPUs exposed to the container):

| Fixture | B/op before → after | Allocations/op before → after |
|---|---:|---:|
| 404, in-process sink (serial and parallel) | 192 → 128 | 3 → 2 |
| 403, in-process sink (serial and parallel) | 240 → 176 | 6 → 5 |
| 404, local Unix syslog | 376 → 312 | 9 → 8 |
| 403, local Unix syslog | 608 → 544 | 18 → 17 |
| Formatter, long escaped agent | 12.00 → 10.88 KiB | 6 → 5 |

Combined parallel in-process timings improved by 15.18% for 404 (`p=0.002`)
and 8.21% for 403 (`p<0.001`). Local syslog 404 improved by 3.29% (`p<0.001`);
403 had no clear change (`p=0.063`). Small forwarded responses and 256 KiB and
8 MiB uploads each saved one allocation, with no clear timing change. Neither
active WebSocket echo size showed a clear timing change. The deployed logging
sink was not available, so these syslog numbers describe the local datagram
fixture only. No sink, audit delivery, or WebSocket deadline settings changed.

For comparison, build a test binary per revision with the same benchmark
fixtures and Go toolchain; rotate the binaries serially for ten samples each
and compare their outputs with `benchstat`:

```sh
CGO_ENABLED=0 go test -c -o /tmp/webd-log-bench ./internal/server
/tmp/webd-log-bench -test.run '^$' \
  -test.bench '^(BenchmarkRejectedRequest(Syslog|Parallel)?|BenchmarkAccessLogAgent|BenchmarkLoggedProxy|BenchmarkActiveTunnel)$' \
  -test.benchmem -test.benchtime 150ms
```

#### One-sided 12 KiB tunnel buffers and warm forwarding

Tested a 12 KiB fallback buffer independently in each direction, retaining
16 KiB in the other. The candidates changed only fallback copy sizes, not the
fast paths or deadline policy. Ten rotated samples per binary on Linux/arm64
(Apple M1 Max, Go 1.26.0, cgo disabled), against `b47cacf`:

| Fixture | Both 16 KiB | Client → upstream 12 KiB | Upstream → client 12 KiB |
|---|---:|---:|---:|
| 512 idle tunnels, live heap delta per tunnel | 53.16 KiB | 49.16 KiB | 49.16 KiB |
| 512 idle tunnels, RSS delta per tunnel | 105.43 KiB | 99.81 KiB | 99.07 KiB |
| 256 KiB round-trip echo | 316.6 µs | 320.0 µs (no clear change, `p=0.218`) | 332.5 µs (+5.03%, `p=0.029`) |
| 256 KiB echo allocations/op | 16 | 19 (+18.75%, `p<0.001`) | 16 |

Neither candidate showed a clear timing change for 64 B echoes. Keep both
16 KiB defaults: the 4 KiB live-heap saving comes with either more active
allocation churn or slower bulk echo, and there is no deployment
traffic distribution to justify that trade-off. To reproduce, vary the
fallback size at `trackedTunnel.ReadFrom` (client to upstream) or
`trackedTunnel.WriteTo` (upstream to client) only. Build each variant with
`CGO_ENABLED=0 go test -tags=integration -c ./internal/server`, then rotate
the binaries serially for ten samples using `-test.run '^$'` and:

- `-test.bench '^BenchmarkActiveTunnel$' -test.benchmem -test.benchtime 350ms`
- `-test.bench '^BenchmarkDaemonIdleWebSockets$/^512$' -test.benchtime 1x`

`BenchmarkLoggedProxy/warm_parsed_get` excludes creation of the incoming GET
from the timed loop and verifies that the upstream sees one connection for
warm-up and measurement. Ten samples on the same platform measured a median
8,281 B/op and 94 allocs/op across the process, including the loopback upstream.
These are fixture measurements, not savings from a production change. A
profile filtered to `accessLogMiddleware` attributed about half the process's
sampled allocated bytes to the proxy handler stack, with the largest flat site
on that stack in `net/textproto.MIMEHeader.Set`. Allocations on the proxy's
separate transport goroutines must be inspected separately. The profile did
not justify replacing standard-library forwarding, changing copy-pool behavior,
or modifying streaming uploads.

```sh
CGO_ENABLED=0 go test -c -o /tmp/webd-forward-bench ./internal/server
/tmp/webd-forward-bench -test.run '^$' \
  -test.bench '^BenchmarkLoggedProxy$/^warm_parsed_get$' \
  -test.benchmem -test.benchtime 700ms \
  -test.memprofile /tmp/webd-forward.pprof -test.memprofilerate 4096
go tool pprof -alloc_space -focus=accessLogMiddleware -top \
  /tmp/webd-forward-bench /tmp/webd-forward.pprof
```

Neither deployment syslog socket (`/run/webd/dev/log` or `/dev/log`) was
available in the Linux test environment. The local Unix datagram result is
not evidence of collector compatibility or behavior under backpressure.
No syslog writer or audit behavior was changed.

## Execution phases for an LLM

Execute **one finding or one mechanical batch per PR**. The execution request should name the ID, permit only its stated scope, and specify the required tests and compatibility contracts. Before application code changes, obtain human approval of the plan. Start from a clean committed baseline; use `gopls references` before changing shared symbols; record callers, fixtures, and scope. Do not mix code moves with bug fixes or allocation changes. Separate worktrees are suitable only for non-overlapping work; benchmark serially.

| Phase | Work in landing order | Required output and gate |
|---|---|---|
| **0. Baseline** | Q1; characterize the relevant untested contracts for S1–S7 and O1–O5 in small test-only PRs before their fixes. Include config examples and source-to-runtime fixtures, localhost HTTP/HTTPS, fake command runners and temp filesystem roots. | Pinned lint recipe, recorded baseline by rule and GOOS, no-new-diagnostics gate, and tests for each changed contract. Add a Linux CI lane for runtime and a distinct Linux+cgo/libacl job if that variant is supported. A cross-build is not a substitute. |
| **1. Runtime reliability** | S1 lifecycle; S2 deadlines; S5 writer behavior; S4 file containment; S3 bounded rewrite; S6 numeric correctness. Extract only minimal test seams in prior behavior-preserving steps. S6 can land early as a small isolated correctness fix once characterized. | Each behavioral PR names the previous behavior and the new expected behavior; use deterministic local regression tests. Run `-race` on lifecycle/writer/route ownership changes and require streaming and WebSocket smoke tests. Review timeout, file-root and oversized-body policies before implementation. |
| **2. Operator reliability** | O1 timer scheduling, O2 safe persistence and activation, O4 ACME validation/cleanup, O3 ACL idempotence, O5 command contracts. S7 and S8 are independent policy decisions and can be scheduled here after affected runtime work. | No real privileged operations during ordinary tests. Verify unit generation/systemd and ACL on disposable Linux, and document rollback/recovery and any CLI/config behavior changes. For S7/S8, human approval of precedence and trust policy is a prerequisite. |
| **3. Maintainability** | M1 one seam at a time: `validateRoute`/handler validation, then ACME planning/effects and transport construction; M3 logging/error boundaries; selective lint cleanups and the separate `go mod tidy` metadata correction. | Structural PRs preserve golden output, status codes, schema acceptance and error semantics. Justify local suppressions; no broad rule disables or formatting churn in behavioral PRs. Get approval before deletions, package/API changes or edits to uncovered critical logic. |
| **4. Heap follow-up** | Profile after Phase 1. Evaluate pool boxing, headers/middleware, then optional directory/config churn (M2). One measured change at a time. | Provide before/after benchmark data, profile attribution, impact on B/op and allocs/op, and parity tests. If the result is inconclusive, leave production code unchanged. Preserve existing HTTP, config and log contracts. |

**Every PR:** run `go build ./...`, `go vet ./...`, `go test ./...`, and the custom linter against the agreed baseline. Run focused tests during iteration, plus race and Linux checks on affected paths. Report exact commands and pass/fail results, remaining risks and the rollback procedure for operational changes. Pause for a human checkpoint between phases; do not roll changes forward from a failing baseline.
