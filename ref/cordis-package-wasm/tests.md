# `cordis-package-wasm` — Tests, Guest Fixture & Benchmarks (`tests/`)

This document covers the 17 test, fixture, and benchmark files under `crates/cordis-package-wasm/tests/` (301 tests total across `suite.rs`, 12 `suite/*.rs` modules, and `perf_bench.rs`, plus the real `wasm32-wasip2` guest crate `tests/e2e_guest/`).

- **Files covered**:
  - `crates/cordis-package-wasm/tests/e2e_guest/Cargo.toml` (26 lines)
  - `crates/cordis-package-wasm/tests/e2e_guest/Cargo.lock` (vendored standalone workspace lockfile)
  - `crates/cordis-package-wasm/tests/e2e_guest/src/lib.rs` (453 lines)
  - `crates/cordis-package-wasm/tests/suite.rs` (210 lines — 5 tests)
  - `crates/cordis-package-wasm/tests/suite/common.rs` (592 lines — shared harness)
  - `crates/cordis-package-wasm/tests/suite/abi_manifest_and_signatures.rs` (1,576 lines — 22 tests)
  - `crates/cordis-package-wasm/tests/suite/backtraces.rs` (246 lines — 9 tests)
  - `crates/cordis-package-wasm/tests/suite/bridges_and_e2e.rs` (3,594 lines — 43 tests)
  - `crates/cordis-package-wasm/tests/suite/insights_regression.rs` (588 lines — 12 tests)
  - `crates/cordis-package-wasm/tests/suite/kv_wal.rs` (1,582 lines — 30 tests)
  - `crates/cordis-package-wasm/tests/suite/runtime_and_loader.rs` (2,602 lines — 28 tests)
  - `crates/cordis-package-wasm/tests/suite/security_and_faults.rs` (2,645 lines — 27 tests)
  - `crates/cordis-package-wasm/tests/suite/wasi_cli_command.rs` (434 lines — 2 tests)
  - `crates/cordis-package-wasm/tests/suite/wasi_cloud.rs` (2,302 lines — 29 tests)
  - `crates/cordis-package-wasm/tests/suite/wasi_http_proxy.rs` (4,640 lines — 67 tests)
  - `crates/cordis-package-wasm/tests/suite/wasi_sockets.rs` (2,897 lines — 21 tests)
  - `crates/cordis-package-wasm/tests/perf_bench.rs` (1,024 lines — 6 `#[ignore]` benchmarks)

---

## 1. End-to-End Guest Fixture (`tests/e2e_guest/`)

### `tests/e2e_guest/Cargo.toml` (26 lines) & `Cargo.lock`

Standalone `[workspace]` `cdylib` crate compiled on demand to `wasm32-wasip2` by `tests/suite/common.rs`. Depends on `cordis-package-sdk` with `features = ["ssr", "wasi-cloud"]`, `serde`, and `wasi`.

### `tests/e2e_guest/src/lib.rs` (453 lines)

Implements `E2eGuestPlugin` (`ConfigEncoding::Raw`) using `export_plugin!(E2eGuestPlugin)` and exposes ~20 RPC methods to exercise every host capability end-to-end across a real compiled `wasm32-wasip2` component:

- **Core RPC & Events**: `echo`, `proxy_call`, `emit_topic`, `take_events`, `typed_host_call`, `provide_service`, `subscribe_raw`, `emit_typed`.
- **All 9 Host Bridges**: `exercise_all_sdk_rpc` exercises `cordis.kv`, `cordis.fs`, `cordis.http`, `cordis.server`, `cordis.timer`, `cordis.ssr`, `cordis.template`, `cordis.logger`, `cordis.variables`, and `cordis.table` through the real `cordis-package-sdk` wrappers.
- **Inbound HTTP Streaming**: `register_inbound_streaming_routes` registers `/stream-upload` (streaming request body read) and `/duplex-echo` (concurrent streaming request read + streaming response write).
- **SSR & Lifecycle**: `render_fragment`, `reapply_ids`, `reapply_hold_and_ids`, `schedule_named_reject`.
- **Fault Injection**: `spin_forever` (epoch timeout / fuel exhaustion), `alloc_huge` (linear memory limit), `trap_now` (unreachable trap + backtrace verification).
- **WASI Sockets & Cloud**: `tcp_roundtrip`, `udp_bind`, `udp_roundtrip`, `tcp_leak_stream`, `dns_lookup`, `tcp_connect_loop`, `emit_otel_span`.

---

## 2. Suite Entrypoint & Shared Harness

### `tests/suite.rs` (210 lines — 5 tests)

Single binary test aggregator (avoids linking 12 separate Wasmtime test binaries, dramatically reducing compile/link time) that mounts all 12 `tests/suite/*.rs` modules and adds two top-level modules:

- **`wire_roundtrips`** (4 tests): verifies postcard round-trips, trailing-byte rejection, `HttpHeaders` case-insensitive semantics & limits, and `ConfigSchema` validation.
- **`doc_sync::wasm_docs_stay_synced_with_live_wit_policy_and_features`** (1 test): asserts exact parity between `wit/plugin.wit`, `Cargo.toml` feature flags, `README.md`, `wit/wire-format.md`, and `docs/guide/advanced/rust-wasm-plugins.md` so documentation never drifts from live ABI/features.

### `tests/suite/common.rs` (592 lines)

Shared test infrastructure:

- **Inline WAT component builders**: constructs minimal Component Model `.wasm` binaries from WAT templates (echo, trap, infinite loop, memory bomb, custom import/export probes) in milliseconds without invoking `rustc`.
- **Lazy `e2e_guest` compiler**: `OnceLock`-cached `cargo build --target wasm32-wasip2` for `tests/e2e_guest`, skipped gracefully if the `wasm32-wasip2` target is unavailable.
- **Loopback test servers**: ephemeral Tokio TCP/HTTP servers supporting chunked streaming, redirects, slow headers, and custom status codes.
- **`GatedKvBackend`**: controllable `KvBackend` wrapper allowing tests to inject latency, concurrency barriers, and I/O failures into KV operations.
- **Signing & mount helpers**: ML-DSA-65 keypair generators, sidecar writers, and `Context` mount/dispose helpers.

---

## 3. Integration Test Modules (`tests/suite/*.rs`)

| Module                           | Lines | Tests | Coverage & Verified Invariants                                                                                                                                                                                                                                                                                                                                                                            |
| -------------------------------- | ----: | ----: | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `abi_manifest_and_signatures.rs` | 1,576 |    22 | `WasmPluginManifest` validation, `WasmResourceLimits` profile defaults & clamping, ML-DSA-65 module & manifest signing/verification, `TrustStore` key rotation & revocation, sidecar size caps & symlink rejection, `WasmWasiPolicy` clamping & validation.                                                                                                                                               |
| `backtraces.rs`                  |   246 |     9 | Trap diagnostics (`WasmTrapKind` classification), Wasm stack backtrace capture, stderr excerpt truncation (`MAX_TRAP_STDERR_EXCERPT_BYTES`), and `debug-symbols` symbolization behavior.                                                                                                                                                                                                                  |
| `bridges_and_e2e.rs`             | 3,594 |    43 | End-to-end coverage of all host bridges (`kv`, `fs`, `http`, `server`, `timer`, `ssr`, `template`, `logger`, `variables`, `table`, `core_services`), streaming HTTP upload/duplex echo, SSR slot/head rendering & trust-tier filtering, timer cancellation & named timers, FS write streams, and `e2e_guest` full SDK round-trips.                                                                        |
| `insights_regression.rs`         |   588 |    12 | Regression suite pinned to past security, performance, and correctness insights (re-entrancy, pooling edge cases, quota leaks, wire bounds).                                                                                                                                                                                                                                                              |
| `kv_wal.rs`                      | 1,582 |    30 | `WasmKvStore` CRUD, namespace isolation, TTL expiry, CAS linearizability, atomic `increment` overflow checks, prefix+cursor `list`, `batch` atomicity, `KvWal` crash recovery (truncated tail vs mid-log corruption), snapshot compaction, and `GatedKvBackend` fault injection.                                                                                                                          |
| `runtime_and_loader.rs`          | 2,602 |    28 | `WasmPluginLoader` LRU compilation cache, single-flight concurrent compilation deduplication, `evict_cached_component` / `clear_component_cache`, instance pooling & idle/invocation/memory recycling, `reapply` lifecycle, `LazyEventDelivery` startup/shutdown, `WasmPluginObserver` telemetry, and `cordis-core` fiber dispose cleanup.                                                                |
| `security_and_faults.rs`         | 2,645 |    27 | Trap/fuel/memory/stack/epoch isolation between sibling plugins, cooperative yield fairness, event hop caps & queue overflow, WASI stdio caps & linker isolation, `WasmFsScope` concurrent symlink-swap TOCTOU confinement, dangling/intermediate symlink write rejection, `fs`/`http` stream deadline reapers & quota restoration, WASI P2 `max_host_calls` metering, and capability ceiling enforcement. |
| `wasi_cli_command.rs`            |   434 |     2 | Running standard `wasi:cli/command` components via `WasmPluginHandle::run_wasi_command` with custom args/env/stdin and bounded stdout/stderr capture.                                                                                                                                                                                                                                                     |
| `wasi_cloud.rs`                  | 2,568 |   35+ | WASI Cloud `wasi:keyvalue` (draft & draft2), `wasi:config/store` (draft & rc1), `wasi:logging/logging`, and `wasi:otel/{tracing,metrics,logs}` (span creation, W3C `traceparent` propagation, metrics export, OTel log records, policy allowlists, host-heap and fuel metering).                                                                                                                          |
| `wasi_http_proxy.rs`             | 4,640 |    67 | Largest suite: `wasi:http/outgoing-handler` & `wasi:http/incoming-handler`, streaming request/response bodies, trailers, `HostHeapBudget` enforcement, SSRF private-IP/loopback/DNS-rebinding blocking, local plugin-to-plugin HTTP dispatch & `max_http_chain_depth` loop prevention, `WasiHttpOutboundHook`, W3C `traceparent`/`tracestate` injection, header validation, and resource-table cleanup.   |
| `wasi_sockets.rs`                | 2,897 |    21 | WASI Preview 2 TCP/UDP/DNS (`wasi:sockets`), loopback/private-IP/CIDR/hostname policy enforcement, `max_active_sockets` leak prevention, port allowlists, and fuel/host-call metering on socket loops.                                                                                                                                                                                                    |

---

## 4. Performance Benchmarks (`tests/perf_bench.rs`, 1,024 lines — 6 `#[ignore]` tests)

Release-mode micro/macro benchmark harness invoked manually (`cargo test -p cordis-package-wasm --release --test perf_bench -- --ignored --nocapture`):

- `run_all_benchmarks`: orchestrates end-to-end compile, instantiate, pooled RPC latency, event dispatch throughput, and KV/WAL throughput benchmarks.
- `run_wasi_http_perf_benchmarks`: benchmarks `wasi:http` outbound/inbound round-trip latency, streaming throughput, and local plugin-to-plugin HTTP dispatch.
- `bench_ssr_template_helper`: benchmarks `SsrBridge` and `TemplateBridge` rendering latency.
- `bench_kv_rpc_paths`: compares direct `WasmKvStore` vs postcard-framed `cordis.kv` RPC path overhead.
