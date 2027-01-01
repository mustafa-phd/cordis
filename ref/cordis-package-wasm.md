# `cordis-package-wasm` — Line-by-Line Reference & Code Audit

`crates/cordis-package-wasm/` is Cordis's **Wasmtime Component Model host runtime and shared `no_std` wire-protocol crate** (`cordis:plugin@1.0.0`). It provides:

1. A `no_std`-compatible postcard wire & ABI layer consumed directly by guest plugins via [`cordis-package-sdk`](./cordis-package-sdk.md).
2. A capability-sandboxed, ML-DSA-65 + SLSA v1.0 provenance + C2SP witness-verified, fuel/epoch/memory/host-heap-bounded Wasmtime Component Model host runtime with LRU compilation caching, warm instance pooling, selective WASI Preview 2 metering, native WASI HTTP `0.2.0` (with SSRF pinning and local plugin-to-plugin dispatch), WASI Cloud (`keyvalue`, `config`, `logging`, `otel`, `blobstore` with in-flight quotas & RAII stream tracking, `messaging`), and static component inspection (`runtime/inspect.rs`).
3. Durable WAL-backed KV, blobstore (memory + confined FS), messaging, and variables stores plus feature-gated host bridges (`kv`, `fs`, `http`, `server`, `timer`, `ssr` with failover + `collect_head_elements_with_errors`, `template`, `table`, `core_services`) bridging guest RPCs into `cordis-core` and sibling Cordis crates.

### Detailed Submodule Reference Documents

| Document                                                                                                         | Scope                                                                                                    |
| ---------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| [`cordis-package-wasm/abi-limits-manifest.md`](./cordis-package-wasm/abi-limits-manifest.md)                     | `Cargo.toml`, `README.md`, `src/{lib,abi,error,limits,wasm_policy}.rs`, `src/manifest/*`, `wit/**`       |
| [`cordis-package-wasm/wire-and-stores.md`](./cordis-package-wasm/wire-and-stores.md)                             | `src/wire/**`, `src/stores/**` (postcard wire codec, HTTP/server/FS/service wire types, KV engine & WAL) |
| [`cordis-package-wasm/runtime-core.md`](./cordis-package-wasm/runtime-core.md)                                   | `src/runtime/{mod,engine,rpc,wire,trace,stream_core}.rs`, `src/runtime/{loader,store,handle}/*`          |
| [`cordis-package-wasm/runtime-capabilities-and-wasi.md`](./cordis-package-wasm/runtime-capabilities-and-wasi.md) | `src/runtime/{capability/*,http_policy.rs,wasi_meter.rs,wasi_http/*,wasi_cloud*.rs,inspect.rs}`          |
| [`cordis-package-wasm/bridges.md`](./cordis-package-wasm/bridges.md)                                             | `src/bridges/**` (all host RPC bridges: core, kv, fs, http, server, timer, ssr, template, table)         |
| [`cordis-package-wasm/tests.md`](./cordis-package-wasm/tests.md)                                                 | `tests/e2e_guest/*`, `tests/suite.rs`, `tests/suite/*` (16 suites), `tests/perf_bench.rs`                |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete Inventory (118 Files, 59,952 Lines: 2 Root, 72 `src/`, 22 `wit/`, 22 `tests/`)

Every directory and file in `crates/cordis-package-wasm/`:

```text
crates/cordis-package-wasm/
├── Cargo.toml                            (71 lines)   Crate manifest, feature matrix, target-gated deps
├── README.md                             (23 lines)   High-level overview (checked by tests/suite.rs::doc_sync)
├── src/                                  (65 files, 22,523 lines)
│   ├── lib.rs                            (90 lines)   no_std gate, forbid(unsafe_code), feature-gated exports
│   ├── abi.rs                            (71 lines)   WIT world/version constants, LogLevel, payload/hop/string caps
│   ├── error.rs                          (266 lines)  WasmHostError, WasmLifecycleStage, WasmTrapKind
│   ├── limits.rs                         (452 lines)  WasmResourceProfile, WasmResourceLimits, clamp_to()
│   ├── wasm_policy.rs                    (23 lines)   Cross-target host-pattern policy re-exports
│   ├── manifest/                         (5 files, 1,644 lines)
│   │   ├── mod.rs                        (260 lines)  WasmPluginManifest, ManifestResourceOverrides, validation
│   │   ├── schema.rs                     (85 lines)   WasmConfigSchema host-side config byte validation
│   │   ├── sidecar_io.rs                 (271 lines)  safe_open bounded reads, BLAKE3 digest, .wasm.sig sidecar I/O
│   │   ├── signature.rs                  (443 lines)  ML-DSA-65 module & manifest signing/verification, TrustStore
│   │   └── wasi_policy.rs                (585 lines)  WasmWasiPolicy, sockets/HTTP/cloud/preopen clamping
│   ├── wire/                             (7 files, 1,224 lines — compiled on wasm32/no_std & host)
│   │   ├── mod.rs                        (51 lines)   Re-exports + GuestError
│   │   ├── codec.rs                      (168 lines)  BoundedVecFlavor postcard encode/decode + trailing-byte check
│   │   ├── config.rs                     (134 lines)  ConfigEncoding, WireConfigValue, ConfigSchema<V>
│   │   ├── fs.rs                         (25 lines)   Filesystem RPC wire request/response types
│   │   └── services/
│   │       ├── mod.rs                    (226 lines)  Core, logger, variables, KV, timer, table, SSR/template wire types
│   │       ├── http.rs                   (615 lines)  HttpHeaders, RFC 9110/smuggling checks, HttpRequest/Response
│   │       └── server.rs                 (105 lines)  Inbound HTTP server route & streaming body wire types
│   ├── stores/                           (11 files — host-only)
│   │   ├── mod.rs                        (31 lines)   Exposes blob, kv, messaging, variables, wal
│   │   ├── variables.rs                  (57 lines)   WasmVariablesStore (read-only host config map)
│   │   ├── messaging.rs                  (395 lines)  WasmMessagingStore (in-memory pub-sub / request-reply broker for wasi:messaging)
│   │   ├── blob/
│   │   │   ├── mod.rs                    (357 lines)  WasmBlobStore trait/facade, container/object validation & quotas
│   │   │   ├── memory.rs                 (377 lines)  In-memory blobstore backend with streaming chunks
│   │   │   └── fs.rs                     (633 lines)  Confined filesystem blobstore backend (CapDir, atomic writes)
│   │   ├── wal/
│   │   │   ├── codec.rs                  (246 lines)  CWAL binary record header + BLAKE3 integrity tag codec
│   │   │   └── mod.rs                    (669 lines)  KvWal durable append, crash tail-truncation, snapshot compaction
│   │   └── kv/
│   │       ├── mod.rs                    (803 lines)  WasmKvStore facade, KvLimits, KvBackend trait
│   │       ├── engine.rs                 (462 lines)  In-memory BTreeMap namespaces, revisions, TTL, byte accounting
│   │       └── ops.rs                    (795 lines)  WAL-first get/set/delete/cas/increment/list/batch operations
│   ├── runtime/                          (31 files — host-only)
│   │   ├── mod.rs                        (Runtime module wiring & re-exports)
│   │   ├── inspect.rs                    (227 lines)  Static WASM component inspection (world/imports/exports/manifest summary)
│   │   ├── engine.rs                     (SharedEpochTicker, Wasmtime Config/Linker, LivePluginInstance, LazyEventDelivery, InstanceFactory)
│   │   ├── rpc.rs                        (PluginResourceRegistry, WasmRpcCallerContext, WasmRpcService)
│   │   ├── wire.rs                       (Host-side bounded RPC encode/decode & rpc_dispatch! macro)
│   │   ├── trace.rs                      (W3C traceparent/tracestate task-local propagation)
│   │   ├── stream_core.rs                (Deadline-reaped StreamRegistry<S> with min-heap compaction)
│   │   ├── http_policy.rs                (WasmHttpPolicy: host allowlists, SSRF private-IP/loopback rules)
│   │   ├── wasi_meter.rs                 (Selective WASI P2 linker wrappers with host-call & fuel metering)
│   │   ├── wasi_cloud.rs                 (1,079 lines) WASI Cloud (keyvalue, config, logging, otel) host bindings
│   │   ├── wasi_cloud_blob.rs            (1,000 lines) WASI Cloud `wasi:blobstore` host bindings (in-flight quotas & RAII stream tracking)
│   │   ├── wasi_cloud_messaging.rs       (445 lines)  WASI Cloud `wasi:messaging` host bindings (producer, request-reply, incoming-handler)
│   │   ├── loader/
│   │   │   ├── mod.rs                    (572 lines)  WasmPluginLoader, TrustStore hot-swap, policy/limit clamping
│   │   │   ├── compile.rs                (268 lines)  Single-flight LRU compile cache, sidecar/digest verification
│   │   │   └── component.rs              (200 lines)  cordis_core::Component mounting & dispose lifecycle
│   │   ├── store/
│   │   │   ├── mod.rs                    (689 lines)  WasmStoreState + cordis:plugin/host@1.0.0 import handlers
│   │   │   ├── limits.rs                 (240 lines)  WasmStoreLimiter + RAII HostHeapBudget/HostHeapReservation
│   │   │   └── policy.rs                 (218 lines)  WASI sockets/DNS address check & preopen confinement
│   │   ├── handle/
│   │   │   ├── mod.rs                    (755 lines)  WasmPluginHandle, warm InstancePool, call/event/HTTP/CLI entrypoints
│   │   │   ├── observer.rs               (157 lines)  WasmPluginObserver telemetry hooks
│   │   │   └── support.rs                (285 lines)  WasmPluginHandleSlot, WasiCommandInput/Output, ActivePluginStack
│   │   ├── capability/
│   │   │   ├── mod.rs                    (247 lines)  CapabilitySource, per-plugin capability/allowlist enforcement
│   │   │   └── outbound.rs               (594 lines)  Outbound URL validation, DNS pinning, SSRF IP blocking, redirect checks
│   │   └── wasi_http/                    (8 files, 3,297 lines — feature `wasi-http`)
│   │       ├── mod.rs                    (295 lines)  WasiHttpState, WasiHttpOutboundHook, local HTTP service registry
│   │       ├── body.rs                   (447 lines)  BoundedWasiInputStream / BoundedWasiOutputStream + HostHeapReservation
│   │       ├── fields.rs                 (373 lines)  WasiHttpFields copy-on-write storage, validation & limits
│   │       ├── lift.rs                   (356 lines)  Incoming/outgoing HTTP type lifting between Cordis and WASI HTTP
│   │       ├── linker.rs                 (423 lines)  wasmtime::component::bindgen! linker registration
│   │       ├── outbound.rs               (593 lines)  Outbound HTTP execution, local plugin dispatch, traceparent injection
│   │       ├── resources.rs              (518 lines)  WASI HTTP ResourceTable types (Incoming/Outgoing Request/Response/Body)
│   │       └── tracker.rs                (315 lines)  In-flight HTTP request tracking & per-invocation request budget
│   └── bridges/                          (13 files, 4,142 lines — feature `bridges`)
│       ├── mod.rs                        (86 lines)   Bridge mounting helpers & re-exports
│       ├── core_services.rs              (75 lines)   cordis.core, cordis.logger, cordis.variables bridges
│       ├── kv.rs                         (117 lines)  cordis.kv bridge over WasmKvStore
│       ├── table.rs                      (445 lines)  cordis.table structured row bridge
│       ├── timer.rs                      (560 lines)  cordis.timer bridge over cordis-timer
│       ├── fs/
│       │   ├── mod.rs                    (577 lines)  cordis.fs bridge + WasmFsScope symlink/TOCTOU confinement
│       │   └── write_stream.rs           (278 lines)  Chunked FS write streams backed by StreamRegistry
│       ├── net/
│       │   ├── mod.rs                    (80 lines)   Shared HTTP stream types & helpers
│       │   ├── http.rs                   (343 lines)  cordis.http outbound & streaming HTTP bridge
│       │   └── server/
│       │       ├── mod.rs                (623 lines)  cordis.server inbound route & streaming body bridge
│       │       └── routing.rs            (339 lines)  Route registration, path matching & cordis-server integration
│       └── ssr/
│           ├── mod.rs                    (552 lines)  SsrBridge & TemplateBridge (slots, head elements, trust filtering)
│           └── rpc.rs                    (324 lines)  cordis.ssr & cordis.template RPC handlers
├── wit/                                  (22 files, 1,242 lines)
│   ├── plugin.wit                        (41 lines)   Canonical cordis:plugin@1.0.0 world (5 imports, 4 exports)
│   ├── wire-format.md                    (297 lines)  Normative postcard wire spec for all built-in services
│   ├── wasi-http/                        (3 files, 261 lines)  Vendored WASI HTTP 0.2.0 proxy + clocks/io deps
│   └── wasi-cloud/                       (17 files)   Vendored WASI Cloud world + keyvalue/config/logging/otel/blobstore/messaging deps
└── tests/                                (22 files, 31,528 lines)
    ├── suite.rs                          (Single-binary integration test aggregator + wire & doc_sync tests)
    ├── common_wat.rs                     (Shared WAT component fixtures)
    ├── perf_bench.rs                     (#[ignore] release benchmarks)
    ├── suite/                            (16 files — incl. `inspect.rs`, `slsa_provenance.rs`, `wasi_blobstore.rs`, `wasi_messaging.rs`)
    └── e2e_guest/                        (3 files: Cargo.toml, Cargo.lock, src/lib.rs) Real wasm32-wasip2 test plugin
```

### 1.2 Host ↔ Guest Communication Architecture

```text
  cordis-core Context (Fibers, Services, Events)
         │
         ├──[Component::apply / dispose]──► WasmPluginLoader::into_component()
         │                                         │
         ├──[RPC calls]───────────────────► WasmPluginHandle (Semaphore + InstancePool)
         │                                         │
         ├──[Events]──────────────────────► LazyEventDelivery (bounded mpsc + ActivePluginStack)
         │                                         │
         ▼                                         ▼
  ┌────────────────────────────────────────────────────────────────────────────┐
  │ Wasmtime Store<WasmStoreState> (Fuel + SharedEpochTicker + ResourceLimiter)│
  │   ├── cordis:plugin/host@1.0.0  ◄──── Guest Component (cordis-package-sdk) │
  │   │     • log / emit / subscribe / provide / call-service (postcard)       │
  │   ├── Selective WASI P2 (wasi_meter.rs: host-call & fuel metered)          │
  │   │     • cli, clocks, random, io, filesystem (confined), sockets (policy) │
  │   ├── WASI HTTP 0.2.0 (wasi_http/*: HostHeapBudget + SSRF + local routing) │
  │   └── WASI Cloud (wasi_cloud.rs: keyvalue, config, logging, otel)          │
  └──────────────────────────┬─────────────────────────────────────────────────┘
                             │ call-service(service, method, postcard_bytes)
                             ▼
  ┌────────────────────────────────────────────────────────────────────────────┐
  │ Host Bridges (src/bridges/*) + Persistent Stores (src/stores/*)            │
  │   cordis.kv ──► WasmKvStore (BTreeMap + KvWal)                             │
  │   cordis.fs ──► WasmFsScope (cordis-fs + lstat/realpath confinement)       │
  │   cordis.http ──► cordis-http + capability::outbound (SSRF + DNS pinning)  │
  │   cordis.server ──► cordis-server (inbound routes + duplex streaming)      │
  │   cordis.timer ──► cordis-timer (named/one-shot/interval timers)           │
  │   cordis.ssr / cordis.template ──► cordis-ssr + cordis-template            │
  │   cordis.variables / cordis.logger / cordis.table / cordis.core            │
  └────────────────────────────────────────────────────────────────────────────┘
```

---

## Part 2 — Dependencies, Features & Workspace Interconnections

### 2.1 Feature Matrix (`Cargo.toml`)

- `default = ["host", "wasi-http", "wasi-cloud"]`
- `std`: enables `std` (automatically enabled by `host`). Without `std`, only `abi`, `wasm_policy`, and `wire` compile (`no_std` + `alloc`).
- `ssr`: enables `cordis-ssr` wire types (`SsrHeadElement`, SSR/template RPC structs) on both host and guest.
- `safe-open`: enables `cordis-fs/local` and re-exports `cordis_integrity::safe_open`.
- `host`: pulls in `cordis-core`, `cordis-http`, `cordis-integrity/{pqc,ledger}`, `cordis-spec`, `futures-util`, `tokio`, `url`, `wasmtime` (`call-hook`), `wasmtime-wasi`.
- `wasi-http` / `wasi-cloud`: enable native WASI HTTP `0.2.0` and WASI Cloud host bindings.
- `bridges` + `bridge-{server,http,timer,ssr,template}` + `all-bridges`: modular opt-in host RPC bridges so lightweight embeddings only link the Cordis subsystems they need.
- `debug-symbols`: enables `wasmtime/addr2line` and `wasmtime/coredump` for symbolized trap backtraces.

### 2.2 Workspace Interconnections

- **`cordis-package-sdk`** (guest): depends on `cordis-package-wasm` with `default-features = false` (and optionally `ssr`) to share `abi`, `wasm_policy`, and `wire` types verbatim on `wasm32-wasip2`.
- **`cordis-core`**: `WasmPluginLoader::into_component` produces native `cordis_core::Component`s; `WasmStoreState` and `PluginResourceRegistry` subscribe to `Context` events, provide `WasmRpcService`s into `Context`, and hook `ctx.on_dispose`.
- **`cordis-integrity`**: supplies `Blake3Hash`, ML-DSA-65 (`MlDsa65PublicKey`, signing/verifying), `TrustStore`, audit ledger, and `safe_open`.
- **`cordis-http`**: supplies outbound HTTP client primitives and shared SSRF IP/hostname policy functions (`is_blocked_ip_for_policy`, `is_blocked_hostname_for_policy`).
- **`cordis-fs`, `cordis-server`, `cordis-timer`, `cordis-ssr`, `cordis-template`, `cordis-spec`**: wrapped by the corresponding host bridges and manifest/schema validation.
- **Downstream consumers (`cordis-cli`, `cordis-loader`)**: use `WasmPluginLoader`, `WasmPluginManifest`, `WasmSignedEnvelope`, and `bridges::*` to load, verify, and run third-party `.wasm` plugins.

---

## Part 3 — Exaggerated / Redundant Code Findings

All nine findings from the initial audit have been resolved on `main`:

- **Resolved**: Removed dead `WireConfigValueRef<'a>`, tightened `Eq` bounds on `ConfigFieldSchema<V>` and `ConfigSchema<V>` to `V: Eq`, removed redundant `is_blocked_*_for_wasi_policy` wrappers, replaced the throwaway `Context::new()` in `clamp_inject` with `Inject::filter_keys`, removed unreachable arms in `runtime/handle/mod.rs` and `bridges/net/server/mod.rs`, simplified `BoundedWasiOutputStream::write` destructuring, removed `SsrBridge::to_ssr_head_element` (while adding failover and `collect_head_elements_with_errors`), deduplicated `WasmFsScope::sub_scope_async`, shared WASI interface matchers (`is_wasi_http_incoming_handler`, `is_wasi_messaging_incoming_handler`, `is_wasi_cli_run`) from `runtime/inspect.rs` across `wasi_http/linker.rs`, `wasi_cloud_messaging.rs`, and `runtime/engine.rs`, and consolidated crate-local `tests/common_wat.rs` + OTel tracing WAT schemas into workspace root `tests/common_wat.rs` (`wat_otel_tracing_import`).
- No active production bloat findings remain in `crates/cordis-package-wasm/`.
