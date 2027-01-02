# `cordis-package-wasm` — Line-by-Line Reference & Code Audit

`crates/cordis-package-wasm/` is Cordis's **Wasmtime Component Model host runtime and shared `no_std` wire-protocol crate** (`cordis:plugin@1.0.0`). It provides:

1. A `no_std`-compatible postcard wire & ABI layer consumed directly by guest plugins via [`cordis-package-sdk`](./cordis-package-sdk.md).
2. A capability-sandboxed, ML-DSA-65 + TUF 1.0 + SLSA v1.0 provenance + C2SP witness-verified, fuel/epoch/memory/host-heap-bounded Wasmtime Component Model host runtime with LRU compilation caching, component composition (`composition.rs`, `composition_state_digest`), warm instance pooling, selective WASI Preview 2 metering, native WASI HTTP `0.2.0` (with SSRF pinning and local plugin-to-plugin dispatch), WASI Cloud (`keyvalue`, `config`, `logging`, `otel` + OTLP exporter, `blobstore`, `messaging` with `TopicTrie`, `secrets`, `sql`), and static component inspection (`runtime/inspect.rs`).
3. Durable WAL-backed KV, blobstore (memory + confined FS), messaging, secrets, SQL, and variables stores plus feature-gated host bridges (`kv`, `fs`, `http`, `server`, `timer`, `ssr` with failover + `collect_head_elements_with_errors`, `template`, `table`, `core_services`) bridging guest RPCs into `cordis-core` and sibling Cordis crates.

### Detailed Submodule Reference Documents

| Document                                                                                                         | Scope                                                                                                    |
| ---------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| [`cordis-package-wasm/abi-limits-manifest.md`](./cordis-package-wasm/abi-limits-manifest.md)                     | `Cargo.toml`, `README.md`, `src/{lib,abi,error,limits,wasm_policy}.rs`, `src/manifest/*`, `wit/**`       |
| [`cordis-package-wasm/wire-and-stores.md`](./cordis-package-wasm/wire-and-stores.md)                             | `src/wire/**`, `src/stores/**` (postcard wire codec, HTTP/server/FS/service wire types, KV engine & WAL) |
| [`cordis-package-wasm/runtime-core.md`](./cordis-package-wasm/runtime-core.md)                                   | `src/runtime/{mod,engine,rpc,wire,trace,stream_core}.rs`, `src/runtime/{loader,store,handle}/*`          |
| [`cordis-package-wasm/runtime-capabilities-and-wasi.md`](./cordis-package-wasm/runtime-capabilities-and-wasi.md) | `src/runtime/{capability/*,composition.rs,http_policy.rs,otlp.rs,wasi_meter.rs,wasi_http/*,wasi_cloud/*,wasi_cloud_*.rs,inspect.rs}` |
| [`cordis-package-wasm/bridges.md`](./cordis-package-wasm/bridges.md)                                             | `src/bridges/**` (all host RPC bridges: core, kv, fs, http, server, timer, ssr, template, table)                                      |
| [`cordis-package-wasm/tests.md`](./cordis-package-wasm/tests.md)                                                 | `tests/e2e_guest/*`, `tests/suite.rs`, `tests/suite/*` (20 suites), `tests/perf_bench.rs`                                             |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete Inventory (136 Files: 2 Root, 84 `src/`, 25 `wit/`, 25 `tests/`)

Every directory and file in `crates/cordis-package-wasm/`:

```text
crates/cordis-package-wasm/
├── Cargo.toml                            Crate manifest, feature matrix, target-gated deps
├── README.md                             High-level overview (checked by tests/suite.rs::doc_sync)
├── src/                                  (84 files)
│   ├── lib.rs                            no_std gate, forbid(unsafe_code), feature-gated exports
│   ├── abi.rs                            WIT world/version constants, LogLevel, payload/hop/string caps
│   ├── error.rs                          WasmHostError, WasmLifecycleStage, WasmTrapKind
│   ├── limits.rs                         WasmResourceProfile, WasmResourceLimits, clamp_to()
│   ├── topic_trie.rs                     TopicTrie, messaging topic/pattern/queue-group validators
│   ├── wasm_policy.rs                    Cross-target host-pattern policy re-exports
│   ├── manifest/                         (5 files)
│   │   ├── mod.rs                        WasmPluginManifest, ManifestResourceOverrides, messaging topic pattern validation
│   │   ├── schema.rs                     WasmConfigSchema host-side config byte validation
│   │   ├── sidecar_io.rs                 safe_open bounded reads, BLAKE3 digest, .wasm.sig/.provenance/.tuf sidecar I/O (with parent_dir_or_dot bare-relative discovery)
│   │   ├── signature.rs                  ML-DSA-65 module & manifest signing/verification, update_tuf_state_locked, TrustStore
│   │   └── wasi_policy.rs                WasmWasiPolicy, sockets/HTTP/cloud/secrets/sql/preopen clamping
│   ├── wire/                             (8 files — compiled on wasm32/no_std & host)
│   │   ├── mod.rs                        Re-exports + GuestError
│   │   ├── cloud.rs                      WASI Cloud shared wire types (SQL/secrets/cloud DTOs)
│   │   ├── codec.rs                      BoundedVecFlavor postcard encode/decode + trailing-byte check
│   │   ├── config.rs                     ConfigEncoding, WireConfigValue, ConfigSchema<V>
│   │   ├── fs.rs                         Filesystem RPC wire request/response types
│   │   └── services/
│   │       ├── mod.rs                    Core, logger, variables, KV, timer, table, SSR/template wire types
│   │       ├── http.rs                   HttpHeaders, RFC 9110/smuggling checks, HttpRequest/Response
│   │       └── server.rs                 Inbound HTTP server route & streaming body wire types
│   ├── stores/                           (13 files — host-only)
│   │   ├── mod.rs                        Exposes blob, kv, messaging, secrets, sql, variables, wal
│   │   ├── variables.rs                  WasmVariablesStore (read-only host config map)
│   │   ├── messaging.rs                  WasmMessagingStore (TopicTrie-backed pub-sub / request-reply broker for wasi:messaging)
│   │   ├── secrets.rs                    WasmSecretsStore & SecretsBackend trait (zeroized secret resolution for wasi:secrets)
│   │   ├── sql.rs                        WasmSqlStore, SqlBackend trait, typed SQL values/rows/transactions for cordis:sql
│   │   ├── blob/
│   │   │   ├── mod.rs                    WasmBlobStore trait/facade, container/object validation & quotas
│   │   │   ├── memory.rs                 In-memory blobstore backend with streaming chunks
│   │   │   └── fs.rs                     Confined filesystem blobstore backend (CapDir, atomic writes)
│   │   ├── wal/
│   │   │   ├── codec.rs                  CWAL binary record header + BLAKE3 integrity tag codec
│   │   │   └── mod.rs                    KvWal durable append, crash tail-truncation, snapshot compaction
│   │   └── kv/
│   │       ├── mod.rs                    WasmKvStore facade, KvLimits, KvBackend trait
│   │       ├── engine.rs                 In-memory BTreeMap namespaces, revisions, TTL, byte accounting
│   │       └── ops.rs                    WAL-first get/set/delete/cas/increment/list/batch operations
│   ├── runtime/                          (40 files — host-only)
│   │   ├── mod.rs                        Runtime module wiring & re-exports
│   │   ├── composition.rs                WasmComponentDependency, compile_composed_pre, composition_cache_key, composition_state_digest
│   │   ├── inspect.rs                    Static WASM component inspection (world/imports/exports/manifest summary, multi-export bindings)
│   │   ├── otlp.rs                       OTLP JSON exporter for WASI OTel traces/metrics/logs
│   │   ├── engine.rs                     SharedEpochTicker, Wasmtime Config/Linker, LivePluginInstance, LazyEventDelivery, InstanceFactory
│   │   ├── rpc.rs                        PluginResourceRegistry, WasmRpcCallerContext, WasmRpcService
│   │   ├── wire.rs                       Host-side bounded RPC encode/decode & rpc_dispatch! macro
│   │   ├── trace.rs                      W3C traceparent/tracestate task-local propagation
│   │   ├── stream_core.rs                Deadline-reaped StreamRegistry<S> with min-heap compaction
│   │   ├── http_policy.rs                WasmHttpPolicy: host allowlists, SSRF private-IP/loopback rules
│   │   ├── wasi_meter.rs                 Selective WASI P2 linker wrappers with host-call & fuel metering
│   │   ├── wasi_cloud/                   Split WASI Cloud host bindings (4 files)
│   │   │   ├── mod.rs                    WASI Cloud linker registration (config, logging, kv, otel, blobstore, messaging, secrets, sql)
│   │   │   ├── kv.rs                     wasi:keyvalue/{store,atomics,batch} host bindings
│   │   │   ├── otel.rs                   wasi:otel/{tracing,metrics,logs} host bindings
│   │   │   └── otel_types.rs             OTel span/metric/log record types and converters
│   │   ├── wasi_cloud_blob.rs            WASI Cloud `wasi:blobstore` host bindings (in-flight quotas & RAII stream tracking)
│   │   ├── wasi_cloud_messaging.rs       WASI Cloud `wasi:messaging` host bindings (producer, request-reply, incoming-handler)
│   │   ├── wasi_cloud_secrets.rs         WASI Cloud `wasi:secrets` host bindings (zeroized secret delivery & allowlist enforcement)
│   │   ├── wasi_cloud_sql.rs             WASI Cloud `cordis:sql/store@0.1.0` host bindings (`WasiSqlConnection`, `WasiSqlTransaction`)
│   │   ├── loader/
│   │   │   ├── mod.rs                    WasmPluginLoader, TrustStore hot-swap, policy/limit clamping, composition_state_digest tracking
│   │   │   ├── compile.rs                Single-flight LRU compile cache, update_tuf_state_locked, bare-relative TUF sidecar discovery (parent_dir_or_dot)
│   │   │   └── component.rs              cordis_core::Component mounting & dispose lifecycle
│   │   ├── store/
│   │   │   ├── mod.rs                    WasmStoreState + cordis:plugin/host@1.0.0 import handlers
│   │   │   ├── limits.rs                 WasmStoreLimiter + RAII HostHeapBudget/HostHeapReservation
│   │   │   └── policy.rs                 WASI sockets/DNS address check & preopen confinement
│   │   ├── handle/
│   │   │   ├── mod.rs                    WasmPluginHandle, warm InstancePool, call/event/HTTP/CLI entrypoints
│   │   │   ├── observer.rs               WasmPluginObserver telemetry hooks
│   │   │   └── support.rs                WasmPluginHandleSlot, WasiCommandInput/Output, ActivePluginStack
│   │   ├── capability/
│   │   │   ├── mod.rs                    CapabilitySource, per-plugin capability/allowlist enforcement
│   │   │   ├── messaging.rs              TopicTrie-backed messaging topic allowlist enforcement
│   │   │   └── outbound.rs               Outbound URL validation, DNS pinning, SSRF IP blocking, redirect checks
│   │   └── wasi_http/                    (8 files — feature `wasi-http`)
│   │       ├── mod.rs                    WasiHttpState, WasiHttpOutboundHook, local HTTP service registry
│   │       ├── body.rs                   BoundedWasiInputStream / BoundedWasiOutputStream + HostHeapReservation
│   │       ├── fields.rs                 WasiHttpFields copy-on-write storage, validation & limits
│   │       ├── lift.rs                   Incoming/outgoing HTTP type lifting between Cordis and WASI HTTP
│   │       ├── linker.rs                 wasmtime::component::bindgen! linker registration
│   │       ├── outbound.rs               Outbound HTTP execution, local plugin dispatch, traceparent injection
│   │       ├── resources.rs              WASI HTTP ResourceTable types (Incoming/Outgoing Request/Response/Body)
│   │       └── tracker.rs                In-flight HTTP request tracking & per-invocation request budget
│   └── bridges/                          (13 files — feature `bridges`)
│       ├── mod.rs                        Bridge mounting helpers & re-exports
│       ├── core_services.rs              cordis.core, cordis.logger, cordis.variables bridges
│       ├── kv.rs                         cordis.kv bridge over WasmKvStore
│       ├── table.rs                      cordis.table structured row bridge
│       ├── timer.rs                      cordis.timer bridge over cordis-timer
│       ├── fs/
│       │   ├── mod.rs                    cordis.fs bridge + WasmFsScope symlink/TOCTOU confinement
│       │   └── write_stream.rs           Chunked FS write streams backed by StreamRegistry
│       ├── net/
│       │   ├── mod.rs                    Shared HTTP stream types & helpers
│       │   ├── http.rs                   cordis.http outbound & streaming HTTP bridge
│       │   └── server/
│       │       ├── mod.rs                cordis.server inbound route & streaming body bridge
│       │       └── routing.rs            Route registration, path matching & cordis-server integration
│       └── ssr/
│           ├── mod.rs                    SsrBridge & TemplateBridge (slots, head elements, trust filtering)
│           └── rpc.rs                    cordis.ssr & cordis.template RPC handlers
├── wit/                                  (25 files)
│   ├── plugin.wit                        Canonical cordis:plugin@1.0.0 world (5 imports, 4 exports)
│   ├── wire-format.md                    Normative postcard wire spec for all built-in services
│   ├── wasi-http/                        (3 files) Vendored WASI HTTP 0.2.0 proxy + clocks/io deps
│   └── wasi-cloud/                       (20 files) Vendored WASI Cloud world + keyvalue/config/logging/otel/blobstore/messaging/secrets/cordis-sql/cordis-plugin deps
└── tests/                                (25 files)
    ├── suite.rs                          Single-binary integration test aggregator + wire & doc_sync tests
    ├── common_wat.rs                     Shared WAT component fixtures
    ├── perf_bench.rs                     #[ignore] release benchmarks
    ├── suite/                            (20 files — incl. `inspect.rs`, `slsa_provenance.rs`, `tuf_freshness.rs`, `wasi_blobstore.rs`, `wasi_messaging.rs`, `wasi_otlp.rs`, `wasi_secrets.rs`, `wasi_sql.rs`)
    └── e2e_guest/                        (2+ files) Real wasm32-wasip2 test plugin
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
  │   └── WASI Cloud (wasi_cloud/*, wasi_cloud_{blob,messaging,secrets,sql}.rs)│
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
- `host`: pulls in `cordis-core`, `cordis-http`, `cordis-integrity/{pqc,ledger,attestation,c2sp}`, `cordis-spec`, `futures-util`, `tokio`, `url`, `wasmtime` (`call-hook`), `wasmtime-wasi`.
- `wasi-http` / `wasi-cloud`: enable native WASI HTTP `0.2.0` and WASI Cloud (`dep:serde_json` for OTLP/config/secrets/SQL) host bindings.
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
