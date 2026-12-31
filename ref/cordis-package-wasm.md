# `cordis-package-wasm` — Line-by-Line Reference & Code Audit

`crates/cordis-package-wasm/` is Cordis's **Wasmtime Component Model host runtime and shared `no_std` wire-protocol crate** (`cordis:plugin@1.0.0`). It provides:

1. A `no_std`-compatible postcard wire & ABI layer consumed directly by guest plugins via [`cordis-package-sdk`](./cordis-package-sdk.md).
2. A capability-sandboxed, ML-DSA-65-verified, fuel/epoch/memory/host-heap-bounded Wasmtime Component Model host runtime with LRU compilation caching, warm instance pooling, selective WASI Preview 2 metering, native WASI HTTP `0.2.0` (with SSRF pinning and local plugin-to-plugin dispatch), and WASI Cloud (`keyvalue`, `config`, `logging`, `otel`).
3. Durable WAL-backed KV and variables stores plus feature-gated host bridges (`kv`, `fs`, `http`, `server`, `timer`, `ssr`, `template`, `table`, `core_services`) bridging guest RPCs into `cordis-core` and sibling Cordis crates.

### Detailed Submodule Reference Documents

| Document | Scope |
|---|---|
| [`cordis-package-wasm/abi-limits-manifest.md`](./cordis-package-wasm/abi-limits-manifest.md) | `Cargo.toml`, `README.md`, `src/{lib,abi,error,limits,wasm_policy}.rs`, `src/manifest/*`, `wit/**` |
| [`cordis-package-wasm/wire-and-stores.md`](./cordis-package-wasm/wire-and-stores.md) | `src/wire/**`, `src/stores/**` (postcard wire codec, HTTP/server/FS/service wire types, KV engine & WAL) |
| [`cordis-package-wasm/runtime-core.md`](./cordis-package-wasm/runtime-core.md) | `src/runtime/{mod,engine,rpc,wire,trace,stream_core}.rs`, `src/runtime/{loader,store,handle}/*` |
| [`cordis-package-wasm/runtime-capabilities-and-wasi.md`](./cordis-package-wasm/runtime-capabilities-and-wasi.md) | `src/runtime/{capability/*,http_policy.rs,wasi_meter.rs,wasi_http/*,wasi_cloud.rs}` |
| [`cordis-package-wasm/bridges.md`](./cordis-package-wasm/bridges.md) | `src/bridges/**` (all host RPC bridges: core, kv, fs, http, server, timer, ssr, template, table) |
| [`cordis-package-wasm/tests.md`](./cordis-package-wasm/tests.md) | `tests/e2e_guest/*`, `tests/suite.rs`, `tests/suite/*`, `tests/perf_bench.rs` (301 tests + 6 benchmarks) |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete Inventory (98 Files: 2 Root, 65 `src/`, 14 `wit/`, 17 `tests/`)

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
│   ├── stores/                           (7 files, 2,723 lines — host-only)
│   │   ├── mod.rs                        (14 lines)   Exposes kv, variables, wal
│   │   ├── variables.rs                  (57 lines)   WasmVariablesStore (read-only host config map)
│   │   ├── wal/
│   │   │   ├── codec.rs                  (251 lines)  CWAL binary record header + BLAKE3 integrity tag codec
│   │   │   └── mod.rs                    (669 lines)  KvWal durable append, crash tail-truncation, snapshot compaction
│   │   └── kv/
│   │       ├── mod.rs                    (779 lines)  WasmKvStore facade, KvLimits, KvBackend trait
│   │       ├── engine.rs                 (415 lines)  In-memory BTreeMap namespaces, revisions, TTL, byte accounting
│   │       └── ops.rs                    (538 lines)  WAL-first get/set/delete/cas/increment/list/batch operations
│   ├── runtime/                          (28 files, 12,188 lines — host-only)
│   │   ├── mod.rs                        (58 lines)   Runtime module wiring & re-exports
│   │   ├── engine.rs                     (813 lines)  SharedEpochTicker, Wasmtime Config/Linker, LivePluginInstance, LazyEventDelivery, InstanceFactory
│   │   ├── rpc.rs                        (452 lines)  PluginResourceRegistry, WasmRpcCallerContext, WasmRpcService
│   │   ├── wire.rs                       (386 lines)  Host-side bounded RPC encode/decode & rpc_dispatch! macro
│   │   ├── trace.rs                      (240 lines)  W3C traceparent/tracestate task-local propagation
│   │   ├── stream_core.rs                (304 lines)  Deadline-reaped StreamRegistry<S> with min-heap compaction
│   │   ├── http_policy.rs                (170 lines)  WasmHttpPolicy (host allowlists, SSRF private-IP/loopback rules)
│   │   ├── wasi_meter.rs                 (757 lines)  Selective WASI P2 linker wrappers with host-call & fuel metering
│   │   ├── wasi_cloud.rs                 (806 lines)  WASI Cloud (keyvalue, config, logging, otel) host bindings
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
├── wit/                                  (14 files, 881 lines)
│   ├── plugin.wit                        (41 lines)   Canonical cordis:plugin@1.0.0 world (5 imports, 4 exports)
│   ├── wire-format.md                    (299 lines)  Normative postcard wire spec for all built-in services
│   ├── wasi-http/                        (3 files, 261 lines)  Vendored WASI HTTP 0.2.0 proxy + clocks/io deps
│   └── wasi-cloud/                       (9 files, 280 lines)  Vendored WASI Cloud world + keyvalue/config/logging/otel deps
└── tests/                                (17 files)
    ├── suite.rs                          (210 lines)  Single-binary integration test aggregator + wire & doc_sync tests
    ├── perf_bench.rs                     (1,024 lines) #[ignore] release benchmarks
    ├── suite/                            (12 files, 23,697 lines)  Unit/integration/security/WASI/E2E suites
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

Every finding below was verified directly against `crates/cordis-package-wasm/src/` with exact file paths and line ranges.

| # | Location | Severity | Finding | Concrete Simplification Recommendation |
|---|---|---|---|---|
| 1 | `src/wire/config.rs:17-28` | Dead code | `pub enum WireConfigValueRef<'a>` is defined and exported, but grep across the entire workspace (`crates/`) confirms **zero references** outside its own recursive definition. | Remove `WireConfigValueRef<'a>` (or gate/document if reserved for a zero-copy serialization path that does not yet exist). |
| 2 | `src/wire/config.rs:90, 116` | Soundness / trait hazard | `impl<V: PartialEq> Eq for ConfigFieldSchema<V>` (line 90) and `impl<V: PartialEq> Eq for ConfigSchema<V>` (line 116) weaken `Eq`'s bound to `V: PartialEq`. When `V = WireConfigValue` contains `WireConfigValue::Float(f64::NAN)`, `schema == schema` is `false`, violating Rust's `Eq` reflexivity contract. | Tighten both impls to `V: Eq` (or wrap floats in an ordered/total wrapper if `Eq` is genuinely required on schemas). |
| 3 | `src/runtime/store/policy.rs:2-7` | Redundant wrappers | `is_blocked_ip_for_wasi_policy` and `is_blocked_hostname_for_wasi_policy` are 1-line pass-through functions forwarding verbatim to `cordis_http::is_blocked_ip_for_policy` and `cordis_http::is_blocked_hostname_for_policy`. | Import `cordis_http::{is_blocked_ip_for_policy, is_blocked_hostname_for_policy}` directly at the call sites and delete the two thin wrappers. |
| 4 | `src/runtime/loader/component.rs:92-102` | Over-engineered workaround | `clamp_inject` allocates a throwaway `cordis_core::Context::new()` and mounts a dummy fiber solely to probe which services in a manifest's `Inject` are required vs optional. | Add a lightweight `Inject::iter()` / `Inject::required_and_optional()` introspection method in `cordis-core` and replace the throwaway `Context` allocation with direct set intersection. |
| 5 | `src/runtime/handle/mod.rs:672` | Unreachable dead code | Inside the invocation `match outcome`, arm `Some(Ok(Ok(()))) => return Ok(())` on line 672 is unreachable because `if let Some(Ok(Ok(()))) = outcome` already returned early on lines 646–655. | Collapse the pre-check and `match outcome` into a single `match` expression so the success path is handled once with no dead arm. |
| 6 | `src/runtime/wasi_http/outbound.rs:112-201` | Code duplication | `extract_outgoing_headers_direct` and `extract_outgoing_headers_raw` duplicate ~80 lines of identical `traceparent`/`tracestate` detection, `Owned`/`Shared` storage matching, `HostHeapReservation` transfer, and header validation differing only in the output sink (`HeaderPatch` vs `Vec<(String, Vec<u8>)>`). | Extract a single generic helper `extract_outgoing_headers_with<F>(headers, reservation, push_hdr)` parameterized by the sink closure. |
| 7 | `src/runtime/wasi_http/body.rs:323-343` | Redundant double-match | `BoundedWasiOutputStream::write` matches `match &mut g.transport` (line 323) and then immediately re-matches `if let BodyChannelTransport::Buffered(buf) = &mut g.transport` (line 328) and `if let BodyChannelTransport::Streaming(queue) = &mut g.transport` (line 334) to work around borrow splitting on `g.reservation`. | Destructure `&mut *g` (`let BodyChannelInner { transport, reservation, .. } = &mut *g;`) once and bind `buf` / `queue` directly in the outer `match`. |
| 8 | `src/bridges/net/server/mod.rs:594, 611` | Unreachable dead code | Inside `request_body_read`, `super::StreamReadOutcome::Chunk(out) => Ok(out)` is matched on line 594, making `super::StreamReadOutcome::Chunk(_) => Ok(Vec::new())` inside the `terminal => match terminal` block on line 611 unreachable. | Use `unreachable!("Chunk handled above")` or flatten the nested `match` into a single match with a shared `close_inbound_state(...)` helper on terminal arms. |
| 9 | `src/bridges/ssr/mod.rs:417-422` | Redundant identity wrappers | `SsrBridge::to_ssr_head_element` is literally `el.clone()` (since `SsrHeadElement` is already a type alias for `cordis_ssr::HeadElement`), and `SsrBridge::render_head_elements` is a 1-line forwarding wrapper to `cordis_ssr::render_head_elements`. | Deprecate/remove `to_ssr_head_element` and let callers use `cordis_ssr::render_head_elements` directly (or keep only if part of a stable external facade). |
| 10 | `src/bridges/fs/mod.rs:208-230` vs `411-436` | Code duplication | `WasmFsScope::new_confined_async` (lines 208–230) and `WasmFsScope::sub_scope_async` (lines 411–436) duplicate the exact `fs.lstat` symlink check + `fs.realpath` + `parent_boundary` `url_within` confinement sequence (~25 lines each). | Have `sub_scope_async` delegate directly to `Self::new_confined_async(self.fs.clone(), resolved_under_canon, parent_boundary)` (parameterizing the error label if distinct messages are desired). |
