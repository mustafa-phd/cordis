# Cordis Rust Workspace — Master Reference Index & Consolidated Bloat Audit

> Master reference index for `mustafa-phd/cordis` covering all **13 Rust workspace crates**, root workspace manifests (`Cargo.toml`, `rustfmt.toml`, `rust-toolchain.toml`), `scripts/`, all **96** reference documents under `ref/`, and the consolidated **Part 3** audit of exaggerated, over-engineered, duplicated, and redundant code across `crates/*` and `scripts/`.

- **Rust Toolchain & Edition**: Rust `1.100.1` (`rust-toolchain.toml`), Edition `2024`, Cargo `resolver = "3"`, targets `wasm32-unknown-unknown` and `wasm32-wasip2`, components `rustfmt` and `clippy`.
- **Safety Posture**: `[workspace.lints.rust]` enforces `unsafe_code = "forbid"` and `unreachable_pub = "warn"` across 12 of 13 workspace crates; `cordis-package-sdk` sets `unsafe_code = "deny"` locally solely to allow `#[allow(unsafe_code)]` on `wit_bindgen::generate!` expansions for `wasm32` targets.
- **Formatting**: `rustfmt.toml` enforces Edition `2024`, LF newlines, `tab_spaces = 2`, `max_width = 200`, `fn_params_layout = "Compressed"`, and `use_small_heuristics = "Max"`.

---

## Part 1 — Workspace Directory Hierarchy & Crate Map

### 1.1 Top-Level Repository Layout

```text
mustafa-phd/cordis/
├── Cargo.toml                 # Workspace root (resolver = "3", members = ["crates/*"], 41 pinned [workspace.dependencies], dev/release profiles, lints)
├── Cargo.lock                 # Locked dependency graph for the 13 workspace crates
├── rust-toolchain.toml        # Pinned Rust 1.100.1, rustfmt, clippy, wasm32-unknown-unknown, wasm32-wasip2
├── rustfmt.toml               # Workspace-wide rustfmt rules (Edition 2024, 2-space indent, 200-col width, LF)
├── crates/                    # Active Rust workspace (13 member crates; all production Rust implementation lives here)
│   ├── cordis-core/           # Core runtime: Context, RootHandle, 7-state Fiber FSM, 64-shard ServiceRegistry, 32-shard EventBus
│   ├── cordis-spec/           # Untyped ConfigValue/ConfigObject, declarative SchemaType (Draft 2020-12), arena-compiled evaluator
│   ├── cordis-integrity/      # Shared no_std primitives, BLAKE3, ML-DSA-65/ML-KEM-768 PQC, TrustStore, Merkle ledger, C2SP tiles, attestations, cap-std confinement
│   ├── cordis-timer/          # Fiber-scoped TimerService (std:timer), 5/6/7-field CronSchedule, ExclusionCalendar, TZif/POSIX CronTimeZone, sharded 4-ary heap scheduler
│   ├── cordis-logger/         # Structured LoggerService (std:logger), PrefixMap filtering, lock-free LogSampler, Pretty/JSON/Postcard formats, W3C trace, async/file sinks
│   ├── cordis-fs/             # URL-addressed virtual Fs service, MemoryFs & LocalFs (cap-std/rustix confinement), GlobMatcher, FsPolicy, global WatchHub/inotify
│   ├── cordis-http/           # Async ntex HTTP/1.1 & HTTP/2 client (std:http), SSRF/DNS pinning, PQ rustls TLS/mTLS, HTTP/CONNECT/SOCKS proxies, UDS, codecs, trailers, SSE
│   ├── cordis-server/         # Native ntex HTTP server (std:server), radix router, Axum-style extractors, signed cookies, SSE, TLS/mTLS, UDS, built-in middleware
│   ├── cordis-ssr/            # no_std-capable HTML5 SSR renderer, SWAR escaping/sanitization, HTML5 scanner, head hoisting, CSP3 nonces, OOO/in-order streaming, islands, PPR
│   ├── cordis-template/       # Declarative .cordis/.astro compiler, postcard IR/VM, contextual XSS/CSP defenses, BLAKE3 TemplateCache, 64-shard ResolvedCache, HMR watcher
│   ├── cordis-package-wasm/   # Wasmtime Component Model host runtime (cordis:plugin@1.0.0), shared no_std wire layer, ML-DSA-65 verification, WASI P2/HTTP/Cloud, WAL KV, host bridges
│   ├── cordis-package-sdk/    # no_std + alloc guest SDK for wasm32-wasip2 plugins (CordisPlugin, postcard RPC clients, wasi_http, wasi_cloud)
│   └── cordis-cli/            # Unified `cordis` binary & orchestration library (CLI parser, env/YAML/config, Include, NativeRuntime, Supervisor IPC, HMR, builder/dev, signing/trust, scaffold)
├── scripts/
│   └── rust-test-no-sleep.mjs # Zero-dep Node.js guardrail forbidding wall-clock sleep() in crates/*/tests/**/*.rs outside start_paused = true
├── ref/                       # Line-by-line codebase reference documentation & bloat audit (this index + 96 docs)
├── tests/                     # Shared Rust integration test helpers (common_async.rs, common_bench.rs, common_cfg_val.rs, common_temp_dir.rs, common_wat.rs)
├── examples/                  # Standalone example workspaces (rust-server, wasm-plugin, wasmtime-plugin, polyglot plugins, wit/, scripts/)
├── docs/                      # User-facing guide and reference documentation
├── packages/                  # [READ-ONLY] Original TypeScript/Yarn Cordis reference workspace (17 packages: core, spec, timer, logger, fs, http, server, cli, hmr, etc.)
└── rusts/                     # [READ-ONLY] External Rust architecture notes, specifications (2608.25512.pdf), HTML notes, and prior reference implementations
```

### 1.2 Workspace Crates & Manifests Summary Table

| Crate / Area | Role | Default Features | Key Public Surfaces | Top-Level Reference |
| --- | --- | --- | --- | --- |
| **Root Manifests & `scripts/`** | Cargo workspace config, formatting, toolchain pin, and CI/pre-commit test guardrail | — | `Cargo.toml` (41 workspace deps, lints, profiles), `rustfmt.toml`, `rust-toolchain.toml`, `scripts/rust-test-no-sleep.mjs` | [`./workspace-and-scripts.md`](./workspace-and-scripts.md) |
| **`cordis-core`** | Foundational DI, lifecycle fiber, and event-bus runtime | `[]` | `Context`, `RootHandle`, `Component`, `Plugin`, `Inject`, `RealmId`, `Fiber`, `Disposable`, `Service`, `CallableService`, `Scoped<T>`, `EventKey`, `EventBus`, `AbortController`, `FastMap`, `LruCache`, `ContainerSnapshot` | [`./cordis-core.md`](./cordis-core.md) |
| **`cordis-spec`** | Configuration value model and Draft 2020-12 declarative schema compiler/validator | `["std"]` | `ConfigValue`, `ConfigObject`, `PathSegment`, `SchemaType`, `SchemaKind`, `CompiledSchema`, `SchemaError`, `ObjectBuilder`, `ArrayBuilder`, `TupleBuilder`, `StringFormat`, `cmp_i64_f64`, `deep_equal` | [`./cordis-spec.md`](./cordis-spec.md) |
| **`cordis-integrity`** | Shared `no_std` primitives, PQC cryptography, transparency ledger, tiles, attestations, and OS confinement | `["std", "hash"]` | `IntegrityError`, `FxHashMap`, `InlineMap`, `HeapTable`, `PostcardCodec`, `Blake3Hash`, `MerkleFrontier`, `MlDsa65*`, `MlKem768*`, `SignedEnvelope`, `TrustStore`, `IntegrityLedger`, `LedgerCheckpoint`, `TlogWitness`, `MerkleTileStore`, `DsseEnvelope`, `InTotoStatement`, `SlsaProvenanceV1`, `CapDir`, `PosixRoot` | [`./cordis-integrity.md`](./cordis-integrity.md) |
| **`cordis-timer`** | Fiber-scoped timer, cron, exclusion calendar, timezone, and sharded Tokio scheduler (`std:timer`) | `[]` (optional `cron-tz`) | `TimerService`, `TimerHandle`, `ScheduledHandle`, `TimerSchedule`, `JobOptions`, `MisfirePolicy`, `OverlapPolicy`, `FailurePolicy`, `CronSchedule`, `ExclusionCalendar`, `CronTimeZone`, `DstPolicy` | [`./cordis-timer.md`](./cordis-timer.md) |
| **`cordis-logger`** | Structured logging service (`std:logger`), filtering, rate-limiting, W3C tracing, and sinks | `[]` (optional `json`) | `LoggerService`, `Logger`, `LogLevelFilter`, `LoggerLevel`, `LogSampler`, `SamplingPolicy`, `Message`, `Bindings`, `LogValue`, `OutputFormat`, `ConsoleExporter`, `WriterExporter`, `FileExporter`, `Span`, `SpanContext`, `TraceState`, `Instrument` | [`./cordis-logger.md`](./cordis-logger.md) |
| **`cordis-fs`** | URL-addressed virtual filesystem with policy confinement, `MemoryFs`, `LocalFs`, and OS watchers | `["local", "memory"]` | `Fs`, `FsProvider`, `FileHandle`, `MemoryFs`, `LocalFs`, `FsPolicy`, `FsIntercept`, `FsPermissionSet`, `GlobMatcher`, `Watcher`, `WatchOptions`, `FileRef`, `OpenedFile`, `TempDir`, `TempFile`, `safe_open::*`, `write_file_atomic_nofollow` | [`./cordis-fs.md`](./cordis-fs.md) |
| **`cordis-http`** | Async `ntex` HTTP/1.1 & HTTP/2 client service (`std:http`) with SSRF, PQ TLS, proxies, codecs, trailers, and SSE | `["tls", "compression"]` | `Http`, `HttpConfig`, `RequestConfig`, `RequestBuilder`, `HttpResponse`, `RequestBody`, `ResponseBody`, `HttpHeaders`, `HeaderPatch`, `HttpError`, `ProxyConfig`, `RetryConfig`, `SseStream`, `Form`, `HttpTransport`, `NtexHttpTransport`, `SsrfDnsCache`, `HttpTlsConfig`, `config_schema()` | [`./cordis-http.md`](./cordis-http.md) |
| **`cordis-server`** | Native `ntex` HTTP server (`std:server`) with radix routing, extractors, signed cookies, SSE, TLS, UDS, and middleware | `["forwarded", "static-files", "cors", "acl", "rate-limit", "tls", "compression"]` | `Server`, `ServerConfig`, `RouteGroup`, `Request`, `Response`, `IntoResponse`, `FromRequest`, `Handler`, `HttpError`, `ServerError`, `NamedFile`, `Sse`, `SignedCookieJar`, `middleware::{acl,cors,forwarded,rate_limit,static_files,tracing}`, `config_schema()` | [`./cordis-server.md`](./cordis-server.md) |
| **`cordis-ssr`** | Escaped-by-default streaming HTML5 SSR renderer with Suspense, head hoisting, CSP3 nonces, islands, and PPR | `["runtime", "json"]` | `Html`, `Element`, `IntoHtml`, `TemplateValue`, `HeadElement`, `FragmentRequest`, `FragmentResponse`, `RenderOptions`, `ResponseMeta`, `NoncePolicy`, `RenderHead`, `PageInfo`, `Html5Scanner`, `CleanHtmlValidator`, `render_to_string_with_options`, `prepare_stream_with_options`, `prerender_to_postponed`, `resume_postponed_stream` | [`./cordis-ssr.md`](./cordis-ssr.md) |
| **`cordis-template`** | Declarative `.cordis`/`.astro` template compiler, postcard VM, BLAKE3 cache, service (`std:template`), and HMR watcher | `[]` (optional `server`) | `TemplateService`, `TemplateConfig`, `TemplateCompiler`, `CompiledTemplate`, `ExecProgram`, `TemplateCache`, `TemplateWatcher`, `TemplateSlotResolver`, `RenderContext`, `TemplateStream`, `mount_template_route`, `mount_template_stream_route`, `config_schema()` | [`./cordis-template.md`](./cordis-template.md) |
| **`cordis-package-wasm`** | Wasmtime Component Model host runtime (`cordis:plugin@1.0.0`), shared `no_std` wire layer, WAL KV store, WASI P2/HTTP/Cloud, and host bridges | `["host", "wasi-http", "wasi-cloud"]` | `WasmPluginLoader`, `WasmPluginHandle`, `WasmPluginManifest`, `WasmResourceLimits`, `WasmWasiPolicy`, `WasmHttpPolicy`, `WasmKvStore`, `WasmVariablesStore`, `wire::*`, `bridges::{core_services,kv,fs,net,timer,ssr,table}`, `CANONICAL_*_WIT` | [`./cordis-package-wasm.md`](./cordis-package-wasm.md) |
| **`cordis-package-sdk`** | `no_std` + `alloc` guest SDK for writing sandboxed `wasm32-wasip2` Cordis plugins | `["runtime", "std"]` | `CordisPlugin`, `plugin!`, `export_plugin!`, `ServiceRouter`, `decode_wire_config`, `rpc::{fs,http,timer,logger,env,variables,kv,server,ssr}`, `wasi_http::{HttpHandler,StreamingHttpHandler,Request,Response,ResponseWriter}`, `wasi_cloud::{kv,config,logging,tracing}` | [`./cordis-package-sdk.md`](./cordis-package-sdk.md) |
| **`cordis-cli`** | Native `cordis` CLI binary and orchestration library tying together all Cordis services, supervisor IPC, dev/HMR, builder, signing, and trust | `["runtime", "builder", "full-services", "json"]` | `run_cli`, `parse_args`, `NativeRuntime`, `WorkerConfig`, `Include`, `Supervisor`, `WasmHmr`, `run_dev`, `run_build`, `commands::*`, `signing::*`, `trust::*`, `scaffold::*`, `completions::*`, `env::*`, `yaml::*`, `json_schema::*` | [`./cordis-cli.md`](./cordis-cli.md) |

---

## Part 2 — Workspace Dependency Graph & Cross-Crate Communication

### 2.1 Exact Inter-Crate Dependency Graph (Verified from `crates/*/Cargo.toml`)

Three foundational crates have **zero** internal workspace dependencies: **`cordis-core`**, **`cordis-spec`**, and **`cordis-integrity`**.

```text
Layer 0 (Zero internal workspace deps):
  cordis-core        cordis-spec        cordis-integrity

Layer 1 (Depends only on Layer 0):
  cordis-ssr     ──► cordis-integrity (hash)
  cordis-timer   ──► cordis-integrity; [not(wasm32)] cordis-core
  cordis-fs      ──► cordis-core, cordis-integrity (+ fs-confinement under `local`)
  cordis-http    ──► cordis-core, cordis-integrity (default), cordis-spec

Layer 2 (Depends on Layer 0–1):
  cordis-logger  ──► cordis-core, cordis-integrity; [not(wasm32)] cordis-fs (local)
  cordis-server  ──► cordis-core, cordis-http (df=false), cordis-integrity (hash; [unix] std),
                     cordis-spec, [opt:ssr] cordis-ssr, [not(wasm32), opt:static-files] cordis-fs

Layer 3 (Depends on Layer 0–2):
  cordis-template ──► cordis-core, cordis-integrity (ledger), cordis-spec, cordis-ssr,
                      [not(wasm32)] cordis-fs, [not(wasm32), opt:server] cordis-server (ssr)

Layer 4 (WASM Host & Guest SDK):
  cordis-package-wasm ──► cordis-integrity (+ pqc, ledger under `host`),
                          [opt:host] cordis-core, cordis-spec,
                          [opt:ssr] cordis-ssr (+ runtime under `bridge-ssr`),
                          [not(wasm32), opt] cordis-fs (safe-open/local), cordis-http (host),
                                             cordis-server (bridge-server), cordis-timer (bridge-timer),
                                             cordis-template (bridge-template)
                          (dev [not(wasm32)]: cordis-fs [memory], cordis-package-sdk [ssr], cordis-template [server])
  cordis-package-sdk  ──► cordis-integrity (df=false), cordis-package-wasm (df=false; + std/ssr)

Layer 5 (Top-Level CLI & Orchestrator):
  cordis-cli ──► cordis-integrity (std; + pqc, ledger under `runtime`),
                 [not(wasm32), opt:runtime] cordis-core, cordis-fs (local), cordis-logger,
                                            cordis-spec, cordis-package-wasm (host, wasi-cloud, bridges),
                 [not(wasm32), opt:server/hmr] cordis-server,
                 [not(wasm32), opt:http] cordis-http,
                 [not(wasm32), opt:timer] cordis-timer,
                 [not(wasm32), opt:ssr] cordis-ssr,
                 [not(wasm32), opt:template] cordis-template
                 (dev: cordis-fs [memory]; [not(wasm32)] cordis-package-sdk)
```

| Crate | Always-On Internal Deps | Optional / Feature-Gated Internal Deps | Target-Gated (`not(wasm32)` / `unix`) Internal Deps | Internal Dev-Deps |
| --- | --- | --- | --- | --- |
| `cordis-core` | — | — | — | — |
| `cordis-spec` | — | — | — | — |
| `cordis-integrity` | — | — | — | — |
| `cordis-ssr` | `cordis-integrity` (`hash`) | — | — | — |
| `cordis-timer` | `cordis-integrity` (`df=false`) | — | `[not(wasm32)]` `cordis-core` | — |
| `cordis-fs` | `cordis-core`, `cordis-integrity` (`df=false`; `fs-confinement` via `local`) | — | — | — |
| `cordis-http` | `cordis-core`, `cordis-integrity`, `cordis-spec` | — | — | — |
| `cordis-logger` | `cordis-core`, `cordis-integrity` (`df=false`) | — | `[not(wasm32)]` `cordis-fs` (`local`) | — |
| `cordis-server` | `cordis-core`, `cordis-http` (`df=false`), `cordis-integrity` (`hash`), `cordis-spec` | `cordis-ssr` (`ssr`) | `[not(wasm32)]` `cordis-fs` (opt: `static-files`); `[unix]` `cordis-integrity` (`std`) | — |
| `cordis-template` | `cordis-core`, `cordis-integrity` (`ledger`), `cordis-spec`, `cordis-ssr` | — | `[not(wasm32)]` `cordis-fs`, `cordis-server` (opt: `server`) | — |
| `cordis-package-wasm` | `cordis-integrity` (`df=false`; `pqc,ledger` via `host`) | `cordis-core` (`host`), `cordis-spec` (`host`), `cordis-ssr` (`ssr`/`bridge-ssr`) | `[not(wasm32)]` opt: `cordis-fs` (`safe-open`), `cordis-http` (`host`), `cordis-server` (`bridge-server`), `cordis-timer` (`bridge-timer`), `cordis-template` (`bridge-template`) | `[not(wasm32)]` `cordis-fs` (`memory`), `cordis-package-sdk` (`ssr`), `cordis-template` (`server`) |
| `cordis-package-sdk` | `cordis-integrity` (`df=false`), `cordis-package-wasm` (`df=false`) | — | — | — |
| `cordis-cli` | `cordis-integrity` (`std`; `pqc,ledger` via `runtime`) | — | `[not(wasm32)]` opt: `cordis-core`, `cordis-fs`, `cordis-logger`, `cordis-spec`, `cordis-package-wasm` (`runtime`); `cordis-server` (`server`/`hmr`); `cordis-http` (`http`); `cordis-timer` (`timer`); `cordis-ssr` (`ssr`); `cordis-template` (`template`) | `cordis-fs` (`memory`); `[not(wasm32)]` `cordis-package-sdk` |

### 2.2 Runtime Cross-Crate Communication Channels

1. **Core Runtime Backbone (`cordis-core` — Service Registry, EventBus & Fiber FSM):**
   - Every runtime service (`TimerService`, `LoggerService`, `Fs`, `Http`, `Server`, `TemplateService`, `RenderHead`, `WasmRpcService`) implements `cordis_core::Service` and registers into the 64-shard wait-free `ServiceRegistry` (with TLS lease caches, aliases, decorators, and `Scoped<T>` interception).
   - Components mount onto a 7-state `Fiber` (`Pending → Loading → Active → Updating/Unloading → Disposed/Failed`) with `Inject` readiness gating and automatic `Disposable` teardown cascades (cancelling timers, unmounting routes, closing watchers, and dropping WASM instances on dispose/restart/replace).
   - Cross-service coordination flows through the 32-shard `EventBus` via typed `EventKey`s (`SyncMode`, `AsyncMode`, `BailMode`, `AsyncCascadeMode`), including `http/fetch` cascades (`cordis-http`), `server/{request,route-check,route-request,error}` (`cordis-server`), `timer/*` lifecycle events (`cordis-timer`), and global `ErrorEvent` interception (`cordis-logger`).

2. **Configuration & Schema Validation (`cordis-spec`):**
   - `cordis-http`, `cordis-server`, `cordis-template`, and `cordis-package-wasm` expose declarative `SchemaType` definitions (`config_schema()`, `decl_wasm_manifest_schema()`) compiled lazily into an arena `CompiledSchema`.
   - `cordis-cli` parses `.env` + YAML into `ConfigValue`/`ConfigObject`, validates plugin/service configs against these schemas, exports Draft 2020-12 JSON Schema (`json_schema.rs`), and passes `ConfigValue`s across the WASM host boundary (`WireConfigValue` is wire-compatible with `ConfigValue`). `cordis-template` also reuses `cordis_spec::cmp_i64_f64` for exact numeric comparisons in template expressions.

3. **Shared Integrity, Crypto & Confinement Primitives (`cordis-integrity`):**
   - Every sibling crate consumes `cordis-integrity` with minimal features: bounded `postcard` codec/depth guards (`cordis-logger`, `cordis-package-wasm`, `cordis-package-sdk`, `cordis-server`, `cordis-template`), BLAKE3 hashing and Merkle/WAL ledgers (`cordis-ssr`, `cordis-template`, `cordis-package-wasm`, `cordis-server`), RFC 9110 HTTP & IANA SSRF classifiers (`cordis-http`, `cordis-server`, `cordis-ssr`), `cap-std`/`rustix` symlink-safe confinement (`cordis-fs`, `cordis-cli`), and ML-DSA-65/ML-KEM-768 + TUF `TrustStore` verification (`cordis-package-wasm`, `cordis-cli`).

4. **Binary `postcard` RPC & WASI Bridges (`cordis-package-wasm` ↔ `cordis-package-sdk`):**
   - `cordis-package-sdk` depends on `cordis-package-wasm` (`default-features = false`) so host and guest share identical `no_std` wire DTOs and `abi` limits (`DEFAULT_MAX_WIRE_PAYLOAD_BYTES = 1 MiB`, `DEFAULT_MAX_WIRE_DEPTH = 128`).
   - **Byte-bus (`cordis:plugin@1.0.0`)**: Guest exports `apply`, `on-event`, `on-call`, `dispose`; host imports `log`, `subscribe`, `emit`, `provide`, `call`. Guest `rpc::*` clients encode bounded `postcard` frames into host `bridges/*` (`cordis.{core,logger,variables,kv,fs,http,server,timer,ssr,template,table}`), which enforce per-plugin capability allowlists, SSRF DNS pinning, `WasmFsScope` confinement, and `HostHeapBudget` before delegating to sibling crates or `WasmKvStore` (WAL-backed).
   - **WASI Preview 2 & Cloud**: `cordis-package-wasm` exposes fuel/host-call-metered WASI P2 (`wasi_meter.rs`), native WASI HTTP `0.2.0` (`wasi_http/*` with local plugin-to-plugin dispatch and `traceparent` injection), and WASI Cloud (`keyvalue`, `config`, `logging`, `otel`), matched by `cordis-package-sdk`'s `wasi_http` and `wasi_cloud` wrappers.

5. **`ntex` HTTP / SSR / Template Pipeline (`cordis-server`, `cordis-ssr`, `cordis-template`, `cordis-http`):**
   - `cordis-server` runs an `ntex::web::HttpServer` with thread-local `PayloadSlab` (eager 2-chunk poll before lazy channel promotion), compressed radix routing, and `DispatchSnapshot` TLS caching, sharing `HttpHeaders`, `CompressionEncoding`, PQ `rustls` TLS config, and streaming codecs from `cordis-http`.
   - `cordis-template` compiles `.cordis`/`.astro` sources using `cordis-ssr`'s HTML5 scanners (`ForeignNsTracker`, `CleanHtmlValidator`) into postcard-verifiable `ExecProgram` bytecode, caches artifacts in a BLAKE3-indexed `TemplateCache` + 64-shard `ResolvedCache`, evaluates into `cordis-ssr::Html` / `TemplateStream` with Suspense & `RenderHead`, and mounts HTTP/streaming routes onto `cordis-server` via `mount_template_route` / `mount_template_stream_route`.
   - `cordis-server` (`feature = "ssr"`) adapts `cordis-ssr::PreparedStream` into `IntoResponse`, applying `ResponseMeta` status, cookies, CSP3 nonces, and RFC 8288 `Link` headers.

6. **Core Runtime Services & CLI Orchestration (`cordis-fs`, `cordis-http`, `cordis-timer`, `cordis-logger`, `cordis-cli`):**
   - `cordis-fs` provides URL-addressed `MemoryFs`/`LocalFs` mounts with `FsPolicy` confinement and a global Linux `inotify` / `notify` `WatchHub` consumed by `cordis-server` (`static_files`), `cordis-template` (`TemplateWatcher`), `cordis-logger` (`FileExporter` safe-open rotation), `cordis-package-wasm` (`cordis.fs` bridge & sidecar I/O), and `cordis-cli` (dev/HMR watchers & signing/trust atomic writes).
   - `cordis-cli` (`cordis` binary) parses CLI args (`src/cli/`), loads `.env` + YAML configs (`src/env/`, `src/yaml/`, `src/config/`), reconciles declarative `Include` trees (`src/include/`), boots `NativeRuntime` registering built-in `@cordisjs/{server,http,timer,logger,fs,ssr,template}` services and WASM plugins (`src/runtime/`, `src/wasm_host/`), manages worker supervision over length-prefixed postcard Unix-socket IPC (`src/ipc.rs`), and drives `dev`/`build`/`WasmHmr` (`src/builder/`, `src/dev/`, `src/hmr/`), ML-DSA-65 signing/trust (`src/signing.rs`, `src/trust.rs`), diagnostics (`src/commands/`), and offline scaffolding (`src/scaffold.rs`).

---

## Part 3 — Complete Verified `ref/` File Index

All **96** reference documents under `ref/` (**14** top-level `ref/*.md` + **82** submodule `ref/*/*.md`, excluding this `README.md`) are indexed below with verified relative links (**100% coverage**, **0 unindexed files**, **0 broken links**).

### Root Workspace Manifests & `scripts/` (1 file)

- [`./workspace-and-scripts.md`](./workspace-and-scripts.md) — Root `Cargo.toml` (workspace metadata, lints, profiles, 41 dependency pins), `rustfmt.toml`, `rust-toolchain.toml`, and `scripts/rust-test-no-sleep.mjs`.

### `cordis-core` (8 files)

- [`./cordis-core.md`](./cordis-core.md) — Crate overview, 50-file hierarchy, architecture diagram, workspace consumers, `Cargo.toml`, `README.md`, `src/lib.rs`, and consolidated Part 3 audit.
- [`./cordis-core/utils.md`](./cordis-core/utils.md) — `src/utils/{mod,abort,chain,collections,error,lru}.rs`: macros (`impl_service!`, `event_key!`), `CachePadded`, `FastMap`/`SingleOrMap`, `ChainStore`, `LruCache`, `AbortController`/`AbortSignal`, `CoreError`.
- [`./cordis-core/core-runtime.md`](./cordis-core/core-runtime.md) — `src/{context,component,reflect,inspect}.rs`: `Context`, `RootHandle`, `Component`, `Plugin`, `Inject`, `RealmId`, `ContainerSnapshot` introspection.
- [`./cordis-core/fiber.md`](./cordis-core/fiber.md) — `src/fiber/{mod,state,disposable,lifecycle,driver}.rs`: 7-state `Fiber` FSM, `Disposable` tree, mount/update/restart/replace/dispose driver.
- [`./cordis-core/service.md`](./cordis-core/service.md) — `src/service/{mod,bucket,alias,decorator,init,multi,registry,resolve}.rs`: 64-shard `ServiceRegistry`, wait-free TLS resolution, lazy/async/scoped factories, aliases, decorators, multi-bindings.
- [`./cordis-core/events-core.md`](./cordis-core/events-core.md) — `src/events/{mod,types,wildcard,store,bus,trace}.rs`: `EventKey`, `EventOptions`, segment wildcard trie, 32-shard `EventStore`, `EventBus`, tracing and observers.
- [`./cordis-core/events-dispatch.md`](./cordis-core/events-dispatch.md) — `src/events/{sync_dispatch,async_dispatch,bail,cascade,context_api}.rs`: fast slices, sync/async/mut/bail/collect/cascade dispatchers, `Context` event API.
- [`./cordis-core/tests-and-benches.md`](./cordis-core/tests-and-benches.md) — `benches/wait_free_service_lookup.rs` and all 12 files under `tests/suite/`.

### `cordis-spec` (5 files)

- [`./cordis-spec.md`](./cordis-spec.md) — Crate overview, module tree, workspace usages, `Cargo.toml`, `README.md`, `src/lib.rs`, `src/format.rs` (256-byte LUT + SWAR RFC format scanners), and Part 3 audit.
- [`./cordis-spec/value.md`](./cordis-spec/value.md) — `src/value/{mod,object}.rs`: `ConfigValue`, `ConfigObject` (COW + `SlotTable`), `PathSegment`, `cmp_i64_f64`, `deep_equal_budgeted`, `SerdeGuard`.
- [`./cordis-spec/schema.md`](./cordis-spec/schema.md) — `src/schema/{mod,builders}.rs`: `SchemaType` (`OnceLock<Box<CompiledSchema>>`), `SchemaKind`, `Field`, `StringFormat`, fluent builders.
- [`./cordis-spec/eval.md`](./cordis-spec/eval.md) — `src/eval/{mod,compile,validate}.rs`: `CompiledSchema` arena layout, Tarjan SCC kind masks, default pre-eval, fast/slow object and union validators.
- [`./cordis-spec/tests.md`](./cordis-spec/tests.md) — `tests/perf_bench.rs` and `tests/suite/{main,value,schema}.rs`.

### `cordis-integrity` (8 files)

- [`./cordis-integrity.md`](./cordis-integrity.md) — Crate overview, feature graph, cross-crate consumer map, `src/lib.rs`, `src/error.rs` (`IntegrityError`, `ErrorSlot`, bounded Serde seeds), and consolidated Part 3 audit.
- [`./cordis-integrity/primitives.md`](./cordis-integrity/primitives.md) — `src/{ascii,fxhash,inline_map,wire,config_de,http,ssrf,fs_confinement,posix,unix_socket,symmetric_key}.rs`: SWAR ASCII, `FxHash`, `InlineMap`/`HeapTable`, wire envelopes, config deserializer, HTTP/SSRF validators, `CapDir`/`PosixRoot`, Unix sockets, `SymmetricKeyRing`.
- [`./cordis-integrity/codec.md`](./cordis-integrity/codec.md) — `src/codec/{mod,depth,varint}.rs`: bounded postcard encode/decode, `StackOrVecBuf`, W3C `traceparent`, `DepthWrap`, canonical LEB128 varints, `WireCursor`.
- [`./cordis-integrity/crypto-and-ledger.md`](./cordis-integrity/crypto-and-ledger.md) — `src/{hash,merkle,pqc,mldsa65_verify,checkpoint,witness,ledger}.rs`: BLAKE3, RFC 9162 Merkle proofs, ML-DSA-65/ML-KEM-768, pure-Rust FIPS 204 verifier, C2SP checkpoints/witnesses, `IntegrityLedger`.
- [`./cordis-integrity/trust-store.md`](./cordis-integrity/trust-store.md) — `src/trust_store/{mod,serde_wire,update}.rs`: `KeyRoles`, `TrustStore`, permanent revocations, canonical wire codec, monotonic signed rotation.
- [`./cordis-integrity/attestation.md`](./cordis-integrity/attestation.md) — `src/attestation/{mod,dsse,in_toto,slsa,value,vsa}.rs`: DSSE envelopes, in-toto v1 statements, SLSA Provenance v1.0 & VSA v1 policies, lossless `AttestationValue`.
- [`./cordis-integrity/tile.md`](./cordis-integrity/tile.md) — `src/tile/{mod,ledger_store,memory,reader}.rs` and `src/tile/posix/{mod,commit,recover,wal}.rs`: C2SP `tlog-tiles` storage, HTTP reader, atomic multi-tile commit, WAL crash recovery.
- [`./cordis-integrity/tests-and-benches.md`](./cordis-integrity/tests-and-benches.md) — `benches/{merkle_and_wal_perf,mldsa65_verify,trust_store_lookup}.rs` and `tests/suite/*` (14 files).

### `cordis-timer` (7 files)

- [`./cordis-timer.md`](./cordis-timer.md) — Crate overview, module hierarchy, internal/workspace communication, `Cargo.toml`, `README.md`, `src/lib.rs`, and consolidated Part 3 audit.
- [`./cordis-timer/tz.md`](./cordis-timer/tz.md) — `src/tz/{mod,tzif}.rs`: `CronTimeZone`, POSIX TZ parser, 66-zone fallback table, `DstSegmentCache`, RFC 8536 TZif v2/v3 parser, symlink-confined zoneinfo loader.
- [`./cordis-timer/calendar.md`](./cordis-timer/calendar.md) — `src/calendar/{mod,eval}.rs`: `ExclusionCalendar` builders, bounded serde, O(log N) skip-jump evaluation, DST fall-back clamping.
- [`./cordis-timer/cron.md`](./cordis-timer/cron.md) — `src/cron/{mod,parse,next}.rs`: 5/6/7-field `CronSchedule`, presets, `L`/`W`/`#`, O(1) uniform-period fast paths, DST gap/fold resolution.
- [`./cordis-timer/service.md`](./cordis-timer/service.md) — `src/service/{mod,types,handle}.rs`: `TimerService` (`std:timer`), scheduling/group/standby/drain/debounce/throttle APIs, policies, events, `TimerHandle`/`ScheduledHandle`.
- [`./cordis-timer/scheduler.md`](./cordis-timer/scheduler.md) — `src/service/scheduler/{mod,driver,task}.rs`, `shard/{mod,ops}.rs`, `exec/{mod,repeat}.rs`: TLS runtime registry, sharded 4-ary min-heap driver, cooperative cancellation, grace reclaimer, backoff/misfire execution.
- [`./cordis-timer/tests.md`](./cordis-timer/tests.md) — `tests/reclaimer_fallback.rs`, `tests/perf_bench.rs`, and `tests/suite/*` (16 files).

### `cordis-logger` (7 files)

- [`./cordis-logger.md`](./cordis-logger.md) — Crate overview, module tree, target/feature gating, `Cargo.toml`, `src/lib.rs`, `src/level.rs` (`PrefixMap`, `LogLevelFilter`), `src/sampler.rs` (lock-free 2-way `LogSampler`), and Part 3 audit.
- [`./cordis-logger/format.md`](./cordis-logger/format.md) — `src/format/{mod,json,pretty}.rs`: `OutputFormat`, `TimestampFormat`, `EncodeScratch`, RFC 8259 `SafeJsonFormatter`, ANSI-escaped pretty formatter.
- [`./cordis-logger/message.md`](./cordis-logger/message.md) — `src/message/{mod,decode}.rs`: 32-byte `LogValue`, 3-layer zero-copy `Bindings`, `Message`/`MessageWire`, budget-enforced decoding.
- [`./cordis-logger/service.md`](./cordis-logger/service.md) — `src/service/{mod,logger,dispatch}.rs`: `LoggerService` (`std:logger`), `AtomicU64` dispatch gate, `ArcSwap<DispatchSnapshot>`, TLS `SeqBatch`, `RingBuffer`, `#[track_caller]` `Logger`.
- [`./cordis-logger/sink.md`](./cordis-logger/sink.md) — `src/sink/{mod,file,native}.rs`: `Exporter` trait, `ConsoleExporter`, `WriterExporter`, sharded `SharedQueue` background worker, symlink-safe rotating `FileExporter`.
- [`./cordis-logger/trace.md`](./cordis-logger/trace.md) — `src/trace/{mod,context,fields,lifecycle,tracestate}.rs`: W3C `SpanContext`/`TraceState`, split TLS span state, `SpanFieldNode`, `SpanLifecycle`, `Instrumented<F>`.
- [`./cordis-logger/tests.md`](./cordis-logger/tests.md) — `tests/perf_bench.rs` and `tests/suite/*` (11 integration test modules).

### `cordis-fs` (8 files)

- [`./cordis-fs.md`](./cordis-fs.md) — Crate overview, 48-file inventory, confinement & watcher dataflow, cross-crate consumer map, and consolidated Part 3 audit.
- [`./cordis-fs/core.md`](./cordis-fs/core.md) — `src/{lib,error,entry,path,glob,filter,intercept,provider,watcher}.rs`: error taxonomy, entry/option types, URL/path normalization, DoS-bounded `GlobMatcher`, `FsPolicy`, `FsProvider`/`FileHandle` traits, `Watcher`.
- [`./cordis-fs/service.md`](./cordis-fs/service.md) — `src/service/{mod,io,copy,file_ref,temp,walk,watch}.rs`: `Fs` mount routing, I/O/batch ops, tree copy, `FileRef`/`OpenedFile`, RAII `TempDir`/`TempFile`, walker, watcher rerouting.
- [`./cordis-fs/memory.md`](./cordis-fs/memory.md) — `src/memory/{mod,handle,ops,provider,watch}.rs`: `MemoryFs` CoW inode store, quotas, `MemFileHandle`, `MemWatchHub`.
- [`./cordis-fs/local-confinement.md`](./cordis-fs/local-confinement.md) — `src/local/{mod,atomic,io_util,provider}.rs` and `src/local/confinement/{mod,nofollow,target,watch_cache}.rs`: `LocalFs`, atomic nofollow writes, `RootCache` (ArcSwap + 256-LRU), `ConfinedTarget`, `RootInvalidationHub`.
- [`./cordis-fs/local-ops.md`](./cordis-fs/local-ops.md) — `src/local/ops/{mod,handle,mut_ops,walk}.rs`: sync/batch reads, `LocalFileHandle` (`preadv`/`pwritev`, async `flock`), mutations, `RawDir` bounded-FD native walker.
- [`./cordis-fs/local-watcher.md`](./cordis-fs/local-watcher.md) — `src/local/watcher/{mod,hub,os_watch}.rs`: event classification, `CanonDirCache`, global `WatchHub`, Linux raw `rustix::fs::inotify` backend and `notify` fallback.
- [`./cordis-fs/tests-and-benches.md`](./cordis-fs/tests-and-benches.md) — `benches/fs_perf.rs`, `tests/perf_bench.rs`, and `tests/suite/*` (8 files).

### `cordis-http` (8 files)

- [`./cordis-http.md`](./cordis-http.md) — Crate overview, 43-file tree, end-to-end request lifecycle, workspace consumers, `Cargo.toml`, `src/lib.rs` (`config_schema()`), and consolidated Part 3 audit.
- [`./cordis-http/primitives.md`](./cordis-http/primitives.md) — `src/{addr,error,url,headers,settings}.rs`: zero-alloc IP/port parsing, 18-variant `HttpErrorCode`, URL resolution/redaction, `HttpHeaders`/`HeaderPatch`/`HeaderReplay`, `HttpConfig`/`RequestConfig`.
- [`./cordis-http/body-multipart-sse.md`](./cordis-http/body-multipart-sse.md) — `src/body/{mod,request,response}.rs`, `src/multipart.rs`, `src/sse.rs`: `RequestBody`/`ResponseBody`/`HttpResponse`, `bytes`↔`ntex` zero-copy, multipart streaming, WHATWG SSE parser.
- [`./cordis-http/client-retry-proxy.md`](./cordis-http/client-retry-proxy.md) — `src/{client,retry,proxy}.rs`: `Http` service (`std:http`), `HttpFetchEvent` cascade, redirects, sharded `RetryBudgetMap`, proxy URL/CIDR/`HostPatternSet` resolution.
- [`./cordis-http/security.md`](./cordis-http/security.md) — `src/security/{mod,ssrf,dns,tls}.rs`: SSRF policy checks, singleflight `SsrfDnsCache`, `HttpTlsConfig`, PQ `rustls` provider, multi-tier TLS cache.
- [`./cordis-http/codec.md`](./cordis-http/codec.md) — `src/codec/{mod,compress,decoders}.rs`: pooled gzip/deflate/brotli/zstd codecs, multi-layer streaming decompression, bomb/ratio budgets, `spawn_blocking` offload.
- [`./cordis-http/transport.md`](./cordis-http/transport.md) — `src/transport/{mod,h1_wire,proxy_wire}.rs`, `trailer_wire/{mod,framing}.rs`, `native/{mod,connect,errors,fetch,pool}.rs`: `HttpTransport`, H1 framing, proxy/SOCKS connectors, H1/H2 trailer wire filter, `ntex` worker pool, Happy Eyeballs, UDS, h2c.
- [`./cordis-http/tests.md`](./cordis-http/tests.md) — `tests/perf_bench.rs` and `tests/suite/*` (9 files).

### `cordis-server` (9 files)

- [`./cordis-server.md`](./cordis-server.md) — Crate overview, 52-file tree, end-to-end ingress/dispatch/egress flow, cross-crate consumers, and consolidated Part 3 audit.
- [`./cordis-server/root-and-protocol.md`](./cordis-server/root-and-protocol.md) — `Cargo.toml`, `README.md`, `src/{lib,error,events,extract,protocol,tls,wasm}.rs`: crate root, `HttpError`/`ServerError`, `EventKey`s, Axum-style extractors & `Handler<T>`, portable protocol DTOs, `rustls` server TLS.
- [`./cordis-server/http.md`](./cordis-server/http.md) — `src/http/{mod,accept,compression,cookie,sse}.rs`: header/Vary/HTTP-date helpers, RFC 9110 content negotiation, response compression, BLAKE3 signed cookies, SSE.
- [`./cordis-server/middleware.md`](./cordis-server/middleware.md) — `src/middleware/{mod,acl,cors,forwarded,rate_limit,static_files,tracing}.rs`: host ACL, CORS, `Forwarded`/`X-Forwarded-*`, 16-shard rate limiter, static file server, logfmt access logger.
- [`./cordis-server/request.md`](./cordis-server/request.md) — `src/request/{mod,body,params}.rs`: 2-word `Request` handle, `RequestBody` limit/decompression, inline `MatchedParams` and `ParamsDeserializer`.
- [`./cordis-server/response.md`](./cordis-server/response.md) — `src/response/{mod,body,file,into}.rs`: `Response`, `FinalizedBody`, `NamedFile`/Range/ETag/TOCTOU file responder, `IntoResponse` types.
- [`./cordis-server/server-core-ntex.md`](./cordis-server/server-core-ntex.md) — `src/server/{mod,state,group,unix_socket,ntex}.rs`: `Server` service, `DispatchSnapshot` TLS cache, `RouteGroup`, UDS binding, `ntex` adapter & `PayloadSlab`.
- [`./cordis-server/server-dispatch-router.md`](./cordis-server/server-dispatch-router.md) — `src/server/dispatch/{mod,error,timeout}.rs` and `src/server/router/{mod,radix}.rs`: dispatch pipeline, scoped `on_error` & RFC 9457 `ProblemDetails`, `RequestDeadline`, compressed radix router.
- [`./cordis-server/tests.md`](./cordis-server/tests.md) — `tests/perf_bench.rs` and `tests/suite/*` (13 files).

### `cordis-ssr` (8 files)

- [`./cordis-ssr.md`](./cordis-ssr.md) — Crate overview, 34-file tree, internal pipeline, cross-crate consumer map, and consolidated Part 3 audit.
- [`./cordis-ssr/core.md`](./cordis-ssr/core.md) — `Cargo.toml`, `README.md`, `src/{lib,error,html,value,fragment}.rs`: `no_std`/runtime feature split, `SsrError`, `Html` AST & `Element` builder, `TemplateValue`, postcard `Fragment*` DTOs.
- [`./cordis-ssr/escape-and-sanitize.md`](./cordis-ssr/escape-and-sanitize.md) — `src/{escape,sanitize,http}.rs`: SWAR/16-byte SIMD HTML/JS/JSON/URL escaping, tag/attr/URL/srcset/CSS/fragment-ID sanitizers, RFC 8288 `Link` & bot UA detection.
- [`./cordis-ssr/head-and-response.md`](./cordis-ssr/head-and-response.md) — `src/{head,response}.rs`: `HeadCollector`, `RootAttrCollector`, `LinkHeaderSet`, `RenderHead`, `ResponseMeta`, `RenderOptions`, CSP3 `NoncePolicy`, `AbortSignal`.
- [`./cordis-ssr/scan.md`](./cordis-ssr/scan.md) — `src/scan/{mod,entities,ns}.rs` and `src/scan/html5/{mod,attr,clean,template}.rs`: HTML5 tokenizer state machine, entity decoder, SVG/MathML namespace stack, `CleanHtmlValidator`, `TemplateScanner`.
- [`./cordis-ssr/stream.md`](./cordis-ssr/stream.md) — `src/stream/{mod,engine,blocking,in_order,splice}.rs` and `src/{defer,island,swap}_runtime.js`: `StreamEngine`, blocking frontier, FIFO in-order streaming, head/nonce splicing, embedded client JS runtimes.
- [`./cordis-ssr/stream-walk-and-ppr.md`](./cordis-ssr/stream-walk-and-ppr.md) — `src/stream/walk/{mod,emit,modes}.rs` and `src/stream/ppr/{mod,state}.rs`: iterative `rec_walk` across all 5 `WalkMode`s, PPR prerender/resume & BLAKE3-signed `PostponedState`.
- [`./cordis-ssr/tests.md`](./cordis-ssr/tests.md) — `tests/perf_bench.rs` and `tests/ssr_tests/{main,escape_and_sanitize,render_and_streaming}.rs`.

### `cordis-template` (8 files)

- [`./cordis-template.md`](./cordis-template.md) — Crate overview, 31-file tree, 5-stage compile→eval→serve pipeline, cross-crate communication map, and consolidated Part 3 audit.
- [`./cordis-template/service-and-root.md`](./cordis-template/service-and-root.md) — `Cargo.toml`, `README.md`, `src/lib.rs`, `src/service.rs`: `TemplateService` (`std:template`), `TemplateConfig`/`config_schema`, `PermitPool`, RCU host/slot registries.
- [`./cordis-template/compiler-and-expr.md`](./cordis-template/compiler-and-expr.md) — `src/{error,expr}.rs` and `src/compiler/{mod,attrs,tags}.rs`: `VmErrorKind`/`VmLimits`, frontmatter & Pratt expression parser, single-pass HTML/template compiler, `NoncePlan`, component/slot tag parser.
- [`./cordis-template/ir.md`](./cordis-template/ir.md) — `src/ir/{mod,build,validate}.rs`: `CompiledTemplate`, `ExecProgram`/`ExecOp`/`ExprInstr`, `ExecBuilder` lowering, post-deserialization CFG fuel & `CleanHtmlValidator` wire verifier.
- [`./cordis-template/eval.md`](./cordis-template/eval.md) — `src/eval/{mod,html}.rs`, `eval/expr/{host,mod,val}.rs`, `eval/ops/{mod,leaf,component}.rs`: `VmBudget`, `FastVal` stack VM, host functions, contextual HTML/CSS/URL escaping, component & slot evaluation.
- [`./cordis-template/render-and-server.md`](./cordis-template/render-and-server.md) — `src/{render,server}.rs`: `RenderContext`, `TemplateSlotResolver`, `TemplateStream`, flat-pending fast paths, `cordis-server` route mounting.
- [`./cordis-template/cache-and-watcher.md`](./cordis-template/cache-and-watcher.md) — `src/cache/{path,evict,resolved,mod}.rs` and `src/watcher.rs`: lexical path normalization, CLOCK eviction, `WaitingDeps`, 64-shard `ResolvedCache`, `TemplateCache`, `IntegrityLedger` sync, `TemplateWatcher`.
- [`./cordis-template/tests.md`](./cordis-template/tests.md) — `tests/suite/{main,declarative_engine,cache_and_ssr,perf_bench}.rs`.

### `cordis-package-wasm` (7 files)

- [`./cordis-package-wasm.md`](./cordis-package-wasm.md) — Crate overview, 98-file inventory, host↔guest architecture diagram, feature matrix, workspace interconnections, and consolidated Part 3 audit.
- [`./cordis-package-wasm/abi-limits-manifest.md`](./cordis-package-wasm/abi-limits-manifest.md) — `Cargo.toml`, `README.md`, `src/{lib,abi,error,limits,wasm_policy}.rs`, `src/manifest/*`, `wit/**`: WIT contracts (`cordis:plugin@1.0.0`, WASI HTTP/Cloud), limits, manifest/schema/ML-DSA-65 signature & WASI policy clamping.
- [`./cordis-package-wasm/wire-and-stores.md`](./cordis-package-wasm/wire-and-stores.md) — `src/wire/**` and `src/stores/**`: `no_std` bounded postcard wire codec, HTTP/server/FS/service wire DTOs, `WasmVariablesStore`, durable `KvWal` and `WasmKvStore`.
- [`./cordis-package-wasm/runtime-core.md`](./cordis-package-wasm/runtime-core.md) — `src/runtime/{mod,engine,rpc,wire,trace,stream_core}.rs` and `src/runtime/{loader,store,handle}/*`: `SharedEpochTicker`, Wasmtime engine/compile LRU/instance pool, `WasmPluginLoader`, `WasmStoreState` + `HostHeapBudget`, `WasmPluginHandle`, `StreamRegistry`.
- [`./cordis-package-wasm/runtime-capabilities-and-wasi.md`](./cordis-package-wasm/runtime-capabilities-and-wasi.md) — `src/runtime/{capability/*,http_policy.rs,wasi_meter.rs,wasi_http/*,wasi_cloud.rs}`: capability enforcement, SSRF outbound DNS pinning, metered WASI P2, full WASI HTTP `0.2.0` & WASI Cloud host bindings.
- [`./cordis-package-wasm/bridges.md`](./cordis-package-wasm/bridges.md) — `src/bridges/**`: all built-in host RPC bridges (`core_services`, `kv`, `table`, `timer`, `fs`, `net/{http,server}`, `ssr`/`template`).
- [`./cordis-package-wasm/tests.md`](./cordis-package-wasm/tests.md) — `tests/e2e_guest/*`, `tests/suite.rs`, `tests/suite/*` (12 files), and `tests/perf_bench.rs`.

### `cordis-package-sdk` (5 files)

- [`./cordis-package-sdk.md`](./cordis-package-sdk.md) — Crate overview, file hierarchy, host↔guest communication channels, workspace consumers, design rationales, and Part 3 audit.
- [`./cordis-package-sdk/core-and-config.md`](./cordis-package-sdk/core-and-config.md) — `Cargo.toml`, `README.md`, `src/{lib,host,plugin,runtime,config}.rs`: `wit-bindgen` bindings, `CordisPlugin` & `plugin!` macros, `RuntimeState` (`HeapTable`), zero-copy `FlatArena`/`SmallBuf` config deserializer.
- [`./cordis-package-sdk/rpc.md`](./cordis-package-sdk/rpc.md) — `src/rpc/{mod,kv,logger,http}.rs`: `rpc_fns!`/`callback_wrappers!` macros and typed guest RPC clients for `fs`, `timer`, `env`, `variables`, `server`, `ssr`, `kv`, `logger`, and `http`.
- [`./cordis-package-sdk/wasi.md`](./cordis-package-sdk/wasi.md) — `src/wasi_http/{mod,error,transport}.rs` and `src/wasi_cloud.rs`: WASI HTTP `0.2.0` handler/streaming/fan-in wrappers, sanitized `HttpError`, WASI Cloud KV/config/logging/OTel tracing.
- [`./cordis-package-sdk/tests.md`](./cordis-package-sdk/tests.md) — `tests/perf_bench.rs` and `tests/suite/{main,wire_and_config,runtime_and_rpc,wasi_wrappers}.rs`.

### `cordis-cli` (7 files)

- [`./cordis-cli.md`](./cordis-cli.md) — Crate overview, file tree, cross-module/cross-crate communication map, `Cargo.toml`, `README.md`, `src/lib.rs`, `src/main.rs`, and crate-root Part 3 audit.
- [`./cordis-cli/cli-and-completions.md`](./cordis-cli/cli-and-completions.md) — `src/cli/{mod,parse}.rs`, `src/cli/rt/{mod,helpers}.rs`, `src/completions.rs`: 22-command `CMD_SPECS` table, zero-dep CLI parser, Levenshtein suggestions, help renderer, Bash/Zsh/Fish/PowerShell completions.
- [`./cordis-cli/env-yaml-config.md`](./cordis-cli/env-yaml-config.md) — `src/env/{mod,dotenv,runtime}.rs`, `src/yaml/{mod,dump,patch}.rs`, `src/config/{mod,interp}.rs`, `src/json_schema.rs`: `.env` cascade & `LiveEnv`, `saphyr-parser` YAML parser/dumper/patcher, layered config & `${VAR}` interpolation, Draft 2020-12 JSON Schema export.
- [`./cordis-cli/include-runtime-ipc.md`](./cordis-cli/include-runtime-ipc.md) — `src/include/{mod,loader,spawn}.rs`, `src/runtime/{mod,boot,services}.rs`, `src/ipc.rs`: declarative `Include` reconciler, `NativeRuntime` & built-in `@cordisjs/*` services, `WatchDebouncer`, Unix-socket `Supervisor` IPC.
- [`./cordis-cli/wasm-signing-trust.md`](./cordis-cli/wasm-signing-trust.md) — `src/wasm_host/{mod,manifest,policy}.rs`, `src/signing.rs`, `src/trust.rs`: WASM host bridges, manifest/sidecar confinement, ML-DSA-65 signing, Argon2id+XChaCha20-Poly1305 encrypted keys, TUF trust store.
- [`./cordis-cli/builder-dev-hmr.md`](./cordis-cli/builder-dev-hmr.md) — `src/builder/{mod,exec,validate}.rs`, `src/dev/{mod,watch}.rs`, `src/hmr/{mod,reload,server,watch}.rs`, `assets/hmr_client.js`: plugin builder & Cargo security gate, `cordis dev` loop, `WasmHmr` SSE/postcard server, template HMR & browser client.
- [`./cordis-cli/commands-scaffold-tests.md`](./cordis-cli/commands-scaffold-tests.md) — `src/commands/{mod,doctor,format,wit_schema}.rs`, `src/scaffold.rs`, `templates/**` (29 files across 4 templates), and `tests/**` (13 files).

---

## Part 4 — Consolidated Part 3: Exaggerated, Over-Engineered & Redundant Code Audit

This section aggregates all concrete Part 3 audit findings from every crate's `ref/<crate>.md` (plus per-module `ref/cordis-cli/*.md`) and `ref/workspace-and-scripts.md`, preserving exact file paths, line ranges, issue summaries, and simplification recommendations so follow-up cleanup loops can prioritize and simplify `crates/*` immediately.

### Cross-Cutting / Highest-Impact Priorities

| Priority | Crate(s) | Location | Issue Summary | Simplification Recommendation |
| --- | --- | --- | --- | --- |
| **High** | `cordis-package-wasm` | `crates/cordis-package-wasm/src/wire/config.rs:90, 116` | `impl<V: PartialEq> Eq` on `ConfigFieldSchema<V>` and `ConfigSchema<V>` violates `Eq` reflexivity when `V` contains `Float(f64::NAN)`. | Tighten both impls to `V: Eq` (or use a total-ordered float wrapper). |
| **High** | `cordis-core` | `crates/cordis-core/src/context.rs:26–27`, `src/service/*.rs`, `src/events/{store,bus}.rs` | `PaddedLease<T>` duplicates `crate::utils::CachePadded<T>` (already imported in `context.rs:7`). | Delete `PaddedLease<T>` and use `CachePadded<T>` uniformly. |
| **High** | `cordis-http` | `crates/cordis-http/src/transport/h1_wire.rs:310–353, 415–440` & `src/transport/trailer_wire/mod.rs:196–244` | HTTP/1.1 chunked framing state machine is triplicated across two files with subtle edge-case divergence. | Extract a single reusable `parse_chunk_size_line` + chunk-body scanner helper in `h1_wire.rs`. |
| **High** | `cordis-http` | `crates/cordis-http/src/security/tls.rs:254–447` | Over-engineered 5-layer TLS cache (custom `DigestHasher`, 16-stripe padded counters, epoch snapshot + TLS cache, manual LRU, per-config `OnceLock`) for at most 64 cold-handshake entries. | Replace with a single `RwLock<LruCache<TlsCacheKey, Arc<RustlsClientConfig>>>` + 1 `AtomicU64` (~150 LOC removed). |
| **High** | `cordis-ssr` | `crates/cordis-ssr/src/sanitize.rs:92–149` vs `:172–191, 218–243` | CSS sanitization blocklist (functions, colon schemes, at-rules, `-moz-binding`) is duplicated across fast SWAR and slow escape-decoding paths, creating a security-sync hazard. | Factor blocklist predicates into one shared set of helpers invoked by both paths. |
| **High** | `cordis-cli` / `cordis-server` | `crates/cordis-cli/src/wasm_host/manifest.rs:90–167` vs `src/runtime/services.rs` | `cordis-server` middleware config schemas (`acl`, `cors`, `rate_limit`, `static_files`, `tracing`) are hand-reconstructed in `cordis-cli` twice, risking drift from `cordis-server`. | Expose a canonical `SchemaType` descriptor from `cordis-server` and consume it in `cordis-cli`. |
| **High** | `cordis-integrity` / `cordis-logger` | `crates/cordis-logger/src/{format,trace}/` vs `crates/cordis-integrity/src/{lib,codec}/` | `cordis-logger` already depends on `cordis-integrity` yet re-implements `civil_from_days`, `HEX_LOWER`/`encode_hex_stack`, and W3C `traceparent` parsing/formatting. | Delegate to `cordis_integrity::{civil_from_days, codec::*}` and remove duplicated implementations. |
| **High** | `cordis-package-wasm` / `cordis-core` | `crates/cordis-package-wasm/src/runtime/loader/component.rs:92–102` | `clamp_inject` allocates a throwaway `cordis_core::Context::new()` and mounts a dummy fiber just to inspect required vs optional services in `Inject`. | Add lightweight `Inject::iter()` / `required_and_optional()` introspection in `cordis-core` and replace the dummy `Context`. |
| **High** | `scripts/` | `scripts/rust-test-no-sleep.mjs:29, 64–66, 94–107` | CLI arg filter crashes with `EISDIR` on directories; raw-string regex slices 16 chars twice (failing >13 `#`); `'\''` char literal leaves closing quote unconsumed. | Recurse on directories via `fs.statSync`, scan `#` in a `while` loop, and skip `src[i + 2]` on escaped quotes. |

---

### Per-Crate Audit Rollup

#### 1. Root Workspace & `scripts/` ([`./workspace-and-scripts.md`](./workspace-and-scripts.md))
- `scripts/rust-test-no-sleep.mjs:29` — Missing `isFile()`/directory recursion guard on CLI args (`EISDIR` crash when passing a directory).
- `scripts/rust-test-no-sleep.mjs:64–66` — Redundant `src.slice(i, i + 16)` + double regex match and silent 13-`#` raw-string cap; replace with a zero-alloc `while` loop.
- `scripts/rust-test-no-sleep.mjs:94–107` — `src.indexOf(Q, i + 2)` mishandles escaped single quote `'\''` / `b'\''`; scan past `i + 2` when `src[i + 2] === Q`.
- `Cargo.toml:62–63` vs `crates/cordis-cli/Cargo.toml:61, 90` — Asymmetric `serde_json` feature declaration across `[dependencies]` and `[dev-dependencies]`; document intent inline for `--no-default-features` test parity.

#### 2. `cordis-core` ([`./cordis-core.md`](./cordis-core.md))
- **High**: `src/context.rs:26–27`, `src/service/*.rs`, `src/events/{store,bus}.rs` — Delete duplicate 64-byte wrapper `PaddedLease<T>`; use `utils::CachePadded<T>`.
- **High**: `tests/suite/bench_r2.rs:1–755` vs `benches/wait_free_service_lookup.rs:1–698` — Merge unique `bail`/`collect` microbenchmarks into `benches/` and remove duplicate `bench_r2.rs`.
- **Medium**: `src/events/cascade.rs:197–227` — 30-line hand-unrolled 3-layer cascade fast path duplicating `FastCascadeState`; benchmark or unify.
- **Medium**: `src/events/async_dispatch.rs:376–383, 397–404, 453–460, 492–499` — 4× duplicated `FuturesUnordered` drain loops; extract `drain_futs_until`.
- **Medium**: `src/fiber/driver.rs:145–151, 185–191, 235–248` — Triplicated `mount_attach` block; extract `FiberData::attach_mount`.
- **Medium**: `src/fiber/disposable.rs:375–386` vs `399–410`, `145–149` vs `166–170` — Duplicated Tokio spawn/`RuntimeTracker` bridge and owner-detach block; extract `spawn_tracked` & `detach_from_inner`.
- **Medium**: `src/service/registry.rs:321–347` & `src/service/resolve.rs:548–559, 600–611` — Duplicated 16-shard `OnceLock` lease init and bound-dep finalization; extract `get_or_init_lease` & `finalize_bound_dep`.
- **Medium**: `src/utils/mod.rs:94–126` & `src/utils/collections.rs:271–279, 323–331` — Duplicated `poll_async_unit`/`poll_async_box_err` and `SingleOrMap` promotion; factor `poll_async_with` & `promote_to_map`.
- **Medium**: `tests/suite/{core_insights,security,events,services,lifecycle}.rs` — Duplicated test doubles (`CountingObserver` 5×, `DropCounter` 2×, `noop_comp` 2×) and monolithic 9,963-line `events.rs`; extract `tests/suite/common.rs` and split `events.rs`.
- **Low**: `src/context.rs:262–265, 292`; `src/events/sync_dispatch.rs:641, 740` & `async_dispatch.rs:85–87`; `src/events/types.rs:58, 105–120, 666`; `src/events/store.rs:260–263, 294–297`; `src/service/{mod.rs:177–182, alias.rs:215–219, registry.rs:770}`; `src/component.rs:185–194`; `src/fiber/state.rs:529–542`; `src/utils/abort.rs:71–77, 87–96` — Small cleanups (batch isolate version bump, shared `unit_output`, reuse `HASH_GOLDEN_RATIO`, `Scoped::from_direct`, `Cow::Borrowed`, `std::mem::replace`, merge loops).

#### 3. `cordis-spec` ([`./cordis-spec.md`](./cordis-spec.md))
- `src/eval/validate.rs:335–385` — Hand-unrolled 2-field and 3-field tagged-union fast paths with inconsistent `consume_steps` accounting (2-field omits it); collapse into `eval_object_fast`.
- `src/format.rs:240–275` — `is_uri_after_scheme` duplicates `is_pct_chars` twice and `is_uri` re-implements `is_scheme`; delegate to `is_pct_chars` and `is_scheme`.
- `src/schema/mod.rs:49–59`, `src/schema/builders.rs:138–140`, `src/eval/{mod.rs:14,294, compile.rs:316, validate.rs:187}` — Redundant `integer: bool` on `SchemaKind::Number` alongside `SchemaKind::Integer`; compile into `CompiledNode::Integer` or deprecate on next wire revision.
- `src/eval/validate.rs:536–555` — Duplicated 5-line `Conditional` predicate evaluation block; factor into a local closure.
- `src/schema/builders.rs:179–181` vs `src/schema/mod.rs:127–130` — API asymmetry: `SchemaType::one_of` builds a string enum while `SchemaKind::OneOf` lacks a builder; add `SchemaType::one_of_schemas`.
- `tests/suite/schema.rs:1236–1362, 1649–1746, 1955–1981, 3363–3607` — Stale `COMPILED_CACHE` comments (now inline `OnceLock`) and duplicated `dependent_schemas` test coverage.

#### 4. `cordis-integrity` ([`./cordis-integrity.md`](./cordis-integrity.md))
- `src/attestation/mod.rs:66–140` vs `src/error.rs:204–242` & `src/trust_store/serde_wire.rs:60–78` — Re-implements `BoundedStrSeed` and `OptionSeed` locally; reuse `crate::error::BoundedStrSeed` and lift `OptionSeed` to `crate::error`.
- `src/attestation/slsa.rs:34–46` vs `src/ascii.rs:29–35` — `parse_ascii_digits_u32` duplicates `crate::ascii::parse_ascii_u64`.
- `src/attestation/slsa.rs:110–127` — Stringly-typed `label == "SLSA builder.version"` dispatch 3×; accept `&StrMapLimits` directly.
- `src/http.rs:72–74` — Trivial 1-line alias `is_valid_http_header_value` over `is_valid_http_field_value`; consolidate.
- `src/codec/mod.rs:251–254` — `with_encoded_postcard_bounded` always heap-allocates via `encode_postcard_bounded` instead of reusing `StackOrVecBuf` (`173–249`).
- `src/config_de.rs:248` — `key.map_or(err.clone(), ...)` eagerly clones `err` even when `key` is `Some`; replace with `match key`.
- `src/fs_confinement.rs:410` — Unconditional `opts.to_cap_options(false)` before `nofollow` branch, plus repeated `to_cap_options(true)` inside `open_leaf_nofollow_in_dir` loop.
- `src/ledger.rs:341–348` & `src/trust_store/mod.rs:624–626` — Identical duplicate methods `try_append` == `append` and `try_extend_from` == `extend_from`.
- `benches/merkle_and_wal_perf.rs:31–47` vs `benches/trust_store_lookup.rs:8–24` — Copy-pasted `bench_samples` harness.

#### 5. `cordis-timer` ([`./cordis-timer.md`](./cordis-timer.md))
- `src/tz/mod.rs:320, 332, 409` — 5-way UTC alias match duplicated across 3 functions; extract `is_utc_alias`.
- `src/tz/tzif.rs:251–288` — Hand-maintained raw OS/arch `UNIX_O_NOFOLLOW` / `UNIX_ELOOP` integers silently falling back to `0` on unlisted Unix targets; add compile-time warning or minimal Unix gating.
- `src/calendar/eval.rs:80–86, 99–106, 151–156, 171–178, 211–221, 231–238, 261–268, 275–278, 289–292, 304–307` — 10 repeated `#[cfg(feature = "cron-tz")]` blocks for `seg_cache`; define ZST `type SegCache = ();` when disabled.
- `src/cron/parse.rs:49–60` — 6 redundant match arms in `uniform_recip` computing the exact same expression as the wildcard arm.
- `src/cron/next.rs:192–220` — Duplicated 4-arm timezone dispatch between `next_utc_secs_after` and `next_utc_secs_after_cached`.
- `src/service/scheduler/exec/mod.rs:449` & `exec/repeat.rs:16–34, 230–246, 375, 500–518` — Cryptic triple-nested `Option<Option<Option<(Duration, u64)>>>`; replace with a 4-variant `RepeatDisposition` enum.
- `src/service/scheduler/exec/repeat.rs:370, 440, 464` — Redundant double `Instant::now()` calls on the same line; reuse `now`.
- `src/service/scheduler/mod.rs:699–727` — Duplicated 25-line lock-order idle-pruning loop in `try_prune_if_idle` vs `prune_if_idle`.
- `tests/suite/{regressions_and_tzif.rs:354,372,431, exclusion_calendar.rs:837–848,991–1001, timer.rs:2318,2362,2378,2441,3794,4166, lifecycle_events.rs:677}` — Duplicated `FakeWireTz` (3×), Hinnant civil-year math (2×), `clock_now_ms` probe (4×), and `DropFlag` (3×).

#### 6. `cordis-logger` ([`./cordis-logger.md`](./cordis-logger.md))
- `src/level.rs:108–110` vs `49–106` — `lookup_prefix_with_default` duplicates prefix walking with subtly different empty-key behavior from `PrefixMap`; reuse `rfind_colon_prefix` or store `PrefixMap` in `ExporterConfig`.
- `src/service/logger.rs:14–15, 95–106` — `Logger` stores both `Arc<BTreeMap<String, LogValue>>` and `Option<Arc<FlatBindings>>` (2× copies per `child()`); back `bindings()` from `FlatBindings`.
- `src/message/mod.rs:302, 477` — `span_names` stored inside `Bindings` forces manual `PartialEq` overrides; move `span_names` onto `Message`.
- `src/sink/native.rs:24–36` vs `src/service/mod.rs:164–181` — Duplicated TLS shard-index allocator; extract `crate::util::thread_shard_index`.
- `src/service/mod.rs:314–319` vs `src/trace/lifecycle.rs:100–105` — Duplicated RAII TLS boolean re-entrancy guard; unify as `BoolTlsGuard`.
- `src/format/mod.rs:63–73` — Unchecked dual const generics `<const N, const M>` in `encode_hex_stack` (also duplicates `cordis-integrity` hex helpers); add `const { assert!(M == 2 * N) }` or delegate.
- `src/format/pretty.rs:45, 59` — Unnecessary `usize` widening of `flags: u8` in `push_escaped_slow`.
- `tests/suite/{logger.rs, sampling.rs}` — 6,017-line monolithic `logger.rs` with duplicated test exporters, plus duplicated `tick_ms_zero_and_extreme_timestamps*` and `CountingExporter` in `sampling.rs`.

#### 7. `cordis-fs` ([`./cordis-fs.md`](./cordis-fs.md))
- `src/local/ops/walk.rs:284–303` vs `313–332` — Duplicated 20-line leaf-matcher filtering across `unix` and `not(unix)` branches; extract `should_keep_file`.
- `src/path.rs:164–170`, `src/service/mod.rs:69–74`, `src/local/io_util.rs:138` — Windows drive-pipe and percent-encode predicates duplicated across 3 files; expose `pub(crate)` helpers in `src/path.rs`.
- `src/local/watcher/os_watch.rs:43–51` vs `378–384` — Non-Linux callback duplicates `send_hub_ev`; remove `#[cfg(target_os = "linux")]` gate on `send_hub_ev`.
- `src/local/confinement/target.rs:193–203` vs `src/local/ops/mod.rs:345–355` — Duplicated `set_permissions` platform logic; extract helper in `local/io_util.rs`.
- `src/memory/handle.rs:113–116` — Redundant `check_access` in `write_vectored_impl` already checked in `write_slices_impl`/`mutate_node`.
- `src/local/watcher/mod.rs:214–219` vs `237–246` — Duplicated `remove_subtree` prefix-range boilerplate in `KnownDirs` and `CanonDirCache`; extract `remove_path_prefix`.
- `src/service/walk.rs:150–157`, `src/service/copy.rs:219`, `src/local/ops/walk.rs:293–299, 322–328` — 4× duplicated `rel_buf` concatenation; extract `join_rel_into`.
- `src/service/mod.rs:144, 168` & `src/service/io.rs:393, 408, 418` — 5× repeated `is_hierarchical(u) && u.path().ends_with('/')`; extract `has_dir_slash`.
- `src/local/confinement/nofollow.rs:96–127` — 7 near-identical `read_bounded_*` wrappers (`read_bounded_bytes_async` is test-only); consolidate.
- `src/service/mod.rs:48–49` — Busy-spin `retry_backoff` (`std::future::ready(())`) when `feature = "local"` is disabled.
- `src/intercept.rs:249, 311, 418`, `src/service/walk.rs:100, 104, 134`, `src/memory/ops.rs:101, 259–261`, `src/local/ops/mod.rs:307` — Pervasive `(side_effect(), ret).1` tuple-expression packing hurting security auditability.
- `benches/fs_perf.rs:358–737` & `tests/suite/{watch_boundary_races,watch_hub,async_io,local_and_security}.rs` — 5× manual watcher-ready helpers (use `Watcher::wait_ready()`), duplicated `count_inotify_watches`, `DropNotify` (5×), `poll_once_pending` (4×).

#### 8. `cordis-http` ([`./cordis-http.md`](./cordis-http.md))
- `src/settings.rs:284–296, 301, 315, 332–334` & `src/client.rs:254–257` — Dual-state fields (`redirect`, `block_private_ips`, `allow_loopback`, `https_only`) duplicated on `RequestConfig` and `RequestConfig.config`.
- `src/transport/h1_wire.rs:310–353, 415–440` & `src/transport/trailer_wire/mod.rs:196–244` — Triplicated HTTP/1.1 chunked framing state machine.
- `src/transport/trailer_wire/mod.rs:391–426` vs `591–696` — Duplicated H1 response-head processing between `H1ReadHooks::on_head` and `process_read_buf` fast path.
- `src/transport/native/mod.rs:336–340` vs `src/transport/native/fetch.rs:36–40` — Duplicated timeout+abort racing helpers (`race_caller` vs `run_with_timeout_and_abort`).
- `src/headers.rs:455–496` vs `497–559` — Duplicated `HeaderPatch::apply_to_unique` vs `apply_to`; unify around `apply_to_map`.
- `src/codec/mod.rs:59–91` — Duplicated `!eof` vs `eof` loops in `DecompressWork::run_batch`.
- `src/body/request.rs:13–38, 97–149, 187–224` & `src/transport/native/fetch.rs:175–248, 306–310` — Redundant `Bytes`/`NativeBytes` and `Stream`/`NativeStream` dual-variant boilerplate.
- `src/proxy.rs:144–228` & `src/url.rs:238–280` — 120+ lines of hand-rolled fast-path URL parsers duplicating `url::Url::parse`.
- `src/security/tls.rs:254–447` — Over-engineered 5-tier TLS cache for ≤64 entries.
- `src/transport/trailer_wire/mod.rs:42–73` — Hand-rolled SipHash-2-4 duplicating BLAKE3 / `RandomState` already in the dependency tree.
- `src/proxy.rs:91–125` — Redundant zeroization layers (`Zeroizing<String>` + `Zeroize` + `ZeroizeOnDrop` + inherent `zeroize()` + manual `Drop`).
- `src/lib.rs:141, 160`, `src/headers.rs:129, 144–146`, `src/settings.rs:215` — Redundant module/method aliases (`config`, `ssrf`, `has`, `get_first`, `delete`, `with_tls`, `with_proxy`).
- Unreachable/redundant paths: `src/codec/decoders.rs:526`, `src/transport/proxy_wire.rs:448`, `src/client.rs:409`, `src/transport/native/fetch.rs:145`, `src/transport/native/connect.rs:268–270`, `src/security/tls.rs:451–507` vs `src/settings.rs:395–407`, `src/headers.rs:574–601` vs `src/client.rs:274–345`, `tests/suite/trailers.rs:13–74` vs `common.rs:954–972`.

#### 9. `cordis-server` ([`./cordis-server.md`](./cordis-server.md))
- `src/error.rs:9–31` (vs `:89`) — `wasm32` `default_status_message` table omits `(422, "Unprocessable Entity")`.
- `src/protocol.rs:294–300` — Single-variant enums `RoutePatternDescriptor` and `RouteKind` forcing irrefutable destructuring everywhere.
- `src/protocol.rs:251–257` — Incomplete `From` impls on `RouteOptionValue` (only `From<&str>`, missing `bool`, `i64`, `String`).
- `src/http/mod.rs:22` — Redundant `trim_http_ows(p)` and literal `"Accept-Encoding" | "accept-encoding"` check right before `eq_ignore_ascii_case`.
- `src/http/mod.rs:37–63` — Two separate thread-local HTTP-date caches (`DATE_CACHE`, `DATE_HV_CACHE`) with duplicated year-9999 bounds.
- `src/middleware/rate_limit.rs:97, 151, 242` — Dead `max > 0` / `max == 0` branches in `Shard` unreachable after `check_at` early return.
- `src/middleware/cors.rs:130–131, 168–169` — Redundant `has_allowed_headers: bool` alongside `allowed_headers_val: Option<HeaderValue>`.
- `src/middleware/tracing.rs:226` — Direct `unwrap_or_else(PoisonError::into_inner)` instead of `cordis_core::lock::lock`.
- `src/response/file.rs:231–277` vs `src/server/ntex.rs:468–501` — Duplicated exact-length enforcement (`StaticNativeStream` wrapped inside `ExactLengthStream` runs accounting twice per chunk).
- `src/server/router/radix.rs:211–251` — Duplicated `InlineMatcher::match_seg` vs `matches_no_cap`; unify with `const CAPTURE: bool`.
- `src/server/router/radix.rs:424–605` — Structural triplication across `CompiledNode::{visit, visit_other_only, visit_lookup}` (~120 LOC).
- `src/server/router/radix.rs:12–65, 718–747` & `src/response/file.rs:195–223` — 3 separate hand-rolled inline-then-spill buffers (`CapBuf`, `url_for`, `SegBuf`); extract `InlineBuf<T, const N: usize>`.
- `src/server/dispatch/mod.rs:399–412, 526–539` — Duplicated `ChainPersistGuard` setup and disarm check.
- `src/response/mod.rs:469–475` — `RefCell` workaround to pass 4 closures to `cordis_ssr::apply_response_headers`; replace with `&mut impl SsrHeaderSink`.
- `tests/suite/{payload_slab,compression_and_streaming,routing_and_middleware}.rs` — Duplicated raw HTTP/TLS helpers and `TlsProbeErr` vs `TlsVersionProbeErr`.

#### 10. `cordis-ssr` ([`./cordis-ssr.md`](./cordis-ssr.md))
- `src/scan/mod.rs:579, 608–627` — Dead enum variant `AttrScanError::UnquotedQuote` (never constructed; also forces dead match arm in `cordis-template/src/compiler/attrs.rs:320`).
- `src/escape.rs:33–52, 83–104, 117–151, 441–462` — Duplicated HTML escapable-byte LUTs/predicates (`TEXT_ESC_LUT`/`ATTR_ESC_LUT`/`swar_html_mask` vs `EscapeSpec`), single-instantiation `find_dirty_simd_16`, and bespoke SWAR loop in `escape_script_json`.
- `src/sanitize.rs:92–149` vs `172–191, 218–243` — Duplicated CSS sanitization blocklist across fast SWAR and slow escape-decoding paths.
- `src/sanitize.rs:26–29, 481–504, 583–585, 591–593` — `classify_attr` duplicates `is_reserved_cordis_attr`, and `is_event_handler_attr`/`is_srcdoc_attr` bypass `classify_attr`.
- `src/stream/mod.rs:37, 144` vs `src/defer_runtime.js:3–8` & `src/swap_runtime.js:2–13, 142, 205` — Duplicated `currentScript` self-removal logic across Rust and embedded JS.
- `src/stream/mod.rs:360, 405` & `src/stream/ppr/mod.rs:447` — Redundant 1-tuple parameter `opts_cbs: (&RenderOptions,)` in `stream_from_engine`.
- `src/stream/ppr/state.rs:112–123` vs `205–224` — Duplicated static nonce counting loop in `PostponedState`; unify with `const REJECT_OVERLAP: bool`.
- `src/stream/ppr/mod.rs:317–351` — Duplicated `if let Some(n) = active_nonce` vs `else` loop in `split_prelude_with_spans`.
- `src/stream/engine.rs:346–352` vs `src/stream/mod.rs:230–240` — Duplicated `LinkHeaderSet` synthesis in `init_ooo_core`.
- `src/stream/walk/mod.rs:312–337` vs `src/stream/walk/emit.rs:168–173` — Repeated attribute-budget + `write_attr` pattern for style dedup attributes.

#### 11. `cordis-template` ([`./cordis-template.md`](./cordis-template.md))
- `src/watcher.rs:74–82` — Dead inner `#[cfg(target_arch = "wasm32")]` split inside a file already gated by `#[cfg(not(target_arch = "wasm32"))]` in `src/lib.rs:13–14`.
- `src/render.rs:32–34, 49–51` — Dead public API `TemplateSlotResolver::has_head_hooks` / `TemplateSlotResolverService::has_head_hooks` (zero callers; still implemented in `cordis-cli/src/runtime/mod.rs:360`).
- `src/ir/mod.rs:93` & `src/lib.rs:22` — Unused public type alias `pub type Expr = ExprNode;`.
- `src/compiler/attrs.rs:183` — Unreachable `AttrKind::Blocked` match arm (already returned early at lines `148–153`).
- `src/ir/build.rs:336–350, 376–392, 403–453` vs `src/ir/validate.rs:235–244, 263–303, 323–339, 351–360, 388–401` — Duplicated `CleanHtmlValidator` snapshot/feed/restore sequences between builder and wire validator; extract methods on `CleanHtmlValidator`.
- `src/eval/expr/mod.rs:278–295` — 6× repeated `.map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))` in `ExprInstr::Call`.
- `src/eval/ops/component.rs:213–226` — Copy-pasted inline prop evaluation loops for `<= 4` and `<= 8`; extract `eval_inline_props<const N: usize>`.
- `src/service.rs:626–630` — Redundant `Path::components()` check immediately following `check_confined_rel`.
- `tests/suite/{declarative_engine.rs:37–156, perf_bench.rs:364–367, cache_and_ssr.rs:2919–2922}` — White-box `Wire*` mirror structs and `fnv_shard` copies (intentional black-box test trade-off).

#### 12. `cordis-package-wasm` ([`./cordis-package-wasm.md`](./cordis-package-wasm.md))
- `src/wire/config.rs:17–28` — Dead exported enum `WireConfigValueRef<'a>` (zero workspace references).
- `src/wire/config.rs:90, 116` — Unsound `impl<V: PartialEq> Eq` on `ConfigFieldSchema<V>` and `ConfigSchema<V>` (breaks reflexivity on `f64::NAN`).
- `src/runtime/store/policy.rs:2–7` — 1-line pass-through wrappers `is_blocked_ip_for_wasi_policy` / `is_blocked_hostname_for_wasi_policy` over `cordis_http::*`.
- `src/runtime/loader/component.rs:92–102` — `clamp_inject` allocates a throwaway `Context::new()` + dummy fiber to inspect `Inject`.
- `src/runtime/handle/mod.rs:672` — Unreachable `Some(Ok(Ok(()))) => return Ok(())` arm (already handled at lines `646–655`).
- `src/runtime/wasi_http/outbound.rs:112–201` — ~80 lines duplicated between `extract_outgoing_headers_direct` and `extract_outgoing_headers_raw`; unify via generic sink closure.
- `src/runtime/wasi_http/body.rs:323–343` — Redundant double-match on `g.transport` in `BoundedWasiOutputStream::write`; destructure `&mut *g` once.
- `src/bridges/net/server/mod.rs:594, 611` — Unreachable `StreamReadOutcome::Chunk(_)` arm in `request_body_read`.
- `src/bridges/ssr/mod.rs:417–422` — Identity wrapper `SsrBridge::to_ssr_head_element` (`el.clone()`) and 1-line forwarder `render_head_elements`.
- `src/bridges/fs/mod.rs:208–230` vs `411–436` — ~25 lines duplicated between `WasmFsScope::new_confined_async` and `sub_scope_async`.

#### 13. `cordis-package-sdk` ([`./cordis-package-sdk.md`](./cordis-package-sdk.md))
- `README.md:18–19` — Stale/incomplete API surface (lists nonexistent `Router`/`StreamingRouter` under `wasi-http` and omits `wasi_cloud::tracing`).
- `src/config.rs:250–264` & `322–338` — Duplicated inline-vs-heap collection loop in `ArraySeed::visit_seq` and `ObjectSeed::visit_seq`; extract `SmallBuf::try_fill`.
- `src/wasi_http/transport.rs:232–234` — Redundant 1-line wrapper `map_error_code` forwarding to `map_wit_error_code`.
- `src/wasi_http/transport.rs:44–45, 433–441, 459–463` — Dead non-`wasm32` fields `stream_open`/`body_open`, `close_handles()`, and tautological `debug_assert!` in `IncomingBodyStream`.

#### 14. `cordis-cli` ([`./cordis-cli.md`](./cordis-cli.md) & `ref/cordis-cli/*.md`)
- **Crate root (`ref/cordis-cli.md`)**:
  - `src/lib.rs:81, 86, 95` — Duplicate constant aliases `CORDIS_PLUGIN_WIT_V1_0_0` (== `CANONICAL_CORDIS_PLUGIN_WIT`) and `DEFAULT_MAX_PENDING` (== `DEFAULT_WATCH_MAX_PENDING`).
  - `Cargo.toml:61, 90` — Duplicate `serde_json` dependency entry (add inline comment explaining `--no-default-features` test need).
  - `src/main.rs:24–42` — Ad-hoc line-scanning ANSI help colorizer `print_help_colored` tightly coupled to `src/cli/mod.rs` formatting; style structurally in `src/cli/mod.rs`.
- **CLI & Completions (`ref/cordis-cli/cli-and-completions.md`)**:
  - `src/cli/mod.rs:89–115` vs `357–380` — Hardcoded integer `cmd_index` table duplicating `CMD_SPECS` (drift hazard); scan 22-entry `CMD_SPECS` directly.
  - `src/completions.rs:253` & `src/cli/parse.rs:88–99` — Duplicated option-value-taking metadata; add `OptSpec::takes_value(&self)`.
- **Env, YAML & Config (`ref/cordis-cli/env-yaml-config.md`)**:
  - `src/yaml/mod.rs:91–95` — `WARM_OBJECT_HASH_SEED` `OnceLock` dummy 9-entry `ConfigObject` allocation on production YAML parses; move to benchmark setup or `ConfigObject`.
  - `src/config/mod.rs` — `extract_plugin_builds` and `lookup_config_key` duplicate config-tree recursion already generalized in `wasm_host/mod.rs::walk_config_objects`.
- **Include, Runtime & IPC (`ref/cordis-cli/include-runtime-ipc.md`)**:
  - `src/runtime/services.rs` vs `src/wasm_host/manifest.rs:90–167` — Duplicated `@cordisjs/server` middleware config schemas; derive from `cordis-server`.
  - `src/runtime/boot.rs` & `src/dev/mod.rs:386–401` — Repeated `blocking(build_runtime_trust_store)` boilerplate; extract `build_runtime_trust_store_async`.
- **WASM Host, Signing & Trust (`ref/cordis-cli/wasm-signing-trust.md`)**:
  - `src/trust.rs:391–393` — Inline passphrase resolution duplicating `signing::resolve_passphrase`; make `pub(crate)` and reuse.
  - `src/signing.rs:312–361, 825–831` — Duplicated v2 AEAD AAD assembly and `secret_key_source_label` formatting; extract `build_v2_aad` and return `(bytes, label)`.
- **Builder, Dev & HMR (`ref/cordis-cli/builder-dev-hmr.md`)**:
  - `src/hmr/server.rs:187–214` — 7-variant `SseEventBody<'a>` enum mirrors `ReloadEvent` verbatim (28 lines of boilerplate); serialize `ReloadEvent` directly with serde tagging/flattening.
  - `src/builder/mod.rs:167–184` & `src/builder/exec.rs:167–209` — Overlapping `prepare_builds_async` vs `prepare_filtered_builds_async`; unify into one function.
  - `src/dev/mod.rs:294–298, 346–349, 424–427, 460–464` — 4× repeated inline `#[cfg(feature = "template")]` arg gating on `collect_hmr_extra_dirs`; wrap in one `hmr_extra_dirs` helper.
- **Commands & Scaffold (`ref/cordis-cli/commands-scaffold-tests.md`)**:
  - `src/commands/format.rs:14–33, 62, 67, 69` — `format_dependency_graph` passes `escape_backslash = false` for Graphviz DOT, risking broken quotes on trailing `\`; pass `true`.
  - `src/scaffold.rs:282–298` — `normalize_target_path` duplicates lexical `.`/`..` normalization in `cordis-fs`.
  - `templates/*/gitignore.tmpl` & `templates/*/rust-toolchain.toml` — Byte-for-byte identical template boilerplate duplicated across 3–4 template directories.
