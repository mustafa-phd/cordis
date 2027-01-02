# Cordis Rust Workspace — Master Reference Index & Consolidated Bloat Audit

> Master reference index for `mustafa-phd/cordis` covering all **13 Rust workspace crates**, root workspace manifests (`Cargo.toml`, `rustfmt.toml`, `rust-toolchain.toml`), `scripts/`, all **94** reference documents under `ref/`, and the consolidated **Part 3** audit of exaggerated, over-engineered, duplicated, and redundant code across `crates/*` and `scripts/`.

- **Rust Toolchain & Edition**: Rust `1.100.1` (`rust-toolchain.toml`), Edition `2024`, Cargo `resolver = "3"`, targets `wasm32-unknown-unknown` and `wasm32-wasip2`, components `rustfmt` and `clippy`.
- **Safety Posture**: `[workspace.lints.rust]` enforces `unsafe_code = "forbid"` and `unreachable_pub = "warn"` across 12 of 13 workspace crates; `cordis-package-sdk` sets `unsafe_code = "deny"` locally solely to allow `#[allow(unsafe_code)]` on `wit_bindgen::generate!` expansions for `wasm32` targets.
- **Formatting**: `rustfmt.toml` enforces Edition `2024`, LF newlines, `tab_spaces = 2`, `max_width = 200`, `fn_params_layout = "Compressed"`, and `use_small_heuristics = "Max"`.

---

## Part 1 — Workspace Directory Hierarchy & Crate Map

### 1.1 Top-Level Repository Layout

```text
mustafa-phd/cordis/
├── Cargo.toml                 # Workspace root (resolver = "3", members = ["crates/*"], 45 pinned [workspace.dependencies], dev/release profiles, lints)
├── Cargo.lock                 # Locked dependency graph for the 13 workspace crates
├── rust-toolchain.toml        # Pinned Rust 1.100.1, rustfmt, clippy, wasm32-unknown-unknown, wasm32-wasip2
├── rustfmt.toml               # Workspace-wide rustfmt rules (Edition 2024, 2-space indent, 200-col width, LF)
├── crates/                    # Active Rust workspace (13 member crates; all production Rust implementation lives here)
│   ├── cordis-core/           # Core runtime: Context, RootHandle, 7-state Fiber FSM, 64-shard ServiceRegistry, 32-shard EventBus
│   ├── cordis-spec/           # Untyped ConfigValue/ConfigObject, declarative SchemaType (Draft 2020-12), arena-compiled evaluator
│   ├── cordis-integrity/      # Shared no_std primitives, BLAKE3, ML-DSA-65/ML-KEM-768 PQC, TrustStore, Merkle ledger, C2SP tiles, attestations, cap-std confinement
│   ├── cordis-timer/          # Fiber-scoped TimerService (std:timer), 5/6/7-field CronSchedule, sharded 4-ary heap scheduler, retry/backfill/live options
│   ├── cordis-logger/         # Structured LoggerService (std:logger), PrefixMap filtering, lock-free LogSampler, Pretty/JSON/Postcard formats, W3C trace, async/file sinks
│   ├── cordis-fs/             # URL-addressed virtual Fs service, MemoryFs & LocalFs (cap-std/rustix confinement), GlobMatcher, FsPolicy, global WatchHub/inotify
│   ├── cordis-http/           # Async ntex HTTP/1.1 & HTTP/2 client (std:http), SSRF/DNS pinning, PQ rustls TLS/mTLS, HTTP/CONNECT/SOCKS proxies, UDS, RFC 9111 cache, HttpTiming, 101 Upgrade, SSE
│   ├── cordis-server/         # Native ntex HTTP server (std:server), radix router, extractors, signed/private cookies, SSE, TLS/mTLS, UDS, CSRF/ETag/static-files middleware, Server Actions & Islands
│   ├── cordis-ssr/            # no_std-capable HTML5 SSR renderer, SWAR escaping/sanitization, HTML5 scanner, head hoisting, CSP3 nonces, OOO/in-order streaming, SuspenseList, Server Actions, Server Islands, PPR
│   ├── cordis-template/       # Declarative .cordis/.astro compiler, postcard IR/VM, FlatPlan incremental limits, contextual XSS/CSP defenses, BLAKE3 TemplateCache, 64-shard ResolvedCache, HMR watcher
│   ├── cordis-package-wasm/   # Wasmtime Component Model host runtime (cordis:plugin@1.0.0), shared no_std wire layer, ML-DSA-65 verification, WASI P2/HTTP/Cloud (KV/Config/Secrets/SQL/Messaging/Blobstore/OTLP), composition, host bridges
│   ├── cordis-package-sdk/    # no_std + alloc guest SDK for wasm32-wasip2 plugins (CordisPlugin, postcard RPC clients, wasi_http + router/extractors, wasi_cloud)
│   └── cordis-cli/            # Unified `cordis` binary & orchestration library (CLI parser, env/YAML/config, Include, NativeRuntime, Supervisor IPC, HMR, builder/dev, OCI, store, run-wasm, signing/trust, scaffold)
├── scripts/
│   └── rust-test-no-sleep.mjs # Zero-dep Node.js guardrail forbidding wall-clock sleep() in crates/*/tests/**/*.rs outside start_paused = true
├── ref/                       # Line-by-line codebase reference documentation & bloat audit (this index + 94 docs)
├── tests/                     # Shared Rust integration test helpers (common_async.rs, common_bench.rs, common_cfg_val.rs, common_temp_dir.rs, common_wat.rs)
├── examples/                  # Standalone example workspaces (rust-server, wasm-plugin, wasmtime-plugin, polyglot plugins, wit/, scripts/)
├── docs/                      # User-facing guide and reference documentation
├── packages/                  # [READ-ONLY] Original TypeScript/Yarn Cordis reference workspace (17 packages: core, spec, timer, logger, fs, http, server, cli, hmr, etc.)
└── rusts/                     # [READ-ONLY] External Rust architecture notes, specifications (2608.25512.pdf), HTML notes, and prior reference implementations
```

### 1.2 Workspace Crates & Manifests Summary Table

| Crate / Area                    | Role                                                                                                                                              | Default Features                                                                   | Key Public Surfaces                                                                                                                                                                                                                                                                                                                       | Top-Level Reference                                        |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| **Root Manifests & `scripts/`** | Cargo workspace config, formatting, toolchain pin, and CI/pre-commit test guardrail                                                               | —                                                                                  | `Cargo.toml` (45 workspace deps, lints, profiles), `rustfmt.toml`, `rust-toolchain.toml`, `scripts/rust-test-no-sleep.mjs`                                                                                                                                                                                                                | [`./workspace-and-scripts.md`](./workspace-and-scripts.md) |
| **`cordis-core`**               | Foundational DI, lifecycle fiber, and event-bus runtime                                                                                           | `[]`                                                                               | `Context`, `RootHandle`, `Component`, `Plugin`, `Inject`, `RealmId`, `Fiber`, `Disposable`, `Service`, `CallableService`, `Scoped<T>`, `EventKey`, `EventBus`, `AbortController`, `FastMap`, `LruCache`, `ContainerSnapshot`                                                                                                              | [`./cordis-core.md`](./cordis-core.md)                     |
| **`cordis-spec`**               | Configuration value model and Draft 2020-12 declarative schema compiler/validator                                                                 | `["std"]`                                                                          | `ConfigValue`, `ConfigObject`, `PathSegment`, `SchemaType`, `SchemaKind`, `CompiledSchema`, `SchemaError`, `ObjectBuilder`, `ArrayBuilder`, `TupleBuilder`, `StringFormat`, `cmp_i64_f64`, `deep_equal`                                                                                                                                   | [`./cordis-spec.md`](./cordis-spec.md)                     |
| **`cordis-integrity`**          | Shared `no_std` primitives, PQC cryptography, transparency ledger, tiles, attestations, and OS confinement                                        | `["std", "hash"]`                                                                  | `IntegrityError`, `FxHashMap`, `InlineMap`, `HeapTable`, `PostcardCodec`, `Blake3Hash`, `MerkleFrontier`, `MlDsa65*`, `MlKem768*`, `SignedEnvelope`, `TrustStore`, `IntegrityLedger`, `LedgerCheckpoint`, `TlogWitness`, `MerkleTileStore`, `DsseEnvelope`, `InTotoStatement`, `SlsaProvenanceV1`, `CapDir`, `PosixRoot`                  | [`./cordis-integrity.md`](./cordis-integrity.md)           |
| **`cordis-timer`**              | Fiber-scoped timer, cron, retry/backfill, live options, and sharded Tokio scheduler (`std:timer`)                                                 | `[]`                                                                               | `TimerService`, `TimerHandle`, `ScheduledHandle`, `TimerSchedule`, `JobOptions`, `JobOptionsUpdate`, `MisfirePolicy`, `OverlapPolicy`, `FailurePolicy`, `RetryPolicy`, `CronSchedule`                                                                                                                                                     | [`./cordis-timer.md`](./cordis-timer.md)                   |
| **`cordis-logger`**             | Structured logging service (`std:logger`), filtering, rate-limiting, W3C tracing, and sinks                                                       | `[]` (optional `json`)                                                             | `LoggerService`, `Logger`, `LogLevelFilter`, `LoggerLevel`, `LogSampler`, `SamplingPolicy`, `Message`, `Bindings`, `LogValue`, `OutputFormat`, `ConsoleExporter`, `WriterExporter`, `FileExporter`, `Span`, `SpanContext`, `TraceState`, `Instrument`                                                                                     | [`./cordis-logger.md`](./cordis-logger.md)                 |
| **`cordis-fs`**                 | URL-addressed virtual filesystem with policy confinement, `MemoryFs`, `LocalFs`, and OS watchers                                                  | `["local", "memory"]`                                                              | `Fs`, `FsProvider`, `FileHandle`, `MemoryFs`, `LocalFs`, `FsPolicy`, `FsIntercept`, `FsPermissionSet`, `GlobMatcher`, `Watcher`, `WatchOptions`, `FileRef`, `OpenedFile`, `TempDir`, `TempFile`, `SpooledTempFile`, `safe_open::*`, `write_file_atomic_nofollow`                                                                          | [`./cordis-fs.md`](./cordis-fs.md)                         |
| **`cordis-http`**               | Async `ntex` HTTP/1.1 & HTTP/2 client service (`std:http`) with SSRF, PQ TLS, proxies, cache, timing, 101 upgrades, codecs, trailers, and SSE     | `["tls", "compression"]`                                                           | `Http`, `HttpConfig`, `RequestConfig`, `RequestBuilder`, `HttpResponse`, `HttpTiming`, `Upgraded`, `RequestBody`, `ResponseBody`, `HttpHeaders`, `HeaderPatch`, `HttpError`, `ProxyConfig`, `RetryConfig`, `SseStream`, `Form`, `HttpTransport`, `NtexHttpTransport`, `SsrfDnsCache`, `HttpTlsConfig`, `config_schema()`                    | [`./cordis-http.md`](./cordis-http.md)                     |
| **`cordis-server`**             | Native `ntex` HTTP server (`std:server`) with radix routing, extractors, signed/private cookies, SSE, TLS, UDS, actions/islands, and middleware   | `["forwarded", "static-files", "cors", "acl", "rate-limit", "tls", "compression"]` | `Server`, `ServerConfig`, `RouteGroup`, `Request`, `Response`, `IntoResponse`, `FromRequest`, `Handler`, `HttpError`, `ServerError`, `NamedFile`, `Sse`, `SignedCookieJar`, `PrivateCookieKeyRing`, `middleware::{acl,cors,csrf,etag,forwarded,rate_limit,static_files,tracing}`, `server_island_handler`, `config_schema()`               | [`./cordis-server.md`](./cordis-server.md)                 |
| **`cordis-ssr`**                | Escaped-by-default streaming HTML5 SSR renderer with Suspense/SuspenseList, head hoisting, CSP3 nonces, Server Actions/Islands, and PPR           | `["runtime"]` (optional `json`)                                                    | `Html`, `Element`, `IntoHtml`, `TemplateValue`, `HeadElement`, `FragmentRequest`, `FragmentResponse`, `RenderOptions`, `ResponseMeta`, `NoncePolicy`, `RenderHead`, `PageInfo`, `Html5Scanner`, `CleanHtmlValidator`, `ActionRegistry`, `ServerIslandKey`, `render_to_string_with_options`, `prepare_stream_with_options`, `prerender_to_postponed`, `resume_postponed_stream` | [`./cordis-ssr.md`](./cordis-ssr.md)                       |
| **`cordis-template`**           | Declarative `.cordis`/`.astro` template compiler, postcard VM, BLAKE3 cache, service (`std:template`), and HMR watcher                            | `[]` (optional `server`)                                                           | `TemplateService`, `TemplateConfig`, `TemplateCompiler`, `CompiledTemplate`, `ExecProgram`, `TemplateCache`, `TemplateWatcher`, `TemplateSlotResolver`, `RenderContext`, `TemplateStream`, `mount_template_route`, `mount_template_stream_route`, `config_schema()`                                                                       | [`./cordis-template.md`](./cordis-template.md)             |
| **`cordis-package-wasm`**       | Wasmtime Component Model host runtime (`cordis:plugin@1.0.0`), shared `no_std` wire layer, WAL KV/Secrets/SQL, WASI P2/HTTP/Cloud, composition    | `["host", "wasi-http", "wasi-cloud"]`                                              | `WasmPluginLoader`, `WasmPluginHandle`, `WasmPluginManifest`, `WasmResourceLimits`, `WasmWasiPolicy`, `WasmHttpPolicy`, `WasmComponentWorld`, `WasiCommandInput`, `WasiCommandOutput`, `KvStore`, `VariablesStore`, `SecretsStore`, `SqlStore`, `WasmPluginObserver`, `WasmTraceContext`, `wire::*`, `bridges::*`, `CANONICAL_*_WIT`      | [`./cordis-package-wasm.md`](./cordis-package-wasm.md)     |
| **`cordis-package-sdk`**        | `no_std` + `alloc` guest SDK for writing sandboxed `wasm32-wasip2` Cordis plugins                                                                 | `["runtime", "std"]`                                                               | `CordisPlugin`, `plugin!`, `export_plugin!`, `ServiceRouter`, `decode_wire_config`, `rpc::{fs,http,timer,logger,env,variables,kv,server,ssr}`, `wasi_http::{HttpHandler,StreamingHttpHandler,Router,Request,Response,ResponseWriter,PendingOutgoingResponse}`, `wasi_cloud::{kv,config,logging,tracing,metrics,logs,blobstore,messaging,secrets,sql}` | [`./cordis-package-sdk.md`](./cordis-package-sdk.md)       |
| **`cordis-cli`**                | Native `cordis` CLI binary and orchestration library tying together all Cordis services, supervisor IPC, dev/HMR, builder, OCI, signing, trust    | `["runtime", "builder", "full-services", "json"]`                                  | `run_cli`, `parse_args`, `NativeRuntime`, `WorkerConfig`, `Include`, `Supervisor`, `WasmHmr`, `run_dev`, `run_build`, `commands::*`, `oci::*`, `signing::*`, `trust::*`, `scaffold::*`, `completions::*`, `env::*`, `yaml::*`, `json_schema::*`                                                                                          | [`./cordis-cli.md`](./cordis-cli.md)                       |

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

| Crate                 | Always-On Internal Deps                                                               | Optional / Feature-Gated Internal Deps                                            | Target-Gated (`not(wasm32)` / `unix`) Internal Deps                                                                                                                                                                                                          | Internal Dev-Deps                                                                                  |
| --------------------- | ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------- |
| `cordis-core`         | —                                                                                     | —                                                                                 | —                                                                                                                                                                                                                                                            | —                                                                                                  |
| `cordis-spec`         | —                                                                                     | —                                                                                 | —                                                                                                                                                                                                                                                            | —                                                                                                  |
| `cordis-integrity`    | —                                                                                     | —                                                                                 | —                                                                                                                                                                                                                                                            | —                                                                                                  |
| `cordis-ssr`          | `cordis-integrity` (`hash`)                                                           | —                                                                                 | —                                                                                                                                                                                                                                                            | —                                                                                                  |
| `cordis-timer`        | `cordis-integrity` (`df=false`)                                                       | —                                                                                 | `[not(wasm32)]` `cordis-core`                                                                                                                                                                                                                                | —                                                                                                  |
| `cordis-fs`           | `cordis-core`, `cordis-integrity` (`df=false`; `fs-confinement` via `local`)          | —                                                                                 | —                                                                                                                                                                                                                                                            | —                                                                                                  |
| `cordis-http`         | `cordis-core`, `cordis-integrity`, `cordis-spec`                                      | —                                                                                 | —                                                                                                                                                                                                                                                            | —                                                                                                  |
| `cordis-logger`       | `cordis-core`, `cordis-integrity` (`df=false`)                                        | —                                                                                 | `[not(wasm32)]` `cordis-fs` (`local`)                                                                                                                                                                                                                        | —                                                                                                  |
| `cordis-server`       | `cordis-core`, `cordis-http` (`df=false`), `cordis-integrity` (`hash`), `cordis-spec` | `cordis-ssr` (`ssr`)                                                              | `[not(wasm32)]` `cordis-fs` (opt: `static-files`); `[unix]` `cordis-integrity` (`std`)                                                                                                                                                                       | —                                                                                                  |
| `cordis-template`     | `cordis-core`, `cordis-integrity` (`ledger`), `cordis-spec`, `cordis-ssr`             | —                                                                                 | `[not(wasm32)]` `cordis-fs`, `cordis-server` (opt: `server`)                                                                                                                                                                                                 | —                                                                                                  |
| `cordis-package-wasm` | `cordis-integrity` (`df=false`; `pqc,ledger` via `host`)                              | `cordis-core` (`host`), `cordis-spec` (`host`), `cordis-ssr` (`ssr`/`bridge-ssr`) | `[not(wasm32)]` opt: `cordis-fs` (`safe-open`), `cordis-http` (`host`), `cordis-server` (`bridge-server`), `cordis-timer` (`bridge-timer`), `cordis-template` (`bridge-template`)                                                                            | `[not(wasm32)]` `cordis-fs` (`memory`), `cordis-package-sdk` (`ssr`), `cordis-template` (`server`) |
| `cordis-package-sdk`  | `cordis-integrity` (`df=false`), `cordis-package-wasm` (`df=false`)                   | —                                                                                 | —                                                                                                                                                                                                                                                            | —                                                                                                  |
| `cordis-cli`          | `cordis-integrity` (`std`; `pqc,ledger` via `runtime`)                                | —                                                                                 | `[not(wasm32)]` opt: `cordis-core`, `cordis-fs`, `cordis-logger`, `cordis-spec`, `cordis-package-wasm` (`runtime`); `cordis-server` (`server`/`hmr`); `cordis-http` (`http`); `cordis-timer` (`timer`); `cordis-ssr` (`ssr`); `cordis-template` (`template`) | `cordis-fs` (`memory`); `[not(wasm32)]` `cordis-package-sdk`                                       |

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
   - `cordis-cli` (`cordis` binary) parses CLI args (`src/cli/`), loads `.env` + YAML configs (`src/env/`, `src/yaml/`, `src/config/`), reconciles declarative `Include` trees (`src/include/`), boots `NativeRuntime` registering built-in `@cordisjs/{server,http,timer,logger,fs,ssr,template}` services and WASM plugins (`src/runtime/`, `src/wasm_host/`), manages worker supervision over length-prefixed postcard Unix-socket IPC (`src/ipc.rs`), and drives `dev`/`build`/`WasmHmr` (`src/builder/`, `src/dev/`, `src/hmr/`), OCI registry push/pull (`src/oci/`), ML-DSA-65 signing/trust (`src/signing/`, `src/trust.rs`), diagnostics & `run-wasm`/`store` (`src/commands/`), and offline scaffolding (`src/scaffold/`).

---

## Part 3 — Complete Verified `ref/` File Index

All **94** reference documents under `ref/` (**14** top-level `ref/*.md` + **80** submodule `ref/*/*.md`, excluding this `README.md`) are indexed below with verified relative links (**100% coverage**, **0 unindexed files**, **0 broken links**).

### Root Workspace Manifests & `scripts/` (1 file)

- [`./workspace-and-scripts.md`](./workspace-and-scripts.md) — Root `Cargo.toml` (workspace metadata, lints, profiles, 45 dependency pins), `rustfmt.toml`, `rust-toolchain.toml`, and `scripts/rust-test-no-sleep.mjs`.

### `cordis-core` (8 files)

- [`./cordis-core.md`](./cordis-core.md) — Crate overview, 51-file hierarchy, architecture diagram, workspace consumers, `Cargo.toml`, `README.md`, `src/lib.rs`, and consolidated Part 3 audit.
- [`./cordis-core/utils.md`](./cordis-core/utils.md) — `src/utils/{mod,abort,chain,collections,error,lru}.rs`: macros (`impl_service!`, `event_key!`), `CachePadded`, `FastMap`/`SingleOrMap`, `ChainStore`, `LruCache`, `AbortController`/`AbortSignal`, `CoreError`.
- [`./cordis-core/core-runtime.md`](./cordis-core/core-runtime.md) — `src/{context,component,reflect,inspect}.rs`: `Context`, `RootHandle`, `Component`, `Plugin`, `Inject`, `RealmId`, `ContainerSnapshot` introspection.
- [`./cordis-core/fiber.md`](./cordis-core/fiber.md) — `src/fiber/{mod,state,disposable,lifecycle,driver}.rs`: 7-state `Fiber` FSM, `Disposable` tree, mount/update/restart/replace/dispose driver.
- [`./cordis-core/service.md`](./cordis-core/service.md) — `src/service/{mod,bucket,alias,decorator,init,multi,registry,resolve}.rs`: 64-shard `ServiceRegistry`, wait-free TLS resolution, lazy/async/scoped factories, aliases, decorators, multi-bindings.
- [`./cordis-core/events-core.md`](./cordis-core/events-core.md) — `src/events/{mod,types,wildcard,store,bus,trace}.rs`: `EventKey`, `EventOptions`, segment wildcard trie, 32-shard `EventStore`, `EventBus`, tracing and observers.
- [`./cordis-core/events-dispatch.md`](./cordis-core/events-dispatch.md) — `src/events/{sync_dispatch,async_dispatch,bail,cascade,context_api}.rs`: fast slices, sync/async/mut/bail/collect/cascade dispatchers, `Context` event API.
- [`./cordis-core/tests-and-benches.md`](./cordis-core/tests-and-benches.md) — `benches/wait_free_service_lookup.rs` and all 13 files under `tests/suite/`.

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

### `cordis-timer` (5 files)

- [`./cordis-timer.md`](./cordis-timer.md) — Crate overview, module hierarchy, internal/workspace communication, `Cargo.toml`, `README.md`, `src/lib.rs`, and consolidated Part 3 audit.
- [`./cordis-timer/cron.md`](./cordis-timer/cron.md) — `src/cron/{mod,parse,next}.rs`: 5/6/7-field `CronSchedule`, presets, `L`/`W`/`#`, O(1) uniform-period fast paths, fixed UTC offset evaluation.
- [`./cordis-timer/service.md`](./cordis-timer/service.md) — `src/service/{mod,types,handle}.rs`: `TimerService` (`std:timer`), scheduling/group/standby/drain/debounce/throttle APIs, policies, events, `TimerHandle`/`ScheduledHandle`.
- [`./cordis-timer/scheduler.md`](./cordis-timer/scheduler.md) — `src/service/scheduler/{mod,driver,task}.rs`, `shard/{mod,ops}.rs`, `exec/{mod,repeat}.rs`: TLS runtime registry, sharded 4-ary min-heap driver, cooperative cancellation, grace reclaimer, backoff/misfire execution.
- [`./cordis-timer/tests.md`](./cordis-timer/tests.md) — `tests/reclaimer_fallback.rs`, `tests/perf_bench.rs`, and `tests/suite/*` (23 files).

### `cordis-logger` (7 files)

- [`./cordis-logger.md`](./cordis-logger.md) — Crate overview, module tree, target/feature gating, `Cargo.toml`, `src/lib.rs`, `src/level.rs` (`PrefixMap`, `LogLevelFilter`), `src/sampler.rs` (lock-free 2-way `LogSampler`), and Part 3 audit.
- [`./cordis-logger/format.md`](./cordis-logger/format.md) — `src/format/{mod,json,pretty}.rs`: `OutputFormat`, `TimestampFormat`, `EncodeScratch`, RFC 8259 `SafeJsonFormatter`, ANSI-escaped pretty formatter.
- [`./cordis-logger/message.md`](./cordis-logger/message.md) — `src/message/{mod,decode}.rs`: 32-byte `LogValue`, 3-layer zero-copy `Bindings`, `Message`/`MessageWire`, budget-enforced decoding.
- [`./cordis-logger/service.md`](./cordis-logger/service.md) — `src/service/{mod,logger,dispatch}.rs`: `LoggerService` (`std:logger`), `AtomicU64` dispatch gate, `ArcSwap<DispatchSnapshot>`, TLS `SeqBatch`, `RingBuffer`, `#[track_caller]` `Logger`.
- [`./cordis-logger/sink.md`](./cordis-logger/sink.md) — `src/sink/{mod,file,native}.rs`: `Exporter` trait, `ConsoleExporter`, `WriterExporter`, sharded `SharedQueue` background worker, symlink-safe rotating `FileExporter`.
- [`./cordis-logger/trace.md`](./cordis-logger/trace.md) — `src/trace/{mod,context,fields,lifecycle,tracestate}.rs`: W3C `SpanContext`/`TraceState`, split TLS span state, `SpanFieldNode`, `SpanLifecycle`, `Instrumented<F>`.
- [`./cordis-logger/tests.md`](./cordis-logger/tests.md) — `tests/perf_bench.rs` and `tests/suite/*` (11 integration test modules).

### `cordis-fs` (8 files)

- [`./cordis-fs.md`](./cordis-fs.md) — Crate overview, 53-file inventory, confinement & watcher dataflow, cross-crate consumer map, and consolidated Part 3 audit.
- [`./cordis-fs/core.md`](./cordis-fs/core.md) — `src/{lib,error,entry,path,glob,filter,intercept,provider,watcher}.rs`: error taxonomy, entry/option types, URL/path normalization, DoS-bounded `GlobMatcher`, `FsPolicy`, `FsProvider`/`FileHandle` traits, `Watcher`.
- [`./cordis-fs/service.md`](./cordis-fs/service.md) — `src/service/{mod,io,copy,file_ref,temp,walk,watch}.rs`: `Fs` mount routing, I/O/batch ops, tree copy, `FileRef`/`OpenedFile`, RAII `TempDir`/`TempFile`, walker, watcher rerouting.
- [`./cordis-fs/memory.md`](./cordis-fs/memory.md) — `src/memory/{mod,handle,ops,provider,watch}.rs`: `MemoryFs` CoW inode store, quotas, `MemFileHandle`, `MemWatchHub`.
- [`./cordis-fs/local-confinement.md`](./cordis-fs/local-confinement.md) — `src/local/{mod,atomic,io_util,provider}.rs` and `src/local/confinement/{mod,nofollow,target,watch_cache}.rs`: `LocalFs`, atomic nofollow writes, `RootCache` (ArcSwap + 256-LRU), `ConfinedTarget`, `RootInvalidationHub`.
- [`./cordis-fs/local-ops.md`](./cordis-fs/local-ops.md) — `src/local/ops/{mod,handle,mut_ops,walk}.rs`: sync/batch reads, `LocalFileHandle` (`preadv`/`pwritev`, async `flock`), mutations, `RawDir` bounded-FD native walker.
- [`./cordis-fs/local-watcher.md`](./cordis-fs/local-watcher.md) — `src/local/watcher/{mod,hub}.rs` and `src/local/watcher/os_watch/`: event classification, `CanonDirCache`, global `WatchHub`, Linux raw `rustix::fs::inotify` backend and `notify` fallback.
- [`./cordis-fs/tests-and-benches.md`](./cordis-fs/tests-and-benches.md) — `benches/fs_perf.rs`, `tests/perf_bench.rs`, and `tests/suite/*` (8 files).

### `cordis-http` (8 files)

- [`./cordis-http.md`](./cordis-http.md) — Crate overview, 45-file tree, end-to-end request lifecycle, workspace consumers, `Cargo.toml`, `src/lib.rs` (`config_schema()`), and consolidated Part 3 audit.
- [`./cordis-http/primitives.md`](./cordis-http/primitives.md) — `src/{addr,error,url,headers,settings}.rs`: zero-alloc IP/port parsing, 18-variant `HttpErrorCode`, URL resolution/redaction, `HttpHeaders`/`HeaderPatch`/`HeaderReplay`, `HttpConfig`/`RequestConfig`.
- [`./cordis-http/body-multipart-sse.md`](./cordis-http/body-multipart-sse.md) — `src/body/{mod,request,response}.rs`, `src/multipart.rs`, `src/sse.rs`: `RequestBody`/`ResponseBody`/`HttpResponse`, `bytes`↔`ntex` zero-copy, multipart streaming, WHATWG SSE parser.
- [`./cordis-http/client-retry-proxy.md`](./cordis-http/client-retry-proxy.md) — `src/{client,retry,proxy}.rs`: `Http` service (`std:http`), `HttpFetchEvent` cascade, redirects, sharded `RetryBudgetMap`, proxy URL/CIDR/`HostPatternSet` resolution.
- [`./cordis-http/security.md`](./cordis-http/security.md) — `src/security/{mod,ssrf,dns,tls}.rs`: SSRF policy checks, singleflight `SsrfDnsCache`, `HttpTlsConfig`, PQ `rustls` provider, multi-tier TLS cache.
- [`./cordis-http/codec.md`](./cordis-http/codec.md) — `src/codec/{mod,compress,decoders}.rs`: pooled gzip/deflate/brotli/zstd codecs, multi-layer streaming decompression, bomb/ratio budgets, `spawn_blocking` offload.
- [`./cordis-http/transport.md`](./cordis-http/transport.md) — `src/transport/{mod,h1_wire,proxy_wire}.rs`, `trailer_wire/{mod,framing}.rs`, `native/{mod,connect,errors,fetch,pool}.rs`: `HttpTransport`, H1 framing, proxy/SOCKS connectors, H1/H2 trailer wire filter, `ntex` worker pool, Happy Eyeballs, UDS, h2c.
- [`./cordis-http/tests.md`](./cordis-http/tests.md) — `tests/perf_bench.rs` and `tests/suite/*` (9 files).

### `cordis-server` (9 files)

- [`./cordis-server.md`](./cordis-server.md) — Crate overview, 53-file tree, end-to-end ingress/dispatch/egress flow, cross-crate consumers, and consolidated Part 3 audit.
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
- [`./cordis-ssr/scan.md`](./cordis-ssr/scan.md) — `src/scan/{mod,entities,ns}.rs` and `src/scan/html5/{mod,attr,clean}.rs`: HTML5 tokenizer state machine, entity decoder, SVG/MathML namespace stack, `CleanHtmlValidator`, `TemplateScanner`.
- [`./cordis-ssr/stream.md`](./cordis-ssr/stream.md) — `src/stream/{mod,engine,blocking,in_order,splice}.rs` and `src/{defer,island,swap}_runtime.js`: `StreamEngine`, blocking frontier, FIFO in-order streaming, head/nonce splicing, embedded client JS runtimes.
- [`./cordis-ssr/stream-walk-and-ppr.md`](./cordis-ssr/stream-walk-and-ppr.md) — `src/stream/walk/{mod,emit,modes}.rs` and `src/stream/ppr/{mod,state}.rs`: iterative `rec_walk` across all 5 `WalkMode`s, PPR prerender/resume & BLAKE3-signed `PostponedState`.
- [`./cordis-ssr/tests.md`](./cordis-ssr/tests.md) — `tests/perf_bench.rs` and `tests/ssr_tests/{main,escape_and_sanitize,html5_mxss_corpus,render_and_streaming}.rs`.

### `cordis-template` (8 files)

- [`./cordis-template.md`](./cordis-template.md) — Crate overview, 32-file tree, 5-stage compile→eval→serve pipeline, cross-crate communication map, and consolidated Part 3 audit.
- [`./cordis-template/service-and-root.md`](./cordis-template/service-and-root.md) — `Cargo.toml`, `README.md`, `src/lib.rs`, `src/service/mod.rs`: `TemplateService` (`std:template`), `TemplateConfig`/`config_schema`, `PermitPool`, RCU host/slot registries.
- [`./cordis-template/compiler-and-expr.md`](./cordis-template/compiler-and-expr.md) — `src/error.rs` and `src/ir/compiler/{mod,expr,attrs,tags}.rs`: `VmErrorKind`/`VmLimits`, frontmatter & Pratt expression parser, single-pass HTML/template compiler, `NoncePlan`, component/slot tag parser.
- [`./cordis-template/ir.md`](./cordis-template/ir.md) — `src/ir/{mod,build,validate}.rs`: `CompiledTemplate`, `ExecProgram`/`ExecOp`/`ExprInstr`, `ExecBuilder` lowering, post-deserialization CFG fuel & `CleanHtmlValidator` wire verifier.
- [`./cordis-template/eval.md`](./cordis-template/eval.md) — `src/service/render/eval/{mod,html}.rs`, `eval/expr/{host,mod,val}.rs`, `eval/ops/{mod,leaf,component}.rs`: `VmBudget`, `FastVal` stack VM, host functions, contextual HTML/CSS/URL escaping, component & slot evaluation.
- [`./cordis-template/render-and-server.md`](./cordis-template/render-and-server.md) — `src/service/{render.rs,server.rs}`: `RenderContext`, `TemplateSlotResolver`, `TemplateStream`, flat-pending fast paths, `cordis-server` route mounting.
- [`./cordis-template/cache-and-watcher.md`](./cordis-template/cache-and-watcher.md) — `src/cache/{path,evict,resolved,mod,watcher}.rs`: lexical path normalization, CLOCK eviction, `WaitingDeps`, 64-shard `ResolvedCache`, `TemplateCache`, `IntegrityLedger` sync, `TemplateWatcher`.
- [`./cordis-template/tests.md`](./cordis-template/tests.md) — `tests/suite/{main,declarative_engine,cache_and_ssr,sanitization_parity,perf_bench}.rs`.

### `cordis-package-wasm` (7 files)

- [`./cordis-package-wasm.md`](./cordis-package-wasm.md) — Crate overview, 118-file inventory, host↔guest architecture diagram, feature matrix, workspace interconnections, and consolidated Part 3 audit.
- [`./cordis-package-wasm/abi-limits-manifest.md`](./cordis-package-wasm/abi-limits-manifest.md) — `Cargo.toml`, `README.md`, `src/{lib,abi,error,limits,wasm_policy}.rs`, `src/manifest/*`, `wit/**`: WIT contracts (`cordis:plugin@1.0.0`, WASI HTTP/Cloud), limits, manifest/schema/ML-DSA-65 signature & WASI policy clamping.
- [`./cordis-package-wasm/wire-and-stores.md`](./cordis-package-wasm/wire-and-stores.md) — `src/wire/**` and `src/stores/**`: `no_std` bounded postcard wire codec, HTTP/server/FS/service wire DTOs, `WasmVariablesStore`, durable `KvWal` and `WasmKvStore`.
- [`./cordis-package-wasm/runtime-core.md`](./cordis-package-wasm/runtime-core.md) — `src/runtime/{mod,engine,rpc,wire,trace,stream_core}.rs` and `src/runtime/{loader,store,handle}/*`: `SharedEpochTicker`, Wasmtime engine/compile LRU/instance pool, `WasmPluginLoader`, `WasmStoreState` + `HostHeapBudget`, `WasmPluginHandle`, `StreamRegistry`.
- [`./cordis-package-wasm/runtime-capabilities-and-wasi.md`](./cordis-package-wasm/runtime-capabilities-and-wasi.md) — `src/runtime/{capability/*,http_policy.rs,wasi_meter.rs,wasi_http/*,wasi_cloud/*,wasi_cloud_secrets.rs,wasi_cloud_sql.rs}`: capability enforcement, SSRF outbound DNS pinning, metered WASI P2, full WASI HTTP `0.2.0` & WASI Cloud host bindings.
- [`./cordis-package-wasm/bridges.md`](./cordis-package-wasm/bridges.md) — `src/bridges/**`: all built-in host RPC bridges (`core_services`, `kv`, `table`, `timer`, `fs`, `net/{http,server}`, `ssr`/`template`).
- [`./cordis-package-wasm/tests.md`](./cordis-package-wasm/tests.md) — `tests/e2e_guest/*`, `tests/common_wat.rs`, `tests/suite.rs`, `tests/suite/*` (13 files), and `tests/perf_bench.rs`.

### `cordis-package-sdk` (5 files)

- [`./cordis-package-sdk.md`](./cordis-package-sdk.md) — Crate overview, file hierarchy, host↔guest communication channels, workspace consumers, design rationales, and Part 3 audit.
- [`./cordis-package-sdk/core-and-config.md`](./cordis-package-sdk/core-and-config.md) — `Cargo.toml`, `README.md`, `src/{lib,host,plugin,runtime,config}.rs`: `wit-bindgen` bindings, `CordisPlugin` & `plugin!` macros, `RuntimeState` (`HeapTable`), zero-copy `FlatArena`/`SmallBuf` config deserializer.
- [`./cordis-package-sdk/rpc.md`](./cordis-package-sdk/rpc.md) — `src/rpc/{mod,kv,logger,http}.rs`: `rpc_fns!`/`callback_wrappers!` macros and typed guest RPC clients for `fs`, `timer`, `env`, `variables`, `server`, `ssr`, `kv`, `logger`, and `http`.
- [`./cordis-package-sdk/wasi.md`](./cordis-package-sdk/wasi.md) — `src/wasi_http/` (`mod`, `error`, `transport`, `extensions`, `extract`, `http_interop`, `router/`) and `src/wasi_cloud/`: WASI HTTP `0.2.0` handler/streaming/router wrappers, sanitized `HttpError`, WASI Cloud KV/config/logging/OTel/blobstore/messaging/secrets/SQL.
- [`./cordis-package-sdk/tests.md`](./cordis-package-sdk/tests.md) — `tests/perf_bench.rs` and `tests/suite/{main,wire_and_config,runtime_and_rpc,wasi_wrappers}.rs`.

### `cordis-cli` (7 files)

- [`./cordis-cli.md`](./cordis-cli.md) — Crate overview, file tree, cross-module/cross-crate communication map, `Cargo.toml`, `README.md`, `src/lib.rs`, `src/main.rs`, and crate-root Part 3 audit.
- [`./cordis-cli/cli-and-completions.md`](./cordis-cli/cli-and-completions.md) — `src/cli/{mod,parse}.rs`, `src/cli/rt/{mod,helpers}.rs`, `src/completions.rs`: 22-command `CMD_SPECS` table, zero-dep CLI parser, Levenshtein suggestions, help renderer, Bash/Zsh/Fish/PowerShell completions.
- [`./cordis-cli/env-yaml-config.md`](./cordis-cli/env-yaml-config.md) — `src/env/{mod,dotenv,runtime}.rs`, `src/yaml/{mod,dump,patch}.rs`, `src/config/{mod,interp}.rs`, `src/json_schema.rs`: `.env` cascade & `LiveEnv`, `saphyr-parser` YAML parser/dumper/patcher, layered config & `${VAR}` interpolation, Draft 2020-12 JSON Schema export.
- [`./cordis-cli/include-runtime-ipc.md`](./cordis-cli/include-runtime-ipc.md) — `src/include/{mod,loader,spawn}.rs`, `src/runtime/{mod,boot,services}.rs`, `src/ipc.rs`: declarative `Include` reconciler, `NativeRuntime` & built-in `@cordisjs/*` services, `WatchDebouncer`, Unix-socket `Supervisor` IPC.
- [`./cordis-cli/wasm-signing-trust.md`](./cordis-cli/wasm-signing-trust.md) — `src/wasm_host/{mod,manifest,policy}.rs`, `src/signing/`, `src/trust.rs`: WASM host bridges, manifest/sidecar confinement, ML-DSA-65 signing, Argon2id+XChaCha20-Poly1305 encrypted keys, TUF trust store.
- [`./cordis-cli/builder-dev-hmr.md`](./cordis-cli/builder-dev-hmr.md) — `src/builder/{mod,exec,validate}.rs`, `src/dev/{mod,watch}.rs`, `src/hmr/{mod,reload,server,watch}.rs`, `assets/hmr_client.js`: plugin builder & Cargo security gate, `cordis dev` loop, `WasmHmr` SSE/postcard server, template HMR & browser client.
- [`./cordis-cli/commands-scaffold-tests.md`](./cordis-cli/commands-scaffold-tests.md) — `src/commands/{mod,doctor,format,run_wasm,store,wit_schema}.rs`, `src/scaffold/`, `templates/**` (5 starter templates), and `tests/**` (18 suite files).

---

## Part 4 — Consolidated Part 3: Exaggerated, Over-Engineered & Redundant Code Audit

This section tracks the remaining concrete Part 3 audit items across all crates after synchronizing with `origin/main`. Nearly all High and Medium findings from the initial codebase audit have been resolved across `cordis-core`, `cordis-spec`, `cordis-integrity`, `cordis-timer`, `cordis-logger`, `cordis-fs`, `cordis-http`, `cordis-server`, `cordis-ssr`, `cordis-template`, `cordis-package-wasm`, `cordis-package-sdk`, `cordis-cli`, and `scripts/rust-test-no-sleep.mjs`.

### Remaining Active Items

| Priority | Crate(s)                        | Location                                                                                 | Issue Summary                                                                                                                                                            | Notes / Simplification                                                                 |
| -------- | ------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------- |
| **Low**  | `cordis-integrity`              | `crates/cordis-integrity/src/attestation/slsa.rs:30–42`                                  | `parse_ascii_digits_u32` duplicates `crate::ascii::parse_ascii_u64` (+ `u32::try_from`).                                                                                 | Delegate to `crate::ascii::parse_ascii_u64`.                                           |
| **Low**  | `cordis-integrity`              | `crates/cordis-integrity/src/codec/mod.rs:251`                                           | `with_encoded_postcard_bounded` encodes via `encode_postcard_bounded` rather than `StackOrVecBuf` for small payloads.                                                    | Reuse `StackOrVecBuf` / `StackOrVecFlavor` when `max_bytes` fits on stack.             |
| **Low**  | `cordis-integrity`              | `crates/cordis-integrity/src/trust_store/mod.rs:554`                                     | `TrustStore::try_extend_from` is a 1-line compatibility alias over `extend_from`.                                                                                        | Keep for semver compatibility or deprecate on next major revision.                     |
| **Low**  | `cordis-fs`                     | `crates/cordis-fs/src/service/mod.rs:53`                                                 | On non-`local` builds (`wasm32`), `retry_backoff` resolves immediately via `std::future::ready(())`.                                                                     | Acceptable for in-memory providers where OS `Busy` errors do not occur.                |
| **Low**  | `cordis-http`                   | `crates/cordis-http/src/body/request.rs`                                                 | `RequestBody` retains dual `Bytes`/`NativeBytes` and `Stream`/`NativeStream` variants, plus public convenience aliases (`config`, `ssrf`, `has`, `get_first`, `delete`). | Intentional compatibility / zero-copy `ntex` boundary trade-offs.                      |
| **Low**  | `cordis-server`                 | `crates/cordis-server/src/protocol.rs`                                                   | `RoutePatternDescriptor` and `RouteKind` remain single-variant enums.                                                                                                    | Keep for forward-compatible wire/API extensibility or simplify on next major revision. |
| **Low**  | `cordis-core`, `cordis-logger`  | `crates/cordis-core/tests/suite/events.rs`, `crates/cordis-logger/tests/suite/logger.rs` | Large consolidated test modules (`10,539` and `6,477` lines respectively).                                                                                               | Optional readability split into domain-focused test files.                             |
| **Info** | `cordis-cli`, `cordis-template` | `crates/cordis-cli/Cargo.toml`, `crates/cordis-template/tests/suite/`                    | Intentional dual `serde_json` dep for `--no-default-features` tests; intentional black-box `Wire*` test mirror structs.                                                  | No action required.                                                                    |

### Recently Resolved Highlights (Verified on `origin/main`)

- **`scripts/rust-test-no-sleep.mjs`**: Added `collectArgFiles` with `fs.statSync` directory recursion, zero-alloc `while` loop for arbitrary `#` raw strings, and `i + 3` escaped-quote char literal handling.
- **`cordis-core`**: Deleted `PaddedLease<T>` and `tests/suite/bench_r2.rs`; extracted `drain_futs_until`, `FiberData::attach_mount`, `spawn_tracked`, `get_or_init_lease`, `finalize_bound_dep`, `poll_async_with`, `SingleOrMap::promote_to_map`, `unit_output`, and `tests/suite/common.rs`; unboxed `ScopedRepr`.
- **`cordis-spec`**: Removed `NUM_INT`/`SchemaKind::Number.integer`, delegated `is_uri` to `is_scheme`, added `SchemaType::one_of_schemas`, `SchemaMeta`, and `ObjectAdditional::Strip`, and cleaned stale `COMPILED_CACHE` comments.
- **`cordis-integrity`**: Removed `is_valid_http_header_value` and `IntegrityLedger::try_append`, eliminated eager `.clone()` in `config_de.rs`, avoided wasted `to_cap_options` builds in `fs_confinement.rs`, and extracted `benches/common/mod.rs`.
- **`cordis-timer`**: Extracted `is_utc_alias`, replaced raw `UNIX_O_NOFOLLOW`/`UNIX_ELOOP` constants with `CapDir` TZif confinement, introduced `RepeatDisposition`, and sharded `running_count`.
- **`cordis-logger`**: Unified prefix lookup via `PrefixMap`/`rfind_colon_prefix`, eliminated duplicate `BTreeMap` bindings on `Logger`, moved `span_names` onto `Message`, removed `encode_hex_stack`, delegated `civil_from_days` to `cordis-integrity`, and narrowed `push_escaped_slow` `flags` to `u8`.
- **`cordis-fs`**: Extracted `should_keep_file`, `needs_name_encode`/`is_windows_drive_pipe`, `remove_path_prefix`, `join_rel_into`, and `has_dir_slash`; unified `send_hub_ev`; deduplicated `check_access`; removed `read_bounded_bytes_async`; switched `benches/fs_perf.rs` to `wait_ready()`.
- **`cordis-http`**: Unified H1 chunked framing and response-head parsing, simplified `TlsClientCache`, removed hand-rolled SipHash-2-4, deduplicated `HeaderPatch` and `DecompressWork`, and added `TlsInfo` and `Part::file`/`Form::file`.
- **`cordis-server`**: Added `SsrHeaderSink` (removing `RefCell` workaround), `InlineBuf<T, N>`, `422` on `wasm32`, `CookieJar`/`SignedCookieJar`, strict CORS, and unified radix router helpers.
- **`cordis-ssr`**: Removed dead `AttrScanError::UnquotedQuote`, unified CSS sanitization and HTML escaping LUTs, cleaned `stream_from_engine` 1-tuple, merged `scan/html5/template.rs` into `scan/html5/mod.rs`, and formatted `src/swap_runtime.js` cleanly with `oxfmt`.
- **`cordis-template`**: Reorganized into `src/ir/compiler/`, `src/cache/watcher.rs`, and `src/service/{render,server}`, removed dead `wasm32` branch, `has_head_hooks`, `pub type Expr`, and `AttrKind::Blocked` arm, and unified `CleanHtmlValidator` helpers.
- **`cordis-package-wasm`**: Removed `WireConfigValueRef<'a>`, tightened `Eq` bounds to `V: Eq`, replaced `clamp_inject` dummy `Context` with `Inject::filter_keys`, removed `to_ssr_head_element` and unreachable arms, and added `wasi:blobstore`, `wasi:messaging`, `runtime/inspect.rs`, and SLSA/witness verification.
- **`cordis-package-sdk`**: Extracted `SmallBuf::try_fill`, removed `map_error_code` wrapper and dead non-`wasm32` `IncomingBodyStream` fields.
- **`cordis-cli`**: Replaced ad-hoc help colorization with structural rendering in `src/cli/mod.rs`, added `lexopt`/`strsim`, `cordis inspect`, `OptSpec::takes_value()`, `build_v2_aad`, `run_command_bounded_sync`, and `templates/shared/`, and removed `WARM_OBJECT_HASH_SEED`, `SseEventBody`, and duplicate constants.
