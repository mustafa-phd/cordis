# `crates/cordis-cli` — Declarative Include, Native Runtime & Supervisor IPC Reference

Line-by-line reference documentation for `src/include/{mod,loader,spawn}.rs` (1,109 lines), `src/runtime/{mod,boot,services}.rs` (1,376 lines), and `src/ipc.rs` (505 lines).

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

| File                      | Lines | Role                                                                                                                                                                                                                                                                                                             | Communicates With                                                                                                     |
| ------------------------- | ----: | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `src/include/mod.rs`      |   420 | `Include`, `IncludeConfig`, `ComponentMap`, `parse_decl_intercepts`, `merge_component_inject`, declarative fiber lifecycle & `watch::Receiver<u64>` reload notification channel                                                                                                                                  | Mounted by `NativeRuntime::boot`; watched by `src/dev/mod.rs` (`subscribe_reload`) and `src/hmr/*`                    |
| `src/include/loader.rs`   |   309 | Reads/parses YAML + overlay files via `cordis-fs`, applies interpolation, prefixed env bindings, and CLI overrides, handles hot-reload debouncing & rollback on parse error                                                                                                                                      | Uses `src/yaml/*`, `src/config/*`, `src/env/*`, `cordis-fs`                                                           |
| `src/include/spawn.rs`    |   380 | Diffs old vs. new declarative plugin trees; spawns/updates/disposes fibers for native built-ins (`ComponentMap`), `cordis:group` nested scopes, and `.wasm` plugins (with `WasmPluginTable` tracking & intercept application)                                                                                    | Uses `cordis-core`, `src/wasm_host/*`, `cordis-package-wasm`                                                          |
| `src/runtime/mod.rs`      |   688 | `NativeRuntime`, `BootOptions`, `StartupError`, `WatchDebouncer<T>`, `WatchBatch<T>`, `run_debounced_channel_loop`, `next_debounced_batch`, `is_default_ignored_watch_dir`, `build_logger[_async]`, `flush_logger_async`, `TemplateServiceRegistry`, `collect_template_paths_in_dir`, `read_templates_under_dir` | Core runtime orchestrator used by `src/main.rs`, `src/dev/*`, `src/hmr/*`, `src/builder/*`                            |
| `src/runtime/boot.rs`     |   392 | `NativeRuntime::boot` & `shutdown`, capability ceiling derivation, `build_runtime_trust_store`, `std:env` atomic replacement on `.env` reload, CLI `--wasm` plugin mounting, `--ledger-out` collection                                                                                                           | Connects `cordis-core::Context`, `cordis-fs::Fs`, `WasmPluginLoader`, `Include`, `LiveEnv`                            |
| `src/runtime/services.rs` |   296 | Built-in `@cordisjs/{server,http,ssr,template,timer,fs,logger}` component factories, `validate_builtin_service_config`, WASM RPC bridge registration (`wasm_bridges::*`), port fallback handling                                                                                                                 | Bridges `cordis-server`, `cordis-http`, `cordis-ssr`, `cordis-template`, `cordis-timer`, `cordis-fs`, `cordis-logger` |
| `src/ipc.rs`              |   505 | Unix domain socket `Supervisor`, `SupervisorConfig`, `SupervisedWorker`, `IpcMessage` (`Ready`, `Heartbeat`, `Exit`, `Reload`), length-prefixed `postcard` framing, heartbeat timeout detection, signal forwarding (`SIGTERM`/`SIGINT`/`SIGHUP`), exponential restart backoff, socket dir cleanup                | Used by `src/main.rs` (`try_run_with_supervisor` and worker heartbeat loop)                                           |

### Boot & Reconciliation Flow

```text
src/main.rs
  ├── (supervised parent on Unix) ─► src/ipc.rs::Supervisor ─► spawns child with CORDIS_IPC_SOCKET
  └── (worker / --in-process)     ─► NativeRuntime::boot(WorkerConfig, Logger, BootOptions)
        ├── 1. Load .env + LiveEnv + optional EnvWatchGuard
        ├── 2. Build TrustStore (CLI --trust-key + extra_trust_keys) & WasmPluginLoader (capability ceiling)
        ├── 3. Register built-in @cordisjs/* services & WASM RPC bridges in ComponentMap
        ├── 4. Start Include::start(ctx, fs, IncludeConfig, ComponentMap)
        │        ├── loader.rs: parse cordis.yml + overlays + interp + env/CLI overrides
        │        └── spawn.rs : reconcile groups, built-ins, intercepts, and .wasm plugins
        └── 5. Mount extra CLI --wasm plugins & settle all fibers
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/include/{mod,loader,spawn}.rs` (1,109 Lines)

- **`ComponentMap`**: Thread-safe registry mapping specifier strings (e.g., `"@cordisjs/server"`) to `cordis_core::Component`.
- **`IncludeConfig`**: Configures `path`, `watch`, `debounce_ms`, `mode`, `env_prefix`, `config_overrides`, `wasm_loader`, `wasm_plugins` (`WasmPluginTable`), `live_env`, `cli_inject`, `base_dir`, `port_fallback`.
- **`parse_decl_intercepts(decl: &ConfigValue)`** (`src/include/mod.rs`):
  - Parses declarative `intercept:` blocks (`fs`, `http`, `server`, `ssr`, `template`, `timer`) that scope or restrict service capabilities per plugin or `cordis:group`.
  - Fails closed with `("FEATURE_DISABLED", ...)` if a referenced service feature is not compiled in, or `("INVALID_CONFIG", ...)` on unknown keys or unsafe standalone `fs` intercept restrictions.
- **`merge_component_inject(base: &Inject, extra: Inject) -> Inject`**: Merges manifest-declared `inject` dependencies with declarative YAML `inject:` overrides while preserving required vs. optional semantics. Also called by `src/hmr/reload.rs:357` during HMR component replacement.
- **Reconciliation (`src/include/spawn.rs`)**:
  - Tracks live children by key (`id` or positional slot). On config reload:
    - Unchanged entries with identical config are left untouched.
    - Entries with updated `config` receive in-place `fiber.update(...)` when supported.
    - Added/removed/re-typed entries are spawned or disposed atomically; `cordis:group` entries fork a child `Context` with isolated services and group-level intercepts.
    - `.wasm` entries go through `src/wasm_host/manifest.rs` + `policy.rs`, record a `WasmPluginEntry` (including `WasmDeclReloadContext` for HMR) into `WasmPluginTable`, and optionally wrap `wasi:http/proxy` routes onto `@cordisjs/server`.
  - Publishes reload generation bumps over `tokio::sync::watch::Sender<u64>` (`subscribe_reload()`), allowing `cordis dev` to re-sync `WasmHmr` whenever `cordis.yml` adds or removes `.wasm` plugins.

### 2.2 `src/runtime/mod.rs` (Lines 1–688)

- **`WatchDebouncer<T>` & `run_debounced_channel_loop` / `next_debounced_batch`**:
  - Generic bounded debouncer shared by `runtime` (`.env` reload), `dev` (plugin source watch + `build --watch`), and `hmr` (WASM/CSS/template watch).
  - Enforces three invariants: quiet-window debounce (`debounce`), starvation-preventing upper bound (`max_wait`), and bounded pending set (`max_pending`, setting `WatchBatch.overflowed = true` when exceeded).
- **`is_default_ignored_watch_dir(seg: &str) -> bool`**: Filters noisy build/VCS directories (`.git`, `target`, `node_modules`, `.hg`, `.svn`, `dist`, `__pycache__`, etc.) across `builder`, `dev`, and `hmr` watchers.
- **Logger Builder (`build_logger`, `build_logger_async`, `flush_logger_async`)**:
  - Configures `cordis_logger::LoggerService` from `WorkerConfig` (`log_level`, `log_format` text/json/postcard, optional `log_file` with `log_rotate` policy parsing and archive pruning).
- **`TemplateServiceRegistry`** (`#[cfg(feature = "template")]`):
  - Tracks every active `cordis_template::TemplateService` (root, isolated, grouped, and reloaded) with its optional root directory and known template paths, notifying `WasmHmr` via `subscribe(...)` (`TemplateServiceEvent::{Added, Removed}`) and collecting template ledgers for `--ledger-out`.
- **`collect_template_paths_in_dir` & `read_templates_under_dir`**: Cap-confined directory walkers using `cordis_fs::open_dir_nofollow` and `read_bounded_string_in_dir` (respecting `max_artifacts` and `max_source_bytes`).

### 2.3 `src/runtime/boot.rs` (Lines 1–392) & `src/runtime/services.rs` (Lines 1–296)

- **Capability Ceiling (`boot.rs`)**:
  - Computes a CLI-wide `WasmCapabilityCeiling` from `WorkerConfig` (`wasm_profile`, `allow_loopback_http`, `variables`, `allowed_env`) so no plugin manifest or sidecar can escalate beyond the operator's CLI flags.
  - `build_runtime_trust_store(trust_keys, extra_trust_keys, base_dir, cfg_dir)`: Merges `--trust-key` files/directories with ephemeral or build-derived public keys (`extra_trust_keys` from `cordis dev`).
  - Atomic `std:env` service: Replaces the `LiveEnv` snapshot and re-provides `std:env` atomically on `.env` file changes so concurrent readers never observe an empty lookup gap.
  - `--ledger-out`: On shutdown (or explicit export), serializes combined WASM + template capability ledgers to the requested output path.
- **Built-in Services (`services.rs`)**:
  - Registers `@cordisjs/server` (`server` feature), `@cordisjs/http` (`http` feature), `@cordisjs/ssr` (`ssr` feature), `@cordisjs/template` (`template` feature), `@cordisjs/timer`, `@cordisjs/fs`, and `@cordisjs/logger`.
  - Validates every service's `config` object via `validate_builtin_service_config` (used by both boot and `cordis check` / `cordis doctor`), rejecting unknown keys and out-of-range limits.
  - Automatically mounts corresponding WASM RPC bridge services (`SERVICE_SERVER`, `SERVICE_HTTP`, `SERVICE_FS`, `SERVICE_SSR`, `SERVICE_TEMPLATE`, `SERVICE_KV`) when their underlying native service starts.

### 2.4 `src/ipc.rs` (Lines 1–505)

- **Protocol**: Length-prefixed binary `postcard` frames (`u32` big-endian length header capped at `MAX_IPC_FRAME_BYTES`) over a Unix domain socket created inside a private `0o700` temp directory (`cordis-ipc-<pid>-<nonce>/sock`).
- **Messages (`IpcMessage`)**: `Ready { pid }`, `Heartbeat { seq }`, `Exit { code, reason }`, `Reload`.
- **`Supervisor`**:
  - Spawns the worker process with `CORDIS_IPC_SOCKET=<sock_path>` and `CORDIS_IPC_TOKEN=<random_hex>`.
  - Verifies worker handshake (`Ready`), tracks periodic `Heartbeat` frames against `heartbeat_timeout`, and kills unresponsive workers.
  - Handles `SIGTERM`/`SIGINT` (forwards to worker, waits grace period, cleans up socket directory), and `SIGHUP` (triggers graceful restart).
  - Applies capped exponential restart backoff (`restart_delay_ms`, `max_restarts`) on unexpected worker crashes; exits immediately on clean worker `Exit`.
- **`SupervisedWorker`**: Worker-side client connecting to `CORDIS_IPC_SOCKET`, sending `Ready`, spawning a periodic `Heartbeat` task, and sending `Exit` on graceful shutdown (including `SIGTERM`).

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`src/runtime/services.rs` vs `src/wasm_host/manifest.rs:90–167` — Duplicated middleware config schemas**
   - **Finding**: `@cordisjs/server` middleware config validation (`acl`, `cors`, `rate_limit`, `static_files`, `tracing`) is maintained in both `services.rs` (runtime parsing) and `wasm_host/manifest.rs::server_service_config_schema()` (JSON Schema export).
   - **Recommendation**: Expose a single canonical `SchemaType` descriptor from `cordis-server` and derive both CLI schema export and runtime validation from it.

2. **`src/runtime/boot.rs` & `src/dev/mod.rs:386–401` — Repeated trust-store refresh boilerplate**
   - **Finding**: Both `NativeRuntime::boot` and `run_dev`'s config-reload handler wrap `build_runtime_trust_store` in `crate::blocking` with nearly identical path-cloning and error-mapping boilerplate.
   - **Recommendation**: Add a single `pub(crate) async fn build_runtime_trust_store_async(...)` helper in `src/runtime/boot.rs` and call it from both sites.
