# `crates/cordis-cli` Reference Index & Crate Overview

Complete line-by-line reference documentation for `crates/cordis-cli`, the unified CLI binary (`cordis`) and orchestration library (`cordis_cli`) that ties together every Cordis workspace crate.

## Submodule Documentation Index

Because `crates/cordis-cli` spans 84 files (42,625 lines total — ~18.0k LOC in `src/`, 1 browser asset, shared + per-template scaffold files, and 14 test/benchmark files ~23.4k LOC), detailed line-by-line references are organized into six focused companion documents:

| Document                                                                               | Covered Source Files                                                                                                           | Scope                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`ref/cordis-cli/cli-and-completions.md`](./cordis-cli/cli-and-completions.md)         | `src/cli/{mod,parse}.rs`, `src/cli/rt/{mod,helpers}.rs`, `src/completions.rs`                                                  | `CMD_SPECS` table (incl. `inspect`), `lexopt` + `strsim` CLI parser, global options, structural colored help rendering, Bash/Zsh/Fish/PowerShell completions                                                                                           |
| [`ref/cordis-cli/env-yaml-config.md`](./cordis-cli/env-yaml-config.md)                 | `src/env/{mod,dotenv,runtime}.rs`, `src/yaml/{mod,dump,patch}.rs`, `src/config/{mod,interp}.rs`, `src/json_schema.rs`          | `.env` cascade & expansion, `LiveEnv`, `saphyr-parser` YAML parser/dumper/patcher (YAML quoting & server ID dedup), layered config resolution, `${VAR}` interpolation, Draft 2020-12 JSON Schema export                                                |
| [`ref/cordis-cli/include-runtime-ipc.md`](./cordis-cli/include-runtime-ipc.md)         | `src/include/{mod,loader,spawn}.rs`, `src/runtime/{mod,boot,services}.rs`, `src/ipc.rs`                                        | Declarative `Include` reconciler, `NativeRuntime` boot & built-in `@cordisjs/*` services, `WatchDebouncer`, logger rotation, Unix-socket `Supervisor` IPC                                                                                              |
| [`ref/cordis-cli/wasm-signing-trust.md`](./cordis-cli/wasm-signing-trust.md)           | `src/wasm_host/{mod,manifest,policy}.rs`, `src/signing.rs`, `src/trust.rs`                                                     | WASM host bridges (server/http/fs/ssr/template/kv), manifest & sidecar confinement, ML-DSA-65 signing, SLSA provenance & C2SP witness verification, Argon2id+XChaCha20-Poly1305 encrypted keys, TUF trust store                                        |
| [`ref/cordis-cli/builder-dev-hmr.md`](./cordis-cli/builder-dev-hmr.md)                 | `src/builder/{mod,exec,validate}.rs`, `src/dev/{mod,watch}.rs`, `src/hmr/{mod,reload,server,watch}.rs`, `assets/hmr_client.js` | Plugin builder (`run_command_bounded_sync`) & Cargo supply-chain gate, `cordis dev` watch/TTY/ephemeral-signing/HMR-script-injection loop, `WasmHmr` SSE/postcard server, template HMR & browser client                                                |
| [`ref/cordis-cli/commands-scaffold-tests.md`](./cordis-cli/commands-scaffold-tests.md) | `src/commands/{mod,doctor,format,inspect,wit_schema}.rs`, `src/scaffold.rs`, `templates/**`, `tests/**`                        | `check`/`config`/`doctor`/`info`/`inspect`/`graph`/`wit`/`schema`/`manifest`/`add` commands, offline polyglot scaffolding (`templates/shared/` + `CANONICAL_WASI_CLOUD_WIT_FILES`), benchmarks & integration suite (incl. `slsa_and_witness_tests.rs`) |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### Crate File Tree (`crates/cordis-cli/`)

```text
crates/cordis-cli/
├── Cargo.toml                     (95 lines)  — Package manifest, 11 feature flags, target-gated deps, bin+lib targets
├── README.md                      (24 lines)  — Crate overview and quickstart commands
├── assets/
│   └── hmr_client.js             (347 lines)  — Embedded browser SSE HMR client (include_str! in src/hmr/server.rs)
├── src/
│   ├── lib.rs                    (154 lines)  — Crate root, #![forbid(unsafe_code)], module gating, re-exports, constants, shared helpers
│   ├── main.rs                   (302 lines)  — Binary entrypoint (`cordis`), signal handling, supervisor auto-bootstrap, command dispatch
│   ├── cli/                       — CLI option specs, parser, and help formatting (4 files)
│   ├── completions.rs            (483 lines)  — Shell completion script generator
│   ├── env/                       — .env parser, expander, cascade loader, LiveEnv watcher (3 files)
│   ├── yaml/                      — Bounded YAML parser, YAML/JSON dumpers, overlay patch engine (3 files)
│   ├── config/                    — WorkerConfig, layered config resolution, ${VAR} interpolation, feature registry (2 files)
│   ├── json_schema.rs            (212 lines)  — SchemaType -> JSON Schema Draft 2020-12 converter
│   ├── include/                   — Declarative config tree reconciler, group nesting, intercepts, WASM loader (3 files)
│   ├── runtime/                   — NativeRuntime boot, logger, WatchDebouncer, built-in @cordisjs/* services (3 files)
│   ├── ipc.rs                    (505 lines)  — Unix domain socket Supervisor/Worker IPC, heartbeats, restart backoff
│   ├── wasm_host/                 — WASM RPC bridges, manifest/sidecar confinement, trust policy verification (3 files)
│   ├── signing.rs                (930 lines)  — ML-DSA-65 keygen/sign/verify, v1/v2 encrypted secret keys, atomic writes
│   ├── trust.rs                  (443 lines)  — TUF-style signed trust store inspect/add/revoke/rotate/apply
│   ├── builder/                   — Plugin build orchestrator, bounded subprocess runner, Cargo security gate (3 files)
│   ├── dev/                       — `cordis dev` orchestrator, ephemeral dev signing, TTY shortcuts, LAN URL probe (2 files)
│   ├── hmr/                       — WasmHmr reload engine, loopback HTTP/SSE/postcard control server, template HMR (4 files)
│   ├── commands/                  — check, config, doctor (+ --fix), info, inspect, graph, wit, schema (title precedence), manifest (5 files)
│   └── scaffold.rs               — `cordis init` / `create` offline polyglot scaffolder (`CANONICAL_WASI_CLOUD_WIT_FILES`, 13 WIT files)
├── templates/                     — Shared (`templates/shared/{gitignore.tmpl,wasm-rust-toolchain.toml}`) + per-template files (rust-app, wasm-plugin, wasi-http, wasi-cloud)
└── tests/                         — env_expansion_parity.json, perf_bench.rs, suite/{main,common,*_tests}.rs (14 files, incl. `slsa_and_witness_tests.rs`)
```

### Cross-Crate & Cross-Module Communication Map

```text
                       ┌──────────────────┐
                       │   src/main.rs    │ (binary `cordis`)
                       └────────┬─────────┘
                                │ parses args via src/cli/*
          ┌─────────────────────┼─────────────────────┬────────────────────┐
          ▼                     ▼                     ▼                    ▼
  src/commands/*         src/builder/* &        src/runtime/* &       src/signing.rs &
  src/scaffold.rs        src/dev/*              src/ipc.rs            src/trust.rs
  src/completions.rs            │                     │                    │
          │                     ├────► src/hmr/* ◄────┤                    │
          │                     │        (WasmHmr)    │                    │
          ▼                     ▼                     ▼                    │
  src/config/* ◄─── src/yaml/* ◄─── src/env/*   src/include/*              │
  src/json_schema.rs                                  │                    │
                                                      ▼                    ▼
                                               src/wasm_host/* ◄──► cordis-package-wasm
                                                      │             cordis-integrity
                                                      ▼
        cordis-core · cordis-fs · cordis-spec · cordis-logger · cordis-timer
        cordis-server · cordis-http · cordis-ssr · cordis-template · cordis-package-sdk
```

### External Consumers & CI Entrypoints

- **Release binary**: `.github/workflows/release.yml:38` builds `cargo build --locked --release -p cordis-cli --bin cordis`.
- **CI matrix**: `.github/workflows/rust.yml:88` and `package.json:28` explicitly clippy-check `cordis-cli` under `--no-default-features`, default features, and `--all-features`.
- **Example verification**: `examples/scripts/verify-wasm-plugin.sh:114` invokes `cargo run --locked --manifest-path "${REPO_ROOT}/Cargo.toml" -p cordis-cli -- "$@"`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `crates/cordis-cli/Cargo.toml` (Lines 1–95)

- **Lines 1–10 (`[package]`)**: Inherits `version`, `edition`, `rust-version`, `license`, `repository` from workspace; sets `name = "cordis-cli"` and `description`.
- **Lines 12–17 (`[lib]` & `[[bin]]`)**: Exposes library `cordis_cli` (`src/lib.rs`) and binary `cordis` (`src/main.rs`, `required-features = ["runtime"]`).
- **Lines 19–32 (`[features]`)**:
  - `default = ["runtime", "builder", "json", "server", "http", "ssr", "template", "hmr"]` — full-featured CLI out of the box.
  - `runtime` — enables `cordis-core`, `cordis-fs`, `cordis-integrity`, `cordis-logger`, `cordis-package-sdk`, `cordis-package-wasm`, `cordis-timer`, `saphyr-parser`, `tokio`, `url`, `futures-util`, `argon2`, `chacha20poly1305`, `getrandom`, `base64`.
  - `builder = ["runtime", "dep:toml"]` — adds Cargo metadata/manifest validation and `build`/`dev` commands.
  - `json = ["dep:serde_json"]` — enables `--json`, `--format json`, and `cordis schema`.
  - `server = ["runtime", "dep:cordis-server"]` — enables `@cordisjs/server` built-in service and server WASM bridge.
  - `http = ["runtime", "dep:cordis-http"]` — enables `@cordisjs/http` built-in service and HTTP WASM bridge.
  - `ssr = ["runtime", "dep:cordis-ssr"]` — enables `@cordisjs/ssr` built-in service and SSR WASM bridge.
  - `template = ["runtime", "ssr", "dep:cordis-template"]` — enables `@cordisjs/template` and template HMR.
  - `hmr = ["runtime", "server", "json"]` — enables `WasmHmr` and loopback HTTP/SSE/postcard control server.
  - `full-services = ["server", "http", "ssr", "template", "hmr", "builder", "json"]` — convenience aggregate.
  - `cli-minimal = ["runtime"]` — lean runtime-only build without built-in web services or builder.
- **Lines 34–37 (`[dependencies]`)**: Always-on cross-target dependencies: `cordis-spec` (path) and `serde` (workspace). This allows `env` module compilation even on `wasm32` or `--no-default-features`.
- **Lines 39–84 (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`)**: All 11 remaining workspace crates (path deps) plus `argon2`, `base64`, `chacha20poly1305`, `futures-util`, `getrandom`, `lexopt`, `saphyr-parser`, `serde_json` (`features = ["std"]`), `strsim`, `tokio` (`features = ["full"]`), `toml`, `url`. All gated behind `optional = true` and activated by features above.
- **Lines 86–92 (`[dev-dependencies]`)**: `postcard`, `serde_json` (always), plus non-wasm `wat.workspace = true` and `tokio` (`features = ["full", "test-util"]` for `start_paused = true` deterministic time tests).
- **Lines 94–95 (`[lints]`)**: `workspace = true` (inherits `forbid(unsafe_code)`, `warn(unreachable_pub)`, and `clippy::all`).

### 2.2 `crates/cordis-cli/README.md` (Lines 1–24)

Documents the crate's role (`cordis` binary + library), feature-flag matrix, and core subcommand examples (`init`, `dev`, `build`, `run`, `check`, `doctor`, `keygen`, `sign-wasm`, `verify-wasm`, `trust`).

### 2.3 `crates/cordis-cli/src/lib.rs` (Lines 1–154)

- **Lines 1–3**: `#![forbid(unsafe_code)]`, `#![recursion_limit = "256"]`, crate doc comment.
- **Module Tree & Feature Gating (Lines 5–33)**:
  - `pub mod env;` (always compiled — works on `wasm32` and `--no-default-features`).
  - Under `#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]`: `pub mod cli;`, `pub mod commands;`, `pub mod completions;`, `pub mod config;`, `pub mod include;`, `pub mod ipc;`, `#[cfg(feature = "json")] pub mod json_schema;`, `pub mod runtime;`, `pub mod scaffold;`, `pub mod signing;`, `pub mod trust;`, `pub mod wasm_host;`, `pub mod yaml;`, `#[cfg(feature = "builder")] pub mod builder;`, `#[cfg(feature = "builder")] pub mod dev;`, `#[cfg(feature = "hmr")] pub mod hmr;`.
- **Re-exports (Lines 35–103)**:
  - Re-exports key types/functions at crate root so `main.rs`, integration tests, and external callers can import directly from `cordis_cli::*` (including `wasm_host::wasm_bridges`, `env::*`, `cli::*`, `commands::*`, `completions::*`, `config::*`, `include::*`, `ipc::*`, `runtime::*`, `scaffold::*`, `signing::*`, `trust::*`, `yaml::*`, `builder::*`, `dev::*`, `hmr::*`, `json_schema::*`).
  - Re-exports `CANONICAL_CORDIS_PLUGIN_WIT`, `CANONICAL_WASI_CLOUD_WIT_FILES`, `CANONICAL_WASI_CLOUD_WORLD_WIT`, `CANONICAL_WASI_HTTP_PROXY_WIT`, `CANONICAL_WASI_HTTP_WIT_FILES` from `cordis_package_wasm`.
  - Re-exports `encode_postcard`, `decode_postcard` from `cordis_package_wasm` and `read_bounded_bytes`, `read_bounded_string` from `cordis_fs`.
- **Crate Constants (Lines 79–128)**:
  - `CORDIS_VERSION: &str = env!("CARGO_PKG_VERSION")`
  - `CORDIS_PLUGIN_WIT_V1_0_0: &str = CANONICAL_CORDIS_PLUGIN_WIT` (alias for `cordis:plugin@1.0.0`)
  - `SUPPORTED_WIT_WORLDS: &[&str] = &["plugin", "wasi-http", "wasi-cloud"]`
  - `DEFAULT_WIT_WORLD: &str = "plugin"`
  - `DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2"`
  - `SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasi-http, wasi-cloud"`
  - `GROUP_NAME: &str = "cordis:group"`
  - `REDACTED_VALUE: &str = "[REDACTED]"`
  - `WASM_POLICY_STATUS: &str = "WASM-only (.wasm); native dynamic libraries (.so/.dylib/.dll/.node) are forbidden"`
  - `DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk"` / `DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk"`
  - `DEFAULT_DEV_DEBOUNCE_MS: u64 = 150`, `DEFAULT_DEV_PORT_FALLBACK_RANGE: u16 = 20`
  - `DEFAULT_WATCH_MAX_PENDING: usize = 256`, `DEFAULT_MAX_PENDING: usize = 256`, `DEFAULT_CHANNEL_CAPACITY: usize = 256`
  - File/payload caps: `MAX_CONFIG_FILE_BYTES` (4 MiB), `MAX_WASM_FILE_BYTES` (64 MiB), `MAX_SIGNATURE_FILE_BYTES` (64 KiB), `MAX_MANIFEST_FILE_BYTES` (1 MiB), `MAX_CMD_OUTPUT_BYTES` (1 MiB).
  - HMR constants: `HMR_CLIENT_ROUTE` (`"/__cordis_hmr/client.js"`), `HMR_EVENTS_ROUTE` (`"/__cordis_hmr/events"`), `HMR_RELOAD_ROUTE` (`"/__cordis_hmr/reload"`), `HMR_SESSION_COOKIE_NAME` (`"cordis_hmr_session"`), `JS_CONTENT_TYPE`, `POSTCARD_CONTENT_TYPE`, `MAX_HMR_SSE_SUBSCRIBERS` (64), `MAX_HMR_RELOAD_PATHS` (64), `MAX_HMR_RELOAD_PATH_LEN` (4096).
- **Shared Helpers (Lines 130–154)**:
  - `pub(crate) fn ensure<E>(cond: bool, err: impl FnOnce() -> E) -> Result<(), E>` — concise boolean guard used pervasively across the crate.
  - `pub(crate) async fn blocking<T, E>(f: impl FnOnce() -> Result<T, E> + Send + 'static, join_err: impl FnOnce(tokio::task::JoinError) -> E) -> Result<T, E>` — offloads blocking filesystem/crypto/build work to Tokio's blocking pool with unified `JoinError` mapping.
  - `pub(crate) fn now_epoch_ms() -> u64` — monotonic-safe `SystemTime::now()` to milliseconds since Unix epoch (saturating to `0` on clock skew).

### 2.4 `crates/cordis-cli/src/main.rs`

- **`main()`**: Builds a multi-threaded Tokio runtime (`Builder::new_multi_thread().enable_all()`), collects `std::env::args().skip(1)`, awaits `run_cli(&args)`, and calls `std::process::exit(code)`.
- **Error formatting (`eprint_red_prefix`, `die`, `fail_cli`)**: Formats fatal and CLI-parse errors with optional ANSI red prefixes to `stderr`; colored help output is rendered structurally by `src/cli/mod.rs` (`show_command_list` / `show_command_help`).
- **`install_termination_signals()`**: Async helper that resolves on `Ctrl+C` (all platforms) or `SIGTERM` (Unix), used by `run`, `dev`, `build --watch`, and `start`.
- **`is_supervised_worker()`**: Returns `true` when `CORDIS_IPC_SOCKET` is set in the process environment, preventing recursive supervisor spawning.
- **`try_run_with_supervisor(cfg: &WorkerConfig, raw_args: &[String])`**:
  - Only activates when `!cfg.in_process && !is_supervised_worker()` and on Unix (`#[cfg(unix)]`).
  - Reconstructs child argv from `std::env::current_exe()` and `raw_args`, builds `SupervisorConfig` (restart backoff, heartbeat timeout, max restarts), and delegates to `Supervisor::run` with termination/SIGHUP handling.
- **`run_cli(raw_args: &[String]) -> i32`**:
  1. Calls `extract_global_options(raw_args)` to peel off `-C/--cwd`, `-q/--quiet`, `-v/--verbose`, `--color`, `-h/--help`, `-V/--version`.
  2. Applies `std::env::set_current_dir` when `--cwd` is specified.
  3. Calls `parse_args(&remaining, WorkerConfig::default())` (powered by `lexopt` + `strsim` suggestions) to produce a `Command`.
  4. Dispatches every `Command` variant:
     - `Help` / `CommandHelp` / `Version` — prints structurally styled help from `src/cli/mod.rs` or `cordis <version>`.
     - `Run` / `Start` — checks `try_run_with_supervisor` first; otherwise boots `NativeRuntime`, optionally attaches `SupervisedWorker` IPC heartbeat loop if `CORDIS_IPC_SOCKET` is present, waits for termination signal, and shuts down cleanly.
     - `Dev` (feature `builder`) — invokes `cordis_cli::dev::run_dev` (including dev HMR script injection).
     - `Build` (feature `builder`) — invokes `cordis_cli::builder::run_build`.
     - `Check`, `Config`, `Doctor`, `Graph`, `Info`, `Inspect`, `Manifest`, `Wit`, `Schema`, `Add` — invokes `cordis_cli::commands::*`, formatting stdout/stderr according to `CliOutputOptions` and `--json`.
     - `Init` — invokes `cordis_cli::scaffold::run_scaffold_with_args`.
     - `Keygen`, `Key`, `SignWasm`, `VerifyWasm` — invokes `cordis_cli::signing::*` (including SLSA provenance and C2SP witness support).
     - `Trust` — invokes `cordis_cli::trust::*`.
     - `Completions` — prints `cordis_cli::completions::generate_completions(shell)`.
  5. Maps errors to exit code `1` (or `2` for CLI parse errors), printing ANSI-red `error:` when stderr color is active.

---

## Part 3 — Consolidated Exaggerated / Redundant Code Findings (Crate-Root)

Most crate-root and submodule findings from the initial audit have been resolved on `main`:

- **Resolved**: Removed duplicate constant aliases (`CORDIS_PLUGIN_WIT_V1_0_0`, `DEFAULT_MAX_PENDING`), replaced ad-hoc help colorization with structural rendering in `src/cli/mod.rs`, added `OptSpec::takes_value()`, removed `WARM_OBJECT_HASH_SEED`, removed `SseEventBody`, extracted `build_v2_aad`, unified bounded subprocess execution via `run_command_bounded_sync`, deduplicated shared scaffold templates into `templates/shared/{gitignore.tmpl,wasm-rust-toolchain.toml}`, and unified ledger checkpoint signing/output (`sign_and_write_ledger_checkpoint`) and trust-store path merge loops (`merge_trust_stores_from_paths`) in `src/signing.rs`.

1. **`crates/cordis-cli/Cargo.toml` — Intentional dual `serde_json` dependency entry**
   - `serde_json` is declared with `features = ["std"]` under `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` (optional via `json`) and again under `[dev-dependencies]` so `--no-default-features` tests can still parse `env_expansion_parity.json`.
