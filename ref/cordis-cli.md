# `crates/cordis-cli` Reference Index & Crate Overview

Complete line-by-line reference documentation for `crates/cordis-cli`, the unified CLI binary (`cordis`) and orchestration library (`cordis_cli`) that ties together every Cordis workspace crate.

## Submodule Documentation Index

Because `crates/cordis-cli` spans 116 files (64 source files in `src/`, 1 browser asset, shared + 5 per-template scaffold sets, and 19 test/benchmark files), detailed line-by-line references are organized into six focused companion documents:

| Document                                                                               | Covered Source Files                                                                                                           | Scope                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`ref/cordis-cli/cli-and-completions.md`](./cordis-cli/cli-and-completions.md)         | `src/cli/{mod,parse}.rs`, `src/cli/rt/{mod,helpers,options,parse_core,parse_oci,parse_trust}.rs`, `src/completions.rs`         | `CMD_SPECS` table (incl. `inspect`, `run-wasm`, `store`, `oci`, `trust`), `lexopt` + `strsim` CLI parser, global options, structural colored help rendering, Bash/Zsh/Fish/PowerShell completions                                                      |
| [`ref/cordis-cli/env-yaml-config.md`](./cordis-cli/env-yaml-config.md)                 | `src/env/{mod,dotenv,runtime}.rs`, `src/yaml/{mod,dump,patch}.rs`, `src/config/{mod,interp}.rs`, `src/json_schema.rs`          | `.env` cascade & expansion, `LiveEnv`, `saphyr-parser` YAML parser/dumper/patcher (YAML quoting & server ID dedup), layered config resolution, `${VAR}` interpolation, Draft 2020-12 JSON Schema export                                                |
| [`ref/cordis-cli/include-runtime-ipc.md`](./cordis-cli/include-runtime-ipc.md)         | `src/include/{mod,loader,spawn}.rs`, `src/runtime/{mod,boot,cli_service,in_memory_sql,services}.rs`, `src/ipc.rs`              | Declarative `Include` reconciler, `NativeRuntime` boot & built-in `@cordisjs/*` services (`std:cli` `CliService`, `InMemorySqlBackend`), `WatchDebouncer`, logger rotation, Unix-socket `Supervisor` IPC                                               |
| [`ref/cordis-cli/wasm-signing-trust.md`](./cordis-cli/wasm-signing-trust.md)           | `src/wasm_host/{mod,manifest,policy}.rs`, `src/signing/{mod,envelope,ledger,policy,wasm}.rs`, `src/trust.rs`, `src/oci/{mod,auth}.rs`, `src/oci/client/{mod,commands,transport}.rs` | WASM host bridges, manifest & sidecar confinement, ML-DSA-65 signing, SLSA provenance & C2SP witness verification, Argon2id+XChaCha20-Poly1305 encrypted keys, TUF trust store, OCI registry auth & pull/push client |
| [`ref/cordis-cli/builder-dev-hmr.md`](./cordis-cli/builder-dev-hmr.md)                 | `src/builder/{mod,exec,validate}.rs`, `src/dev/{mod,watch}.rs`, `src/hmr/{mod,reload,server,watch}.rs`, `assets/hmr_client.js` | Plugin builder (`run_command_bounded_sync`) & Cargo supply-chain gate, `cordis dev` watch/TTY/ephemeral-signing/HMR-script-injection loop, `WasmHmr` SSE/postcard server, template HMR & browser client                                                |
| [`ref/cordis-cli/commands-scaffold-tests.md`](./cordis-cli/commands-scaffold-tests.md) | `src/commands/{mod,doctor,format,inspect,run_wasm,store,wit_schema}.rs`, `src/scaffold/{mod,fs_ops,git_fetch,templates,yaml_merge}.rs`, `templates/**`, `tests/**` | `check`/`config`/`doctor`/`info`/`inspect`/`run-wasm`/`store`/`graph`/`wit`/`schema`/`manifest`/`add` commands, offline+git polyglot scaffolding (incl. `wasi-messaging-handler`), benchmarks & integration suite (18 suite modules) |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### Crate File Tree (`crates/cordis-cli/`)

```text
crates/cordis-cli/
├── Cargo.toml                     — Package manifest, 10 feature flags, target-gated deps, bin+lib targets
├── README.md                      — Crate overview and quickstart commands
├── assets/
│   └── hmr_client.js              — Embedded browser SSE HMR client (include_str! in src/hmr/server.rs)
├── src/                           (64 files)
│   ├── lib.rs                     — Crate root, #![forbid(unsafe_code)] (no #![recursion_limit]), module gating, re-exports, constants, shared helpers
│   ├── main.rs                    — Binary entrypoint (`cordis`), #![forbid(unsafe_code)] (no #![recursion_limit]), signal handling, supervisor auto-bootstrap, command dispatch
│   ├── cli/                       — Split CLI option specs, parser, help formatting, and rt/{mod,helpers,options,parse_core,parse_oci,parse_trust}.rs (8 files)
│   ├── completions.rs             — Shell completion script generator
│   ├── env/                       — .env parser, expander, cascade loader, LiveEnv watcher (3 files)
│   ├── yaml/                      — Bounded YAML parser, YAML/JSON dumpers, overlay patch engine (3 files)
│   ├── config/                    — WorkerConfig, layered config resolution, ${VAR} interpolation, feature registry (2 files)
│   ├── json_schema.rs             — SchemaType -> JSON Schema Draft 2020-12 converter
│   ├── include/                   — Declarative config tree reconciler, group nesting, intercepts, WASM loader (3 files)
│   ├── runtime/                   — NativeRuntime boot, logger, WatchDebouncer, built-in @cordisjs/* services, std:cli (`cli_service.rs`), `in_memory_sql.rs` (5 files)
│   ├── ipc.rs                     — Unix domain socket Supervisor/Worker IPC, heartbeats, restart backoff
│   ├── oci/                       — Split OCI registry client: mod.rs, auth.rs, client/{mod,commands,transport}.rs (5 files)
│   ├── wasm_host/                 — WASM RPC bridges, manifest/sidecar confinement, trust policy verification (3 files)
│   ├── signing/                   — Split ML-DSA-65 signing/verification: mod.rs, envelope.rs, ledger.rs, policy.rs, wasm.rs (5 files)
│   ├── trust.rs                   — TUF-style signed trust store inspect/add/revoke/rotate/apply
│   ├── builder/                   — Plugin build orchestrator, bounded subprocess runner, Cargo security gate (3 files)
│   ├── dev/                       — `cordis dev` orchestrator, ephemeral dev signing, TTY shortcuts, LAN URL probe (2 files)
│   ├── hmr/                       — WasmHmr reload engine, loopback HTTP/SSE/postcard control server, template HMR (4 files)
│   ├── commands/                  — check, config, doctor (+ --fix), format, info, inspect, run_wasm, store, graph, wit, schema, manifest (7 files)
│   └── scaffold/                  — Split `cordis init`/`create` scaffolder: mod.rs, fs_ops.rs, git_fetch.rs, templates.rs, yaml_merge.rs (5 files)
├── templates/                     — Shared (`templates/shared/`) + 5 per-template sets (rust-app, wasm-plugin, wasi-http, wasi-cloud, wasi-messaging-handler)
└── tests/                         — env_expansion_parity.json, perf_bench.rs, suite/{main,common,*_tests}.rs (18 suite files incl. oci_tests, run_wasm_tests, tuf_cli_and_oci_tests, wasi_secrets_cli_tests)
```

### Cross-Crate & Cross-Module Communication Map

```text
                       ┌──────────────────┐
                       │   src/main.rs    │ (binary `cordis`)
                       └────────┬─────────┘
                                │ parses args via src/cli/*
          ┌─────────────────────┼─────────────────────┬────────────────────┐
          ▼                     ▼                     ▼                    ▼
  src/commands/*         src/builder/* &        src/runtime/* &       src/signing/* &
  src/scaffold/*         src/dev/*              src/ipc.rs            src/trust.rs & src/oci/*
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

### 2.1 `crates/cordis-cli/Cargo.toml`

- **`[package]`**: Inherits `version`, `edition`, `rust-version`, `license`, `repository` from workspace; sets `name = "cordis-cli"` and `description`.
- **`[[bin]]`**: Exposes binary `cordis` (`src/main.rs`, `required-features = ["builder"]`) alongside library `cordis_cli` (`src/lib.rs`).
- **`[features]`**:
  - `default = ["runtime", "builder", "full-services", "json"]` — full-featured CLI out of the box.
  - `json = ["runtime", "dep:serde_json", "cordis-http?/json", "cordis-logger?/json", "cordis-server?/json", "cordis-ssr?/json"]` — propagates optional JSON support across the CLI and enabled web/logger crates.
  - `runtime` — enables `cordis-core`, `cordis-fs` (`local`), `cordis-integrity/{pqc,ledger,attestation,c2sp}`, `cordis-logger`, `cordis-spec`, `cordis-package-wasm/{host,wasi-cloud,bridges}`, `argon2`, `base64`, `chacha20poly1305`, `futures-util`, `getrandom`, `saphyr-parser`, `tokio`, `url`.
  - `builder = ["runtime", "dep:serde_json", "dep:toml"]` — adds Cargo metadata/manifest validation and `build`/`dev` commands.
  - `full-services = ["runtime", "server", "http", "timer", "ssr", "template", "hmr"]` — convenience aggregate.
  - `server`, `http`, `timer`, `ssr` (`cordis-ssr/runtime`), `template` (`ssr`, `cordis-package-wasm/bridge-template`), `hmr` (`cordis-server`, `bridge-server`, `serde_json`).
- **`[dependencies]`**: Always-on cross-target dependencies: `cordis-integrity` (`default-features = false, features = ["std"]`), `lexopt`, `serde` (`std`), `strsim`.
- **`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`**: Optional workspace crates + `argon2`, `base64`, `chacha20poly1305`, `futures-util`, `getrandom`, `saphyr-parser`, `serde_json` (`std`), `tokio` (scoped features: `io-util`, `macros`, `net`, `process`, `rt`, `rt-multi-thread`, `signal`, `sync`, `time`), `toml`, `url`.
- **`[dev-dependencies]`**: `cordis-fs` (`memory`), `postcard`, `serde_json` (unconditional for `--no-default-features` tests), plus native `cordis-package-sdk` (`default-features = false`), `tokio` (`test-util`), `wat`.
- **`[lints]`**: `workspace = true` (inherits `forbid(unsafe_code)`, `warn(unreachable_pub)`, and `clippy::all`).

### 2.2 `crates/cordis-cli/README.md`

Documents the crate's role (`cordis` binary + library), feature-flag matrix, and core subcommand examples (`init`, `dev`, `build`, `run`, `check`, `doctor`, `keygen`, `sign-wasm`, `verify-wasm`, `trust`).

### 2.3 `crates/cordis-cli/src/lib.rs`

- **Crate attributes**: `#![forbid(unsafe_code)]` only (redundant `#![recursion_limit]` was removed from both `src/lib.rs` and `src/main.rs`).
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

- **Resolved**: Removed duplicate constant aliases (`CORDIS_PLUGIN_WIT_V1_0_0`, `DEFAULT_MAX_PENDING`), replaced ad-hoc help colorization with structural rendering in `src/cli/mod.rs`, added `OptSpec::takes_value()`, removed `WARM_OBJECT_HASH_SEED`, removed `SseEventBody`, extracted `build_v2_aad`, unified bounded subprocess execution via `run_command_bounded_sync`, deduplicated shared scaffold templates into `templates/shared/{gitignore.tmpl,wasm-rust-toolchain.toml}`, and unified ledger checkpoint signing/output (`sign_and_write_ledger_checkpoint`) and trust-store path merge loops (`merge_trust_stores_from_paths`) in `src/signing/`.

1. **`crates/cordis-cli/Cargo.toml` — Intentional dual `serde_json` dependency entry**
   - `serde_json` is declared with `features = ["std"]` under `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` (optional via `json`) and again under `[dev-dependencies]` so `--no-default-features` tests can still parse `env_expansion_parity.json`.
