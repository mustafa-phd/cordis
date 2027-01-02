# `crates/cordis-cli` — Commands, Project Scaffolder, Templates & Test Suite Reference

Line-by-line reference documentation for `src/commands/{mod,doctor,format,run_wasm,store,wit_schema}.rs`, `src/scaffold/` (`mod.rs`, `templates.rs`), `templates/` (5 starter templates), and `tests/` (18 suite files + benchmarks).

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

| File / Directory                                         |    Lines | Role                                                                                                                                                                                                                                                                                                                | Communicates With                                                                                                                                                                         |
| -------------------------------------------------------- | -------: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/commands/mod.rs`                                    |      408 | `run_check`, `check_yaml_content`, `run_config` (with `--key`, `--origins`, `--diff`, `--reveal`, YAML/JSON/Postcard), `try_collect_info`, `build_dependency_graph[_from_value]`, report/diagnostic types (`CheckReport`, `DoctorReport`, `InfoReport`, `DependencyGraphSnapshot`, `ConfigOutput`, `CommandOutput`) | Called by `src/main.rs`; uses `config`, `env`, `yaml`, `runtime`, `wasm_host`, `include`, `signing`                                                                                       |
| `src/commands/doctor.rs`                                 |      252 | `run_doctor` — multi-pass diagnostic runner checking `.env`, compiled features, `cordis.yml` & service/manifest validity, plugin build toolchains, trust store, and confined `.wasm` headers/signatures; implements `--fix` and `--dry-run` (install Rust target, build missing plugin, sign missing `.wasm.sig`)   | Calls `src/builder::{check_plugin_build_toolchains, install_rust_wasm_target, build_plugin_for_doctor_async}`, `src/signing::run_sign_wasm`, `src/wasm_host::verify_wasm_bundle_envelope` |
| `src/commands/format.rs`                                 |      131 | Text/JSON/DOT/Mermaid/Postcard formatters: `format_report_json`, `format_info`, `format_dependency_graph`, `format_check_report`, `format_doctor_report`                                                                                                                                                            | Re-exported by `src/commands/mod.rs` and used by `src/main.rs`                                                                                                                            |
| `src/commands/wit_schema.rs`                             |      177 | `resolve_wit_contract[_for_world]`, `run_wit_for_world[_output]`, `export_config_json_schema`, `export_schema_type_json_schema`, `run_schema[_file][_output]`, `run_manifest[_output]` (`compile`, `inspect`, `validate`)                                                                                           | Uses `src/json_schema.rs`, `src/wasm_host`, `src/signing::write_file_atomic`, `cordis_package_wasm` canonical WIT constants                                                               |
| `src/scaffold/`                                          | 2 files  | `BuiltinTemplate` (`RustApp`, `WasmPlugin`, `WasiHttp`, `WasiCloud`, `WasiMessagingHandler`), `CreateArgs`, `ScaffoldOptions`, `run_scaffold_with_args[_reader]`, `to_valid_cargo_name`, `validate_template_rel_path`, `ensure_safe_overwrite_target`, `prepare_dir`, `write_template_files` (nofollow + rollback on error) | Embeds all files from `templates/` via `include_str!` + canonical WIT constants; invoked by `cordis init` / `create`                                                                      |
| `templates/{rust-app,wasm-plugin,wasi-http,wasi-cloud,wasi-messaging-handler}/` | 5 templates | Offline project starter templates targeting Rust `1.100.1` / Edition 2024 with `{{project_name}}` and `{{crate_name}}` placeholders                                                                                                                                                                           | Embedded at compile time in `src/scaffold/templates.rs`                                                                                                                                   |
| `tests/fixtures/env_expansion_parity.json`               |       49 | Shared JSON fixture verifying `.env` cascade precedence, empty process-env shadowing, and `${VAR:-default}` / `\$` expansion                                                                                                                                                                                        | Loaded by `tests/suite/env_tests.rs:221`                                                                                                                                                  |
| `tests/perf_bench.rs`                                    |      470 | `#[ignore]` micro-benchmark suite covering 19 CLI/env/YAML/config/command hot paths + template HMR, signed WASM HMR, and SSE encoding                                                                                                                                                                               | Uses `../../../tests/common_bench.rs`, `common_temp_dir.rs`, `common_wat.rs`                                                                                                              |
| `tests/suite/main.rs` & `common.rs`                      | 27 + 698 | Unified integration test binary harness, `TestProject` builder, `mt_test!` macro, `HmrTestClient`, `SseBodyStream`, `wasm_helpers`, `spawn_dev_with_port_retry`                                                                                                                                                     | Shared across all 9 `tests/suite/*_tests.rs` modules                                                                                                                                      |
| `tests/suite/*_tests.rs` (9 files)                       |   19,757 | 379 integration tests covering every CLI feature, security boundary, and regression                                                                                                                                                                                                                                 | Executed via `cargo test -p cordis-cli`                                                                                                                                                   |

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/commands/mod.rs` (Lines 1–408)

- **`run_check(o: &CheckOptions, penv)` (Lines 218–248)**:
  - Resolves mode & `.env`, loads `cordis.yml` (falling back to raw YAML parse if `.env` failed so syntax errors are still reported), runs `check_config_value` (build configs, forbidden native extensions even on disabled plugins, WASM manifest/config/WASI-HTTP routes/intercepts, built-in `@cordisjs/*` service configs), and verifies confined `.wasm` file existence/headers for both config plugins and `--wasm` extras.
- **`run_config(o: &ConfigOptions, penv)` (Lines 249–277)**:
  - Resolves active config; if `--diff <mode>` is set, resolves the target mode config and computes `diff_resolved_configs` (`from_mode`, `to_mode`, `added`, `removed`, `changed`, optionally with `origin`/`env_origin`).
  - Redacts sensitive keys via `redact_config_value` unless `--reveal` is passed.
  - Supports `--origins` (leaf map with `{ value, origin }`), `--key <path>`, and YAML/JSON/Postcard encoding.
- **`try_collect_info` & `build_info_report` (Lines 150–154, 383–397)**: Reports CLI version, config path, effective mode, log level (CLI → config `log_level`/`logLevel`/`logger.level` → `"info"`), `WASM_POLICY_STATUS`, compiled features, and deduplicated loaded `.env` files.
- **`build_dependency_graph[_from_value]` (Lines 155–179)**: Builds `DependencyGraphSnapshot { nodes, edges }` rooted at `"root"` with edges to every enabled plugin `id` (or `name`).

### 2.2 `src/commands/doctor.rs` (Lines 1–252)

- **`run_doctor(o, penv_opt, base_opt)` (Lines 3–28)**:
  - Pass 1 (`run_doctor_pass`, lines 86–251): Runs checks for `env`, `features` (warns if optional services/HMR are compiled out), `config`, `manifest:*`, `service:*`, `toolchain:*` (under `builder`), `trust-store`, and `plugin:*` (confinement, component header, strict/permissive ML-DSA-65 signature verification).
  - Records `PlannedDoctorFix` items when `o.fix` is true:
    - `InstallRustTarget(src, target)` — deduplicated by target triple.
    - `BuildPlugin(pid, cfg)` — when a `.wasm` file is missing and matches a `source:` build entry.
    - `SignPlugin(wasm_path, sign_key_path, plugin_name)` — **only** on `MissingSignature` when `sign_key:` is configured; explicitly **refuses** to auto-re-sign corrupted or tampered signatures (line 235).
  - If `o.dry_run`, converts planned fixes to `DoctorFixStatus::Planned` without mutating disk.
  - Otherwise executes fixes (`execute_doctor_fixes`, spawning a dedicated `"cordis-doctor-fix"` OS thread if already inside a Tokio runtime to avoid nested `block_on` panics) and runs Pass 2 to return a refreshed `DoctorReport`.

### 2.3 `src/commands/format.rs` (Lines 1–131) & `src/commands/wit_schema.rs` (Lines 1–177)

- **`format.rs`**:
  - `format_dependency_graph` supports `GraphFormat::Postcard` (binary), `GraphFormat::Dot` (Graphviz `digraph cordis`), and `GraphFormat::Mermaid` (`graph TD`, omitting redundant standalone node lines for already-connected nodes, escaping quotes/backslashes via `push_quoted_escaped`).
  - `format_check_report` and `format_doctor_report` pre-size `String` buffers and emit aligned `[PASS]`/`[WARN]`/`[FAIL]` tags, hints, fix commands, and summary counts.
- **`wit_schema.rs`**:
  - `resolve_wit_contract_for_world`: Maps `("plugin", "1.0.0"|"1.0")`, `("wasi-http", "0.2.0"|"0.2")`, and `("wasi-cloud", "0.1.0"|"0.1")` to canonical WIT strings; `run_wit_for_world_output` writes single-file (`plugin`) or full multi-file `wit/deps/...` trees (`wasi-http`, `wasi-cloud`) atomically.
  - `run_schema[_file]_output`: Exports built-in service/root schemas or arbitrary `SchemaType` JSON files via `src/json_schema.rs` (gated on `json` feature).
  - `run_manifest_output`: Compiles YAML/JSON manifests to `.manifest.postcard` (`default_manifest_output_path`), inspects, or validates manifests (text or JSON).

### 2.4 `src/scaffold/` (`mod.rs`, `templates.rs`) & `templates/` (5 Templates)

- **Built-in Templates (`META`, Lines 53–89)**:
  1. **`rust-app`** (8 files): `rust-toolchain.toml`, `Cargo.toml.tmpl`, `cordis.yml`, `src/lib.rs`, `src/main.rs`, `tests/health_tests.rs`, `gitignore.tmpl`, `README.md`. Demonstrates fiber-scoped `/health` route on `cordis-server` returning binary `postcard` `HealthPayload`.
  2. **`wasm-plugin`** (7 files + embedded `wit/cordis-plugin.wit`): `cordis:plugin@1.0.0` guest using `cordis-package-sdk` (`CordisPlugin`, `provide`, `on_dispose`, `emit`) and `postcard`.
  3. **`wasi-http`** (7 files + 3 canonical `wasi:http` WIT files): `wasi:http/proxy` guest with `cordis_package_sdk::wasi_http::{HttpHandler, Request, Response}` and declarative `routes:` in `cordis.yml`.
  4. **`wasi-cloud`** (7 files + 6 canonical `cordis:wasi-cloud` WIT files): WASI Cloud guest exercising `wasi_cloud::{config, kv, logging}` with `allowed_kv_stores` and `allowed_variables`.
- **Safety & Atomicity**:
  - `to_valid_cargo_name` normalizes arbitrary project names into valid Cargo crate names (prefixing `cordis-` if leading digit, defaulting to `"cordis-app"`).
  - `validate_template_rel_path` forbids NUL, `\`, traversal, absolute paths, and `.git`.
  - `ensure_safe_overwrite_target` refuses to overwrite `cwd` or any ancestor of `cwd` (`cordis_fs::canonicalize_confined`).
  - `prepare_dir` and `write_template_files` use `cordis_integrity::fs_confinement` (`open_path_nofollow`, `open_dir_leaf_nofollow`, `open_leaf_nofollow_in_dir`, `step_or_create_dir_status`, `create_temp_file`) to prevent symlink races; on any write failure, `write_template_files` rolls back every newly created file and directory in reverse order (lines 270–274).

### 2.5 `tests/` Suite Inventory (379 Tests + 3 Benchmark Entrypoints)

| File                                               | Lines |           Tests | Coverage                                                                                                                                                                   |
| -------------------------------------------------- | ----: | --------------: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tests/suite/build_dev_and_presets_tests.rs`       | 2,299 |              35 | `build`/`dev`, TTY shortcuts, custom `CARGO_TARGET_DIR`, polyglot decoder invariants, canonical WIT 1.0.0 parity, env scrubbing, auto-trust, HMR dev E2E                   |
| `tests/suite/cli_and_scaffold_tests.rs`            | 2,066 |              40 | Help, completions, global options, flag clustering, subprocess exit codes, `discover_config_path`, docs-vs-`CMD_SPECS` parity, `scaffold` interactive/EOF/symlink/rollback |
| `tests/suite/config_and_diagnostics_tests.rs`      | 2,880 |              71 | YAML security limits, overlays/patches & O(1) ID index stress, `${VAR}` interp, prefixed env binding, `--config` overrides, origins/diff/redaction, Cargo confinement gate |
| `tests/suite/env_tests.rs`                         | 1,554 |              39 | Dotenv diagnostics, `env_expansion_parity.json` fixture, operators/escaping/cycles/caps, sensitive & dangerous key filters, symlink confinement                            |
| `tests/suite/hmr_and_bridges_tests.rs`             | 3,186 |              43 | HMR protocol, SSE subscriber caps & CSRF/loopback auth, template HMR across isolated/grouped/reloaded services, WASM rollback, `SsrBridge`, doctor toolchain probes        |
| `tests/suite/runtime_and_supervisor_tests.rs`      | 2,053 |              40 | Logger rotation/pruning, `WatchDebouncer` limits, atomic `std:env` reload, deferred dev boot, capability ceiling, Unix `Supervisor` IPC heartbeats/signals/backoff         |
| `tests/suite/signing_roles_and_manifests_tests.rs` |   946 |              25 | Role separation of duties, sidecar manifest binding, tamper/rename rejection, ephemeral dev key scoping, detached-sig overlay immutability, query/fragment specifiers      |
| `tests/suite/trust_and_encrypted_keys_tests.rs`    | 1,016 |              11 | Full TUF trust store lifecycle (`inspect`/`add`/`revoke`/`rotate`/`apply`), v2 Argon2id+XChaCha20-Poly1305 & v1 compat, CI `--key-env`/stdin, `cordis key` subcommands     |
| `tests/suite/wasm_runtime_and_bridges_tests.rs`    | 3,771 |              75 | Declarative WASM manifest/config validation, confinement, signed sidecar rules, server/http/fs/kv/ssr/template RPC bridges, streaming abort & re-entrant slot resolution   |
| `tests/perf_bench.rs`                              |   470 | 3 (`#[ignore]`) | `run_perf_benchmarks` (19 micro-benchmarks), `run_hmr_perf_benchmarks`, `run_hmr_sse_perf_benchmark`                                                                       |

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`src/commands/format.rs:14–33` vs `src/yaml/dump.rs` — Duplicated quote-escaping loop**
   - **Finding**: `push_quoted_escaped` in `commands/format.rs` implements a custom byte-scanning double-quote/backslash escaper used only for DOT and Mermaid node IDs. It is clean and fast, though `format_dependency_graph` passes `escape_backslash = false` for DOT (lines 62, 67, 69), which means a plugin ID containing a trailing backslash (`foo\`) would produce an unescaped `\"` terminator in Graphviz DOT output.
   - **Recommendation**: Pass `escape_backslash = true` for DOT as well as Mermaid so backslashes inside quoted Graphviz identifiers are properly escaped.

2. **`src/scaffold/mod.rs` — `normalize_target_path` duplicates lexical path normalization**
   - **Finding**: `normalize_target_path` manually collapses `.` and `..` components, duplicating lexical normalization logic already present in `cordis-fs`.
   - **Recommendation**: Reuse a shared lexical path normalization helper from `cordis-fs` to keep path-handling semantics uniform across `scaffold`, `builder`, and `wasm_host`.

3. **`templates/*/gitignore.tmpl` & `templates/*/rust-toolchain.toml` — Duplicated identical template boilerplate**
   - **Finding**: All 4 `gitignore.tmpl` files are byte-for-byte identical (`/target`, `*.ml-dsa-65.sk`, `*.wasm.sig`), and the 3 WASM templates (`wasm-plugin`, `wasi-http`, `wasi-cloud`) share identical `rust-toolchain.toml` files.
   - **Recommendation**: Keep per-template directories if standalone inspection of each template folder is desired, or share a single `templates/_common/gitignore.tmpl` and `templates/_common/rust-toolchain-wasm.toml` via `common_tpl_files!` to avoid 4× edits when bumping `rust-toolchain.toml`.
