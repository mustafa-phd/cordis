# `crates/cordis-cli` — Env, YAML, Config & JSON Schema Reference

Line-by-line reference documentation for `src/env/{mod,dotenv,runtime}.rs` (825 lines), `src/yaml/{mod,dump,patch}.rs` (654 lines), `src/config/{mod,interp}.rs` (825 lines), and `src/json_schema.rs` (212 lines).

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

| File                   | Lines | Role                                                                                                                                                                                                                                                              | Communicates With                                                                                                       |
| ---------------------- | ----: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `src/env/mod.rs`       |   373 | Public env API, `EnvLoadOptions`, `EnvError`, `LoadedEnv`, `EnvValueSource`, `CliEnvResult`, cascade loader (`load_env_with_reader`, `load_cli_env_for_config`), `is_sensitive_key`, `is_dangerous_env_key`, `resolve_effective_mode`, `resolve_base_process_env` | Always compiled (even `--no-default-features` / `wasm32`); used by `config`, `runtime`, `builder`, `dev`, `commands`    |
| `src/env/dotenv.rs`    |   307 | Zero-regex `.env` parser (`parse_dotenv_with_diagnostics`) and linear-time variable expander (`expand_env`, `expand_template`) with cycle detection, tainting, depth/byte caps                                                                                    | Called by `src/env/mod.rs` and `src/config/interp.rs` (`expand_template` hook)                                          |
| `src/env/runtime.rs`   |   145 | `LiveEnv` (atomic `ArcSwap`-style / `RwLock` live env snapshot with subscriber callbacks), `EnvWatchGuard` (RAII watcher + unsub container), `FsFileReader` (confined bounded file reader via `cordis-fs`)                                                        | Used by `src/runtime/boot.rs`, `src/dev/{mod,watch}.rs`, `src/include/*`                                                |
| `src/yaml/mod.rs`      |   324 | `saphyr-parser`-based bounded YAML parser (`parse_yaml`, `parse_yaml_with_limits`) -> `YamlDocument { value: ConfigValue, errors: Vec<YamlError> }`, `validate_mode_name`, `resolve_overlay_paths`                                                                | Uses `saphyr-parser` and `cordis_spec::value::{ConfigValue, ConfigObject}`; called by `config`, `commands`, `wasm_host` |
| `src/yaml/dump.rs`     |   137 | Deterministic YAML emitter (`dump_yaml`) and JSON emitter (`dump_json`, `#[cfg(feature = "json")]`) preserving key insertion order                                                                                                                                | Called by `src/commands/mod.rs` (`cordis config`)                                                                       |
| `src/yaml/patch.rs`    |   193 | Overlay layer compiler (`overlay_layers_to_patches`) and incremental ID-indexed patch engine (`apply_patches`, `ConfigPatch`)                                                                                                                                     | Called by `src/config/mod.rs` and `src/include/loader.rs`                                                               |
| `src/config/mod.rs`    |   547 | `WorkerConfig`, `ResolvedConfig`, `resolve_config_sync`, `COMPILED_FEATURES`, `compiled_features`, `builtin_service_feature`, `extract_plugin_builds`, `lookup_config_key[_with_paths]`, `collect_diff_leaf_refs`, `ConfigValueJson`                              | Core config hub consumed by `main`, `commands`, `runtime`, `builder`, `dev`, `include`                                  |
| `src/config/interp.rs` |   278 | `${VAR}` / `${VAR:-default}` / `$${LITERAL}` recursive config interpolation (`interpolate_env_with`), `bind_prefixed_env` (`CORDIS__SERVER__PORT=9090`), CLI `--config key=val` override application                                                              | Uses `src/env/dotenv.rs::expand_template`                                                                               |
| `src/json_schema.rs`   |   212 | Converts `cordis_spec::SchemaType` into Draft 2020-12 JSON Schema `ConfigValue` (`to_json_schema`)                                                                                                                                                                | Called by `src/commands/wit_schema.rs` (`cordis schema`)                                                                |

### Config Resolution Pipeline

```text
.env / .env.local / .env.<mode> / .env.<mode>.local + process env
        │
        ▼ (src/env/*: cascade + expand_env)
   CliEnvResult
        │
        ▼ (src/yaml/mod.rs: parse base cordis.yml + mode overlays cordis.<mode>.yml / cordis.local.yml)
   Base + Overlay ConfigValue trees
        │
        ▼ (src/yaml/patch.rs: overlay_layers_to_patches + apply_patches + file_origins tracking)
   Merged ConfigValue
        │
        ▼ (src/config/interp.rs: interpolate_env_with + bind_prefixed_env + CLI --config overrides + env_origins)
   ResolvedConfig { value, mode, file_origins, env_origins }
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/env/mod.rs` (Lines 1–373)

- **Cascade Precedence**: Loads `.env` → `.env.local` → `.env.<mode>` → `.env.<mode>.local` (plus any explicit `--env-file` paths), with existing OS process environment variables taking highest precedence (including empty-string process vars shadowing `.env` entries, verified by `tests/fixtures/env_expansion_parity.json`).
- **Key Security Classifiers**:
  - `is_sensitive_key(key: &str) -> bool`: Case-insensitive substring/token classifier matching `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `SIGNING_KEY`, `ENCRYPTION_KEY`, `ACCESS_KEY`, `CREDENTIAL`, etc. Drives `[REDACTED]` masking in `Debug` impls (`LoadedEnv`), `cordis config` (unless `--reveal`), and `cordis config --diff`.
  - `is_dangerous_env_key(key: &str) -> bool`: Blocks dynamic-linker / runtime injection variables (`LD_*`, `DYLD_*`, `PATH`, `TMPDIR`, `RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PERL5OPT`, `BASH_ENV`, `ENV`, `IFS`, etc.) from `.env` files or untrusted build environments.
- **`resolve_effective_mode(opts: &EnvLoadOptions, process_env: &BTreeMap<String, String>) -> String`**: Precedence: `--mode` → `CORDIS_ENV` → `NODE_ENV` → `"development"`. Validates mode name against path-traversal/invalid chars.
- **`load_cli_env_for_config(config_path, opts, process_env)`**: Resolves `.env` directory (explicit `--env-dir` or parent dir of `cordis.yml`), enforces `--no-env`, NUL-byte checks, file size cap, and symlink confinement via `FsFileReader`.

### 2.2 `src/env/dotenv.rs` (Lines 1–307)

- **`parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv`**:
  - Supports `export KEY=VALUE`, single-quoted literals (no escape/expansion), double-quoted strings (`\n`, `\r`, `\t`, `\"`, `\\`, `\$`), multiline quoted values, and unquoted values with `# inline comment` stripping.
  - Emits structured `EnvDiagnostic { file, line, message }` for malformed lines, invalid keys, and unclosed quotes (pinned to the opening line without duplicate follow-on noise).
- **`expand_template` & `expand_env`**:
  - Supports `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:+alt}`, `${VAR+alt}`, `${VAR:?err}`, `${VAR?err}`, and `\$` escaping.
  - Tracks active expansion stack to break cycles (tainting cyclic keys so they don't loop), enforces maximum expansion depth and total output byte budget to guarantee linear time even on adversarial nested fallbacks.
  - `TemplateExpandHooks` trait allows `src/config/interp.rs` to reuse the exact same parser with `$$` → `$` escaping and missing-var error reporting.

### 2.3 `src/env/runtime.rs` (Lines 1–145)

- **`LiveEnv`**: Thread-safe container holding `Arc<BTreeMap<String, String>>` behind `RwLock`, exposing `snapshot() -> Arc<BTreeMap<String, String>>`, `replace(next)` (atomic swap with zero empty-lookup gap), and change listeners.
- **`EnvWatchGuard`**: Owns `Vec<(Arc<Watcher>, Box<dyn FnOnce() + Send>)>`; `Drop` invokes every unsubscribe callback and calls `watcher.dispose()`, guaranteeing zero leaked OS file watchers across `runtime`, `dev`, and `builder`.
- **`FsFileReader`**: Implements `EnvFileReader` using `cordis_fs::read_bounded_string_nofollow` with base-directory confinement so `.env` symlinks escaping the project root are rejected.

### 2.4 `src/yaml/mod.rs` (Lines 1–324)

- **Parser Architecture**: Uses `saphyr_parser::Parser` (streaming YAML 1.2 event receiver `EventReceiver`) rather than `serde_yaml`, enabling strict security caps:
  - `MAX_YAML_DEPTH` (64), `MAX_YAML_ALIASES` (256), `MAX_YAML_NODES` (65,536), `MAX_YAML_KEYS` (8,192) — prevents billion-laughs alias bombs and stack overflows.
  - Scalar coercion (`null`/`~`, `true`/`false`, `i64` with `0x`/`0o`/`0b`, `f64`, or quoted strings). Explicit tags (`!!str`, `!!int`, `!!float`, `!!bool`, `!!null`) override inference.
  - **Line 91–95 (`WARM_OBJECT_HASH_SEED`)**: `OnceLock` that inserts 9 dummy entries into a `ConfigObject` inside `parse_yaml_with_limits` to pre-initialize internal hash randomization once per process.
- **`validate_mode_name(raw: &str)`**: Allows `[a-zA-Z0-9_-]`, rejects empty, `.`, `..`, and path separators.
- **`resolve_overlay_paths(base_path: &Path, mode: &str) -> Vec<PathBuf>`**: Computes `<stem>.<mode>.<ext>`, `<stem>.local.<ext>`, and `<stem>.<mode>.local.<ext>` sibling overlay paths.

### 2.5 `src/yaml/dump.rs` (Lines 1–137) & `src/yaml/patch.rs` (Lines 1–193)

- **`dump_yaml(value: &ConfigValue) -> String`**: Emits clean 2-space indented YAML, quoting strings that look like YAML booleans/nulls/numbers or contain special characters, handling multiline strings with block scalars (`|`), and preserving `ConfigObject` insertion order.
- **`dump_json(value: &ConfigValue) -> String`** (`#[cfg(feature = "json")]`): Serializes via `ConfigValueJson` with pretty indentation, preserving object key order and special float/null formatting.
- **`overlay_layers_to_patches` & `apply_patches`**:
  - Matches overlay entries against base plugin array entries by `id` (or `name` when unique), emitting `ConfigPatch::{Set, Merge, Insert, Remove}`.
  - Maintains an incremental `id -> path` index so large plugin trees apply patches in O(1) lookup per patch rather than repeated O(N) scans; supports nested `cordis:group` inserts and validates target group names/kinds.

### 2.6 `src/config/mod.rs` (Lines 1–547) & `src/config/interp.rs` (Lines 1–278)

- **`WorkerConfig`**: Central runtime configuration struct carrying `path`, `base_url`, `mode`, `watch`, `in_process`, `daemon`, `log_level`, `log_format`, `log_file`, `log_rotate`, `port`, `host`, `wasm_plugins`, `wasm_profile`, `wasm_manifest`, `wasm_inject`, `trust_keys`, `allow_unsigned_wasm`, `allow_loopback_http`, `variables`, `ledger_out`, `config_overrides`, `env`, `max_restarts`, `restart_delay_ms`.
- **`COMPILED_FEATURES` & `builtin_service_feature`**: Compile-time table mapping `@cordisjs/{server,http,ssr,template}` and `builder`/`hmr`/`json` to `(feature_name, cfg!(feature = "..."))`, powering `cordis info`, `cordis doctor`, and `FEATURE_DISABLED` diagnostics.
- **`resolve_config_sync(path, env, env_prefix, cli_overrides) -> Result<ResolvedConfig, String>`**:
  1. Reads and parses base YAML + existing mode/local overlays, tracking `file_origins: HashMap<Vec<PathSegment>, String>`.
  2. Applies overlays via `overlay_layers_to_patches` + `apply_patches`.
  3. Runs `interpolate_env_with` against the loaded env map (populating `env_origins`).
  4. Applies prefixed env bindings (`CORDIS__<ID>__<KEY>` via `bind_prefixed_env`) and CLI `--config key=value` overrides.
- **`extract_plugin_builds(value: &ConfigValue) -> Result<Vec<PluginBuildConfig>, BuildError>`**: Walks the config tree (including nested `cordis:group` plugins) extracting entries with a `source:` field into typed `PluginBuildConfig` structs.
- **`lookup_config_key[_with_paths]` & `collect_diff_leaf_refs`**: Supports both semantic lookup by plugin `id` (`server.port`) and positional index (`0.config.host`), returning both semantic string paths and `Vec<PathSegment>` positional paths for origin lookup and `cordis config --diff`.

### 2.7 `src/json_schema.rs` (Lines 1–212)

- **`to_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> ConfigValue`**:
  - Emits `$schema: "https://json-schema.org/draft/2020-12/schema"`.
  - Recursively translates every `cordis_spec::SchemaType` variant (`String`, `Number`, `Int`, `Boolean`, `Null`, `Any`, `Array`, `Tuple`, `Object`, `Dict`, `Union`, `Intersect`, `Const`, `Enum`, `Ref`) with `default`, `description`, `min`/`max`, `pattern`, `required`, `additionalProperties`, and `deprecated` annotations.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`src/yaml/mod.rs:91–95` — `WARM_OBJECT_HASH_SEED` dummy allocation workaround**
   - **Finding**: `parse_yaml_with_limits` runs a `OnceLock` that constructs a dummy 9-entry `ConfigObject` solely to warm `ConfigObject`'s internal hash seed before parsing.
   - **Recommendation**: If hash-seed warming is genuinely needed for benchmark stability, move it into `cordis_spec::ConfigObject` or benchmark harness setup (`tests/perf_bench.rs`) rather than executing a `OnceLock` check on every production YAML parse.

2. **`src/config/mod.rs` — Duplicated config-tree traversal patterns**
   - **Finding**: `extract_plugin_builds` and `lookup_config_key` traverse `plugins` / `cordis:group` trees with custom recursion, while `src/wasm_host/mod.rs::walk_config_objects` and `src/commands/mod.rs::collect_plugins` provide a generic walker for the same structure.
   - **Recommendation**: Reuse `walk_config_objects` in `extract_plugin_builds` to keep `cordis:group` and disabled-flag semantics unified in a single place.
