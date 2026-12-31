# `crates/cordis-cli` — Plugin Builder, Dev Orchestrator, HMR & Browser Client Reference

Line-by-line reference documentation for `src/builder/{mod,exec,validate}.rs` (1,188 lines), `src/dev/{mod,watch}.rs` (888 lines), `src/hmr/{mod,reload,server,watch}.rs` (1,545 lines), and `assets/hmr_client.js` (347 lines).

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

| File                      | Lines | Role                                                                                                                                                                                                                                                                                                                                                                                    | Communicates With                                                                                                 |
| ------------------------- | ----: | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `src/builder/mod.rs`      |   630 | `ResolvedPluginBuild`, `BuildError`, `PluginBuildOutcome`, `BuildSummary`, `BuildExec`, `resolve_plugin_builds`, `build_all_plugins_with_key_cache`, `run_build`, `run_command_bounded[_sync]`, `parse_cargo_metadata_json`, `try_source_watch_filter`, `validate_polyglot_plugin_source`, `predecrypt_signing_keys`, `atomic_write_wasm`                                               | Invoked by `main.rs` (`cordis build`), `src/dev/*`, `src/commands/doctor.rs`                                      |
| `src/builder/exec.rs`     |   246 | `build_single_plugin_inner` (prep → bounded subprocess exec → artifact confinement → atomic write → ML-DSA-65 signing), `format_build_summary_json[_compact]`, `select_plugin_ids`, `collect_build_trust_keys[_with_cache]`, `check_unselected_signed`                                                                                                                                  | Uses `cordis_fs`, `cordis_package_wasm`, `src/signing.rs`, `src/wasm_host/manifest.rs`                            |
| `src/builder/validate.rs` |   312 | Rust/Cargo supply-chain & confinement gate (`validate_rust_plugin_source_with_artifact`), `check_plugin_build_toolchains`, `install_rust_wasm_target`, `check_rust_wasm_target`, `find_executable`, `load_cargo_lock_checksums`, `inspect_metadata_packages`                                                                                                                            | Uses `toml`, `cordis_fs`, `src/commands/doctor.rs`                                                                |
| `src/dev/mod.rs`          |   502 | `run_dev`, `DevExec`, `DevWatchEvent`, `DevServerUrls`, `DevShortcut`, ephemeral ML-DSA-65 dev key generation, initial-build failure recovery loop, `sync_hmr_wasm_plugins`, `resolve_dev_open_url`, `browser_open_command`, TTY shortcut loop                                                                                                                                          | Orchestrates `builder`, `runtime::NativeRuntime`, `hmr::{WasmHmr, HmrServerHandle}`, `include::Include`           |
| `src/dev/watch.rs`        |   386 | `start_watch_context`, `run_build_watch_loop`, `WatchReloadSpec`, `reload_watch_batch`, `diff_plugin_specs`, `sync_hmr_wasm_plugins_async`, `sync_and_reload_hmr`, `resolve_dev_server_urls_with_lan_ips` & UDP LAN IP probe, `spawn_tty_shortcut_reader`                                                                                                                               | Shared by `src/dev/mod.rs` and `src/builder/mod.rs::run_build` (`--watch`)                                        |
| `src/hmr/mod.rs`          |   252 | `WasmHmr`, `HmrConfig`, `HmrHttpControl`, `HmrServerHandle`, `ReloadEvent`, `ReloadError`, `ReloadErrorPhase`, `HmrEventEnvelope`, `HmrReloadRequest`/`Response`, `is_css_path`, `loopback_bind_addr`                                                                                                                                                                                   | Consumed by `src/dev/*` and `tests/suite/hmr_and_bridges_tests.rs`                                                |
| `src/hmr/reload.rs`       |   479 | `WasmHmr::register_with_reload_context`, `watch_dir[_async]`, `reload_path[_s]`, `reload_one` (confined preread → compile → atomic `ctx.try_replace` → `Fiber::settle` → automatic rollback on failure), `debounce_loop`, `sidecar_manifest_wasm_name`                                                                                                                                  | Uses `cordis_core`, `cordis_fs`, `cordis_package_wasm`, `src/wasm_host/*`, `src/runtime::WatchDebouncer`          |
| `src/hmr/server.rs`       |   243 | `HmrHttpControl` loopback HTTP server: embeds `assets/hmr_client.js`, enforces loopback Host/Origin/Referer/`Sec-Fetch-Site` CSRF checks, bearer + `SameSite=Strict` session cookie auth, SSE subscriber semaphore (`MAX_HMR_SSE_SUBSCRIBERS = 64`), postcard `/__cordis_hmr/reload`, `encode_sse`, `HmrServerHandle::start_with_port_fallback`                                         | Uses `cordis_server`, `getrandom`, `cordis_integrity::blake3_hash`                                                |
| `src/hmr/watch.rs`        |   571 | Template HMR engine (`#[cfg(feature = "template")]`): `bind_template_registry`, `attach_child_template_watchers`, `reload_template_paths` (deduped, anchor-cached, symlink-safe), directory eviction & recovery (`restore_evicted_templates`), `rescan_all_template_caches`, dead-watcher pruning (`wait_ready_and_prune`)                                                              | Uses `cordis_template::{TemplateCache, TemplateService, TemplateWatcher}`, `src/runtime::TemplateServiceRegistry` |
| `assets/hmr_client.js`    |   347 | Browser-side IIFE HMR runtime: connects via `EventSource` (`withCredentials: true`) to `/__cordis_hmr/events`, performs in-place `<link rel="stylesheet">` cache-busted swaps on `css-update`, triggers `location.reload()` on `full-reload`/`reloaded`, renders shadow/fixed diagnostic error overlay on `failed`, dispatches `CustomEvent` on `custom`, exponential reconnect backoff | Embedded via `include_str!("../../assets/hmr_client.js")` in `src/hmr/server.rs:4`                                |

### End-to-End `cordis dev` Hot-Reload Loop

```text
Source file edit (plugin .rs / cordis.yml / .env / .css / .cordis)
  ├── Plugin source / cordis.yml ──► DevWatchContext (src/dev/watch.rs)
  │     └── WatchDebouncer ──► build_all_plugins_with_key_cache() (src/builder/*)
  │           ├── Success: atomic_write_wasm + ML-DSA-65 sign (.wasm.sig)
  │           │     └── sync_and_reload_hmr() ──► WasmHmr::reload_paths()
  │           │           └── ctx.try_replace() + Fiber::settle() (or SettleRollback)
  │           │                 └── broadcast HmrEventEnvelope ──► SSE ──► assets/hmr_client.js
  │           └── Failure: publish_event(ReloadEvent::Failed { Compile }) ──► Browser overlay
  └── Direct .wasm / .css / .cordis edit ──► WasmHmr::debounce_loop()
        ├── .css     ──► ReloadEvent::CssUpdated ──► hmr_client.js swaps <link> href
        ├── .cordis  ──► reload_template_paths() ──► ReloadEvent::FullReload / Failed
        └── .wasm    ──► reload_one() (skip if digest unchanged)
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/builder/{mod,exec,validate}.rs` (1,188 Lines)

- **Preset vs. Custom Builds (`builder/mod.rs:41–61`, `440–491`)**:
  - `detect_plugin_toolchain(dir)` checks `Cargo.toml` → `PluginToolchain::Rust`.
  - `preset_build_steps` runs `cargo build --frozen --offline --target <target> [--release]` (offline & frozen by default for deterministic, hermetic builds).
  - `resolve_plugin_builds` confines `output` and optional `artifact` paths strictly within canonicalized `project_root` (rejecting `..` traversal and any symlink component via `confine_rel_path`, lines 414–439).
- **Bounded Command Execution (`builder/mod.rs:29–40`, `198–236`)**:
  - `run_command_bounded_sync` (polls `try_wait` with 5ms sleep cap, drains stdout/stderr on background threads up to `max_output_bytes` then sinks remainder so pipes never deadlock) and async `run_command_bounded` (`kill_on_drop(true)`, `tokio::time::timeout`, `DEFAULT_BUILD_CMD_TIMEOUT = 600s`).
- **Environment Isolation (`builder/exec.rs:37–52`, `validate.rs:92`)**:
  - Preset builds clear env and allow only `PRESET_BUILD_HOST_ENV_ALLOWLIST` (`PATH`, `HOME`, `USER`, `TMPDIR`, `TEMP`, `TMP`, `LANG`, `LC_ALL`, `TERM`, `SYSTEMROOT`, `WINDIR`, `RUSTUP_HOME`, `CARGO_TARGET_DIR`).
  - Custom `build: [...]` commands inherit host env scrubbed of `is_dangerous_env_key` (except `PATH`/`TMPDIR`) and inject safe `.env` keys (warning on skipped dangerous keys), always setting `CORDIS_WIT_WORLD`.
- **Rust Supply-Chain Security Gate (`builder/validate.rs:96–311`)**:
  - `validate_rust_plugin_source_with_artifact`:
    - Blocks `.cargo/config.toml` / `.cargo/config` (and symlinked `.cargo`) in the crate dir and all ancestor dirs up to `$HOME` (`check_no_cargo_config`).
    - Runs `cargo metadata --frozen --offline --format-version 1` once (bounded to `CARGO_METADATA_TIMEOUT = 30s`, `MAX_CARGO_METADATA_BYTES = 4 MiB`).
    - Inspects reachable packages: forbids `build.rs` / `custom-build` targets, `proc-macro` crates, `git+` dependencies, and non-`crates.io` registries **unless** explicitly allowlisted in `allowed_crates` with a matching 64-hex SHA-256 checksum from `Cargo.lock` (`is_allowed_external_crate`).
    - Walks local path dependencies and `[patch]`/`[replace]`/`[workspace.dependencies]` overrides up to `MAX_PLUGIN_MANIFESTS = 128`, confining them to the plugin/workspace root (with a verified exception `verified_local_cordis_sdk_dep` for sibling `cordis-package-sdk` inside an enclosing workspace).
    - Returns the expected `<crate_name>.wasm` filename from `cdylib`/`lib` targets (`wasm_filename_from_pkg`).
- **Signing & Key Caching (`builder/mod.rs:154–184`, `499–566`, `exec.rs:93–104`, `173–245`)**:
  - `predecrypt_signing_keys` decrypts each distinct `sign_key_path` once (avoiding repeated Argon2id KDF cost across parallel plugin builds gated by `tokio::sync::Semaphore`).
  - `check_unselected_signed`: When `--plugin <id>` filters a subset of plugins under strict trust, verifies that any existing unselected `.wasm` outputs have valid ML-DSA-65 signatures (and matching `plugin_name`) under `--trust-key`.
- **Doctor Toolchain Probes (`builder/validate.rs:3–91`)**:
  - `check_plugin_build_toolchains` checks custom binaries or `cargo` + `rustc --print sysroot` target directory `lib/rustlib/<target>`; `install_rust_wasm_target` runs `rustup target add <target>` for `cordis doctor --fix`.

### 2.2 `src/dev/{mod,watch}.rs` (888 Lines)

- **Zero-Flag Strict Dev Signing (`dev/mod.rs:237–246`)**: When `!allow_unsigned_wasm && key.is_none()`, generates an ephemeral in-memory `MlDsa65Keypair` (role `WasmPlugin`) and adds its public key to `BootOptions::extra_trust_keys` so `cordis dev` enforces strict ML-DSA-65 verification automatically.
- **Initial-Build Failure Recovery (`dev/mod.rs:250–279`)**: If any plugin fails the initial build, `run_dev` defers `NativeRuntime::boot` and stays in a watch loop until all failed plugins succeed (also picking up `cordis.yml`/`.env` edits and refreshing dev trust keys).
- **Interactive TTY Shortcuts (`dev/mod.rs:109–150`, `442–474`, `watch.rs:181–193`)**: When stdin is a TTY and `!quiet`, spawns a `"cordis-dev-tty"` reader thread supporting `h`/`?` (help), `r` (rebuild + HMR), `u` (URLs), `o` (open browser via `open` / `rundll32.exe` / `xdg-open`, origin-checked by `resolve_dev_open_url`), `c` (ANSI clear), `q` (quit).
- **LAN URL Resolution (`dev/watch.rs:75–180`)**: When `@cordisjs/server` binds `0.0.0.0` or `::`, probes routable LAN IPs via non-transmitting UDP `connect` (`192.0.2.1:80` / `[2001:db8::1]:80`) and formats `Local:` + `Network:` lines.
- **Shared Build Watch Loop (`dev/watch.rs:205–230`)**: `run_build_watch_loop` is reused directly by `src/builder/mod.rs::run_build` for `cordis build --watch`.

### 2.3 `src/hmr/{mod,reload,server,watch}.rs` (1,545 Lines)

- **Atomic Reload & Rollback (`hmr/reload.rs:280–384`)**:
  1. Serialized by `reload_lock: AsyncMutex<()>`.
  2. Offloads confined preread of `.wasm`, `.wasm.sig`, and `.manifest.postcard` to `spawn_blocking` (`read_reload_bundle`, respecting `module_root` and `rc_base_dir` confinement).
  3. Re-validates manifest/sidecar policy if sig/manifest digests changed; skips compilation if `skip_unchanged` and all three BLAKE3 digests match.
  4. Compiles via `WasmPluginLoader::compile`, merges `inject` deps, re-wraps WASI HTTP routes if present, and swaps via `ctx.try_replace(&old_comp, new_comp)`.
  5. Awaits `Fiber::settle` on every replaced fiber; if any fiber fails to reach `FiberSnapshot::Active`, rolls back via `ctx.replace(&new_comp, old_comp)`, settles rollback fibers, and emits `ReloadEvent::Failed { phase: SettleRollback, fiber_ids }`.
- **Loopback HTTP/SSE Control Server (`hmr/server.rs:3–242`)**:
  - `is_valid_loopback_request` (lines 149–184): Requires single `Host` header on `localhost` / `127.0.0.1` / `[::1]` (no userinfo `@`, port `!= 0`), validates `Sec-Fetch-Site` (`same-origin`/`none`, or `same-site` on GET/HEAD client/events with loopback `Origin`/`Referer`), and validates all `Origin`/`Referer` headers as loopback URLs.
  - Authentication: `GET/HEAD /__cordis_hmr/client.js` sets `SameSite=Strict`, `Path=/__cordis_hmr/events` cookie `cordis_hmr_session` (32-byte CSPRNG hex, constant-digest checked via `blake3_hash`) and `Cache-Control: no-store`. `GET /__cordis_hmr/events` accepts Bearer token or session cookie; `POST /__cordis_hmr/reload` requires Bearer token and `Content-Type: application/x-postcard`.
  - Fail-closed fallback (`fail_closed`, lines 17–20): If OS CSPRNG fails in infallible `new`/`with_token`, empty tokens guarantee every authenticated route returns `401`.
- **Template HMR (`hmr/watch.rs:6–524`)**:
  - Binds to `TemplateServiceRegistry` (and child fibers via `attach_child_template_watchers`), deduplicating `registry_refs` and disposing `TemplateWatcher`s on fiber/service removal.
  - `reload_template_paths` deduplicates raw & normalized paths with `FxHashSet`, caches canonicalized paths, cap-dir anchors (`anchor_cache`), and file reads (`source_cache`) across multiple template caches, and handles `CreateDir`/`RemoveDir`/`Any` via `evict_removed_dir` + `restore_evicted_templates`.

### 2.4 `assets/hmr_client.js` (Lines 1–347)

- Browser IIFE exposing `window.__CORDIS_HMR__` (`on`, `off`, `dispose`, `status`).
- Connects to `/__cordis_hmr/events` using `EventSource(url, { withCredentials: true })` (bootstrapping the `SameSite=Strict` cookie via `HEAD /__cordis_hmr/client.js` when served cross-port from a loopback app server).
- Handles all 7 SSE event types: `connected` (tracks `latest_seq`, clears overlay), `css-update` (swaps matching `<link rel="stylesheet">` with `?_hmr=<ts>` cache-buster without losing DOM state), `reloaded` / `full-reload` (reloads page), `failed` (renders high-z-index diagnostic overlay with phase, plugin name, path, message, and dismiss button), `skipped` (logs), `custom` (dispatches registered listeners + `cordis:hmr:<event>` `CustomEvent`).
- Reconnects with capped exponential backoff + jitter on transport errors.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`src/hmr/server.rs:187–214` — `SseEventBody` enum duplicates `ReloadEvent` verbatim**
   - **Finding**: `encode_sse` defines a 7-variant borrowed `SseEventBody<'a>` enum and a 7-arm `match` that copies every field of `ReloadEvent` solely to serialize `ReloadEvent` as untagged inside `SsePayload { seq, timestamp_ms, type, event }`.
   - **Recommendation**: Either serialize `ReloadEvent` with `#[serde(untagged)]` on a thin wrapper or use `#[serde(tag = "type", content = "event", rename_all = "kebab-case")]` directly on `ReloadEvent` (with a `#[serde(flatten)]` on `SsePayload`), eliminating 28 lines of mirror boilerplate.

2. **`src/builder/mod.rs:167–184` & `src/builder/exec.rs:167–209` — Overlapping `prepare_builds_async` vs `prepare_filtered_builds_async`**
   - **Finding**: `prepare_builds_async` (used by `dev/mod.rs:223`, which then manually filters `opts.plugins` on lines 225–236) and `prepare_filtered_builds_async` (used by `builder/mod.rs:593` and `exec.rs:212`) duplicate the exact `crate::blocking` setup and `resolve_specs_sync` + `prepare_signing_keys_for_specs` flow.
   - **Recommendation**: Keep a single `prepare_builds_async(..., plugins: &[String])` (or have `dev` pass `&[]` when it needs unselected specs for `check_unselected_signed`), avoiding two near-identical async wrappers.

3. **`src/dev/mod.rs:294–298`, `346–349`, `424–427`, `460–464` — Repeated `#[cfg(feature = "template")]` argument gating on `collect_hmr_extra_dirs`**
   - **Finding**: `collect_hmr_extra_dirs` is called in 4 places in `dev/mod.rs`, each repeating `#[cfg(feature = "template")]` inline inside the argument list.
   - **Recommendation**: Pass `&NativeRuntime` (or a small helper `hmr_extra_dirs(&cfg_dir, &rt)`) so the `#[cfg(feature = "template")]` branch exists in one place instead of four call sites.
