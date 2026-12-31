# `crates/cordis-template/`: Root, Manifest & `TemplateService`

Covers:

- `crates/cordis-template/Cargo.toml` (35 lines)
- `crates/cordis-template/README.md` (16 lines)
- `crates/cordis-template/src/lib.rs` (36 lines)
- `crates/cordis-template/src/service.rs` (651 lines)

---

## Part 2: Detailed File-by-File Reference

### 1. `crates/cordis-template/Cargo.toml`

- **Crate Metadata (L1-6)**: `cordis-template`, workspace version/edition/license/rust-version.
- **Feature Flags (L8-10)**:
  - `default = []`
  - `server = ["dep:cordis-server"]` — enables `src/server.rs` HTTP route mounting on non-wasm32 targets.
- **Shared Dependencies (L12-23)**:
  - `arc-swap` — lock-free RCU swaps for host registries, async slot maps, and `ResolvedCache`.
  - `cordis-config`, `cordis-core`, `cordis-integrity`, `cordis-ssr` (workspace crates).
  - `futures-core`, `futures-util` (`default-features = false`, `alloc`) — `BoxFuture`, `Stream`, `FuturesUnordered` without std-only bloat on wasm32.
  - `serde` (`derive`), `thiserror`.
- **Native-Only Dependencies (`cfg(not(target_arch = "wasm32"))`, L25-30)**:
  - `cordis-fs` (for `TemplateWatcher`), `cordis-server` (`optional = true`, features `["ssr"]`), `tokio` (`sync`, `rt`, `time`), `url` (for `Watcher` root URL parsing).
- **Dev Dependencies (L32-35)**:
  - `serde_json`, `tokio` (`macros`, `rt-multi-thread`, `time`), `cordis-server` (`features = ["ssr"]`).

---

### 2. `crates/cordis-template/README.md`

- Concise 16-line overview documenting the single-pass compiler, postcard IR/VM, `TemplateCache`, `TemplateService` (`std:template`), `cordis-ssr` streaming integration, and optional `cordis-server` route mounting.

---

### 3. `crates/cordis-template/src/lib.rs`

- **Safety Invariant (L1)**: `#![forbid(unsafe_code)]` enforced crate-wide.
- **Module Declarations (L3-15)**:
  - Always compiled: `mod cache; mod compiler; mod error; mod eval; mod expr; mod ir; mod render; mod service;`
  - Native + `server` feature: `#[cfg(all(feature = "server", not(target_arch = "wasm32")))] mod server;`
  - Native only: `#[cfg(not(target_arch = "wasm32"))] mod watcher;`
- **Public Re-exports (L17-36)**:
  - `cache`: `CacheStats`, `ResolvedGraph`, `TemplateCache`, `TemplateId`, `normalize_path`, `resolve_import_path`.
  - `compiler`: `TemplateCompiler`.
  - `error`: `SourceSpan`, `TemplateError`, `VmErrorKind`, `VmLimits`.
  - `eval`: `HostEntry`, `HostFn`, `HostPostcardFn`, `HostRefFn`, `HostRegistry`.
  - `ir`: `BinOp`, `CompiledTemplate`, `ComponentLibrary`, `DEFAULT_MAX_SOURCE_BYTES`, `EscapeContext`, `Expr` _(unused alias — see Part 3)_, `ExprId`, `ExprNode`, `Frontmatter`, `IrOp`, `MAX_EXEC_BUILD_DEPTH`, `MAX_EXPR_ARITY`, `MAX_EXPR_NODES`, `MAX_EXPR_STACK`, `MAX_POSTCARD_BYTES`, `MAX_TEMPLATE_OPS`, `PropArg`, `SanitizedAttrKind`, `TEMPLATE_HASH_DOMAIN`, `TemplateValue`, `UnaryOp`.
  - `render`: `AsyncSlotFn`, `AsyncSlotMap`, `RenderContext`, `SERVICE_TEMPLATE_SLOT_RESOLVER`, `SlotFuture`, `TemplateSlotResolver`, `TemplateSlotResolverService`, `TemplateStream`, `render_stream`, `render_to_string`, `render_to_string_async`.
  - `server` (cfg-gated): `mount_template_route`, `mount_template_stream_route`.
  - `service`: `RenderPermit`, `TEMPLATE_SERVICE_NAME`, `TemplateConfig`, `TemplateInterceptMeta`, `TemplateRequest`, `TemplateResponse`, `TemplateService`, `config_schema`, `template_component`, `template_component_with_config`.
  - `watcher` (cfg-gated): `InvalidationListener`, `TemplateWatchEviction`, `TemplateWatchInvalidation`, `TemplateWatchOptions`, `TemplateWatcher`, `is_template_path`.

---

### 4. `crates/cordis-template/src/service.rs`

#### Constants & Default Configuration (L21-25)

- `pub const TEMPLATE_SERVICE_NAME: &str = "std:template";`
- `DEFAULT_MAX_ARTIFACTS: usize = 4096`
- `DEFAULT_MAX_CONCURRENT_RENDERS: usize = 128`
- `DEFAULT_MAX_RENDER_QUEUE_WAIT_MS: u64 = 5_000`
- `DEFAULT_MAX_SLOTS_PER_TEMPLATE: usize = 64`

#### Types & Configuration Schema (L27-173)

- **`TemplateInterceptMeta` (L27-35)**: `{ pub namespace: Option<String> }` — metadata carried on `cordis_core::Context::intercept::<TemplateService>(...)` to confine template paths and scoped host helpers to a namespace.
- **`TemplateRequest` (L37-42)** & **`TemplateResponse` (L44-52)**: Wire-serializable (`Serialize`/`Deserialize`) request (`path`, `props`) and response (`digest: Blake3Hash`, `html`, `#[serde(default)] nonce: Option<String>`, `#[serde(default)] link_headers: Vec<String>`). `#[serde(default)]` preserves backwards compatibility with legacy JSON payloads lacking `nonce`/`link_headers`.
- **`TemplateConfig` (L54-71)** & **`TemplateConfigRaw` (L73-138)**:
  - Fields: `max_source_bytes`, `max_artifacts`, `max_concurrent_renders`, `max_render_queue_wait_ms`, `max_slots_per_template`, `limits: VmLimits`, `render_options: RenderOptions`.
  - Custom `Deserialize` via `TemplateConfigRaw` + `RenderOptionsRaw` translates declarative JSON fields (`streaming_mode`, `error_mode`, `nonce_policy`, `boundary_timeout_ms`, `render_timeout_ms`, `max_output_bytes`, `emit_link_headers`, `bootstrap_scripts`, `bootstrap_modules`, `bootstrap_script_content`). Crucially, `render_timeout_ms: Some(0)` maps to `None` (disables timeout), whereas omitted `render_timeout_ms` preserves `DEFAULT_RENDER_TIMEOUT` (5s).
- **`config_schema() -> &'static Schema` (L140-173)**: `OnceLock<Schema>` describing all `TemplateConfig` JSON fields for `cordis-config` validation (merged by `cordis-cli/src/wasm_host/manifest.rs:85`).

#### Concurrency Control: `PermitPool` & `RenderPermit` (L175-232)

- **`RenderPermit` (L175-182)**: RAII guard holding `tokio::sync::OwnedSemaphorePermit` on native or `()` on wasm32.
- **`PermitPool` (L184-232)**:
  - Wraps `Arc<tokio::sync::Semaphore>` (native) or unit struct (wasm32), initialized with `max_concurrent_renders.max(1)`.
  - `try_acquire()` -> returns `Err(TemplateError::Overloaded)` when exhausted.
  - `acquire(wait: Option<Duration>)` -> awaits semaphore up to `wait` timeout (or immediately if `Some(Duration::ZERO)`), returning `Err(TemplateError::Overloaded)` on timeout/closure.

#### RCU Host & Slot Registries (L234-262)

- **`HostRegistries` (L234-237)**: `{ global: Arc<HostRegistry>, scoped: HashMap<String, Arc<HostRegistry>> }` stored inside `ArcSwap<HostRegistries>` and mutated under a `Mutex<()>` (`reg_lock`) so render reads are completely lock-free.
- **`AsyncSlotMap`** stored in `ArcSwap<AsyncSlotMap>`, also copy-on-write mutated under `reg_lock`.
- `resolve_host_registry(&self, namespace: Option<&Path>) -> Arc<HostRegistry>`: Lock-free snapshot; if a namespace has scoped helpers, builds a merged registry where scoped helpers shadow global helpers (global-only helpers remain accessible as fallback).

#### `TemplateService` Core Methods (L264-632)

- **Constructors & Accessors (L275-320)**: `new()`, `with_config(cfg)`, `cache()`, `config()`, `max_source_bytes()`, `render_timeout()`, `max_concurrent_renders()`, `normalize_namespace(raw) -> Option<String>`.
- **Registration & Compilation (L322-375)**:
  - `register_template(path, source)` / `register_template_with_props(path, source, prop_schema)` — enforces `max_source_bytes`, compiles via `TemplateCompiler`, inserts into `TemplateCache` under write lock, and triggers `ResolvedCache` invalidation.
  - `get_by_path(path)` — lock-free or read-lock lookup returning `Option<Arc<CompiledTemplate>>`.
- **Host Function Management (L377-448)**:
  - `register_host_fn` / `register_host_ref_fn` / `try_register_postcard_host_fn` / `unregister_host_fn` / `has_host_fn`.
  - Scoped variants: `try_register_scoped_postcard_host_fn(ns, name, max_payload_bytes, f)`, `unregister_scoped_host_fn(ns, name)`, `has_scoped_host_fn(ns, name)`.
  - Namespace strings are canonicalized with `normalize_namespace_str`; invalid namespaces return `Err("invalid template namespace ...")`; duplicate names return `Err("... already registered")`. Empty scoped maps are pruned on unregister.
- **Async Slot Management (L450-462)**: `register_async_slot(name, f)` / `unregister_async_slot(name)` via RCU copy-on-write under `reg_lock`.
- **Render Context Construction (L464-482)**:
  - `render_context()` (all templates via `ResolvedCache::get_or_build_all`) and `render_context_for(path)` (per-root shard via `ResolvedCache::get_or_build_for`), attaching `limits`, `render_options`, `hosts`, and `async_slots`.
- **Per-Request Nonce & Options Preparation (L484-518)**:
  - `prepare_render_options(base, has_head_hooks)`: Validates bootstrap URLs via `cordis_ssr::validate_bootstrap_urls`, handles `NoncePolicy::PerRequest` (ignores any static `with_nonce()`, calls `nonce_generator` or CSPRNG, validates via `cordis_ssr::validate_nonce`, failing closed on error) vs `NoncePolicy::Disabled` (clears static nonce unless explicitly passed to low-level `render_*`), computes deduplicated `Link` preload headers when `emit_link_headers` is true.
- **Fast-Path Inline Render (`try_render_inline`, L520-544)**:
  - Used by `server.rs` for hot cached templates with no async slots, no active `RenderHead`, no bootstrap scripts, and no `on_shell_ready`/`on_all_ready` hooks; evaluates directly on the current thread without `spawn_blocking`.
- **Synchronous & Scoped Render Entrypoints (L546-632)**:
  - `render(path, props)`, `render_with_cancel(path, props, cancel)`, `render_stream(path, props)`, `try_acquire_render_permit()`, `acquire_render_permit()`.
  - `call_with_cancel(scope, req, cancel)` & `call_with_permit_and_cancel(scope, req, permit, cancel)` — enforce `TemplateInterceptMeta` namespace confinement via `resolve_scoped_entry` (L623-632).
  - `render_scoped_with_permit_and_cancel_with_scope(scope, ctx, req, permit, cancel, on_eval)` — async entrypoint used by `cordis-package-wasm/src/bridges/ssr/rpc.rs:306`. Resolves optional `RenderHead` (`std:ssr`) and `TemplateSlotResolverService` (`std:template:slot-resolver`) from `ctx`, runs template evaluation and head collection concurrently in a single pass, checks cooperative cancellation before and after head collection (`finish_html_with_head`), and drops the `RenderPermit` on completion or cancel.
  - `collect_head_cancellable(head, path, title, opts, cancel)` (L618-622) — wraps `RenderHead::collect_async_with_options` in `crate::render::await_cancellable`.

#### `Service`, `CallableService` & Component Factories (L633-651)

- `impl Service for TemplateService`: `NAME = TEMPLATE_SERVICE_NAME`, `InterceptMeta = TemplateInterceptMeta`. Implements monotonic `intersect_intercept` so nested scopes can only narrow (never widen or escape) a parent namespace.
- `impl CallableService for TemplateService`: `Input = TemplateRequest`, `Output = Result<TemplateResponse, TemplateError>`; delegates to `call_with_cancel`.
- `template_component()` / `template_component_with_config(cfg)`: Return `cordis_core::Component` descriptors that register `TemplateService` into a `Context`.

---

## Part 3: Exaggerated / Redundant Code Notes (Root & `service.rs`)

1. **Unused `Expr` Re-export (`src/lib.rs:22`)**: Re-exports `ir::Expr` (`pub type Expr = ExprNode;`), which is never used anywhere in the workspace.
2. **Redundant Confinement Check (`src/service.rs:626-630`)**: `resolve_scoped_entry` calls `check_confined_rel(raw_path, &ns_path, "template path")?` and then re-checks `!Path::new(raw_path).components().any(|c| !matches!(c, PathComp::CurDir | PathComp::Normal(_)))`. Consolidating the `components()` check into `check_confined_rel` removes duplicate path-validation logic.
