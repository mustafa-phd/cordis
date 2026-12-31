# `crates/cordis-template/`: Rendering, Streaming & HTTP Server Mounting

Covers:

- `crates/cordis-template/src/render.rs` (445 lines)
- `crates/cordis-template/src/server.rs` (146 lines)

---

## Part 2: Detailed File-by-File Reference

### 1. `crates/cordis-template/src/render.rs`

Public synchronous, asynchronous, and streaming render entrypoints, slot resolver traits, SSR bypass/fast-path logic, and `cordis-ssr` Suspense integration.

#### Slot Resolver Service Contract (L25-55)

- **`SERVICE_TEMPLATE_SLOT_RESOLVER: &str = "std:template:slot-resolver"` (L25)** — `cordis-core` named service key used by `cordis-cli` (`crates/cordis-cli/src/runtime/mod.rs:389`) to bridge WASM SSR slot providers into template rendering.
- **`SlotFuture` (L26)**: `BoxFuture<'static, Result<Option<String>, TemplateError>>`.
- **`TemplateSlotResolver` trait (L27-36)**:
  - `has_providers(&self) -> bool`
  - `has_provider_for(&self, _slot_name: &str) -> bool` (defaults to `has_providers()`)
  - `has_head_hooks(&self) -> Option<bool>` (L32-34, defaults to `None`) — _never called anywhere in the workspace; see Part 3_.
  - `resolve_slot(&self, slot_name: &str, props: &[u8]) -> SlotFuture` — returns `Ok(Some(html))` when rendered, `Ok(None)` when unregistered (falls back silently without calling `on_error` even in `ErrorMode::Strict`), or `Err(e)` on provider failure.
- **`TemplateSlotResolverService` (L38-55)**: `#[derive(Clone)]` newtype around `Arc<dyn TemplateSlotResolver>` delegating all trait methods.

#### Render Configuration: `RenderContext` (L56-135)

- Fields: `components: Arc<ComponentLibrary>`, `hosts: Arc<HostRegistry>`, `async_slots: Arc<AsyncSlotMap>`, `slot_resolver: Option<TemplateSlotResolverService>`, `limits: VmLimits`, `options: RenderOptions`, `max_slots: usize`, `cancel: Option<Arc<AtomicBool>>`.
- Builder methods: `new()`, `with_components`, `with_hosts`, `with_async_slot`, `with_async_slots`, `with_slot_resolver`, `with_limits`, `with_options`, `with_max_slots`, `with_cancel_flag`.

#### Nonce Validation & Cancellation Helpers (L137-205)

- **`resolve_render_nonce(opts: &RenderOptions) -> Result<Option<&str>, TemplateError>`**:
  - Enforces fail-closed CSP nonce semantics across all entrypoints:
    - Under `NoncePolicy::PerRequest`, requires `opts.nonce` to be `Some(n)` and valid per `cordis_ssr::validate_nonce(n)` (missing or invalid -> `Err(TemplateError::Render(...))`).
    - Under `NoncePolicy::Disabled`, allows `None`; if an explicit `Some(n)` is provided, validates it and honors it (invalid -> fail closed).
- **`check_aborted(opts, cancel)`**: Checks `opts.abort_signal` (notifying `opts.on_error` if aborted) and `cancel: Option<&AtomicBool>` (returning `VmErrorKind::Cancelled`).
- **`await_cancellable(fut, cancel, deadline)`**: Polls an async future while racing against cooperative `cancel` flag and optional deadline (`tokio::time::sleep_until` on native), dropping the inner future immediately on cancellation or timeout.

#### Synchronous Entrypoint: `render_to_string` (L207-238)

- Validates nonce, checks abort/cancel, validates bootstrap URLs (`validate_bootstrap_urls`), runs `Eval::eval_sync`, enforces `max_output_bytes`, injects bootstrap scripts/modules if configured, and fires `on_shell_ready`/`on_all_ready` hooks.

#### Async Buffered Entrypoint: `render_to_string_async` (L240-360)

- **Fast Path (`can_bypass_ssr`, L245-265)**:
  - When there are no bootstrap scripts/modules, no `on_shell_ready`/`on_all_ready` hooks, and no `cordis-ssr` document features required:
    - If `SegBuf` has 0 `Seg::Pending` segments: joins `Ready` HTML directly.
    - If `SegBuf` has 1 `Seg::Pending` segment (L322-335): resolves directly without allocating `FuturesUnordered`, checking `max_output_bytes` incrementally.
    - If `SegBuf` has `> 1` `Seg::Pending` segments (L336-356): resolves concurrently via `FuturesUnordered`, checking `max_output_bytes` as each slot completes (immediately dropping remaining pending futures on overflow or `ErrorMode::Strict` error).
  - **Fallback Preference (`resolve_one_flat_pending`)**:
    - `Ok(None)` from `TemplateSlotResolver` silently renders inline `<slot>` fallback without firing `on_error`.
    - On slot `Err` or `boundary_timeout` in `ErrorMode::Fallback`: fires `on_error`, prefers non-empty inline `<slot>` fallback over `opts.error_fallback`, and falls back to `cordis_ssr::FALLBACK` when both are empty (matching `render_stream` semantics).
    - Typed `TemplateError` variants (e.g., `TemplateError::Cache`) are preserved without downgrading to `TemplateError::Render` even past 64 slots.
- **Full `cordis-ssr` Path (`render_via_ssr_document_stream_async`, L362-402)**:
  - Converts `SegBuf` into `cordis_ssr::Html` nodes (preserving `CleanHtmlValidator` cleanliness so clean chunks skip `</template>` escaping, while dirty `{@html}` chunks are safely escaped inside OOO `<template>` shells) and drains `cordis_ssr::render_stream_with_options`.

#### Streaming Entrypoint: `render_stream` & `TemplateStream` (L404-445)

- **`TemplateStream`**: Implements `futures_core::Stream<Item = Result<String, TemplateError>>`, wrapping either a single-chunk ready stream or a `cordis_ssr::DocumentStream` + optional `RenderPermit` (released automatically on drop).
- `render_stream(tpl, props, ctx)`: Validates nonce/abort/bootstrap URLs, evaluates `SegBuf`, fires `on_shell_ready`/`on_all_ready`, and returns `TemplateStream` supporting both `StreamingMode::OutOfOrder` (Suspense `<template id="cordis-c-N">` shells) and `StreamingMode::InOrder`.

---

### 2. `crates/cordis-template/src/server.rs`

Compiled only under `#[cfg(all(feature = "server", not(target_arch = "wasm32")))]`. Integrates `TemplateService` with `cordis-server::Server`.

#### Guard Types (L14-48)

- **`AbortOnDrop(tokio::task::AbortHandle)` (L14-21)**: Aborts a spawned background task (e.g., `spawn_blocking` template evaluation or async head collection) immediately if the HTTP request handler is dropped/cancelled.
- **`GuardedTemplateStream` (L23-48)**: Wraps `TemplateStream` + optional `AbortOnDrop` + `RenderPermit` + `ResponseMeta`, forwarding chunks to `cordis_server::Body` while guaranteeing permit release and task abort if the client disconnects mid-stream.

#### Route Mounting Functions (L50-146)

- **`mount_template_route(ctx, route_path, template_path, props_fn)` (L50-98)** (Buffered HTTP route):
  1. Looks up `Server` (`std:server`), `TemplateService` (`std:template`), optional `RenderHead` (`std:ssr`), and optional `TemplateSlotResolverService` (`std:template:slot-resolver`) from `ctx`.
  2. Acquires `RenderPermit` (returns HTTP 503 if overloaded).
  3. Prepares per-request `RenderOptions` (CSPRNG CSP nonce, validated bootstrap URLs, deduplicated `Link` preload headers; invalid bootstrap URLs fail closed with HTTP 500).
  4. **Inline Fast Path**: If no active `RenderHead`, no async slots, no bootstrap scripts, and `try_render_inline` succeeds, returns HTTP 200 immediately without `spawn_blocking`.
  5. **Concurrent Execution**: Otherwise runs template evaluation (via `spawn_blocking` + async slot resolution) and `RenderHead::collect_async_with_options` **concurrently** under a unified `render_timeout` deadline (`None` when `render_timeout_ms == 0`). If either fails in `ErrorMode::Strict` or the deadline expires, the sibling future is immediately dropped/aborted and HTTP 500 is returned.
  6. Merges `RenderHead` nodes before `</head>`, injects bootstrap scripts once, sets `Content-Type: text/html; charset=utf-8`, `Content-Security-Policy` header with per-request nonce, `Link` preload headers (if `emit_link_headers`), and any headers added via `PageInfo::response`.
- **`mount_template_stream_route(ctx, route_path, template_path, props_fn)` (L100-146)** (Streaming HTTP route):
  - Same permit/nonce/bootstrap/head setup as `mount_template_route`.
  - Auto-detects crawler/bot `User-Agent` via `cordis_ssr::is_bot_user_agent` (switching to `StreamingMode::InOrder` / buffered shell for bots).
  - Overlaps `spawn_blocking` template evaluation concurrently with async `RenderHead` hooks, then streams chunks via `GuardedTemplateStream` into `cordis_server::Response`.

---

## Part 3: Exaggerated / Redundant Code Notes (`render.rs` & `server.rs`)

1. **Dead Public API (`src/render.rs:32-34, 49-51`)**: `TemplateSlotResolver::has_head_hooks(&self) -> Option<bool>` and `TemplateSlotResolverService::has_head_hooks(&self)` are never called anywhere in the workspace (`RenderHead::has_active_hooks()` is queried directly instead). Removing or deprecating this method would also clean up its unused implementation in `crates/cordis-cli/src/runtime/mod.rs:360`.
2. **Duplicated Single- vs Multi-Pending Tail Logic (`src/render.rs:322-356`)**: The 1-pending fast path and the `FuturesUnordered` multi-pending path repeat the `resolve_one_flat_pending` call, `total` byte accounting, `check_max_output_with_opts`, and `Seg::Ready` writeback. The branching itself is a worthwhile optimization (avoiding `FuturesUnordered` heap allocation for 1-slot templates), but the shared 6-line writeback/accounting block could be factored into a small helper closure.
