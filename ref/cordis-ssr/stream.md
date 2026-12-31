# `cordis-ssr` — Streaming Engine, Blocking Waves, In-Order, Splicing & JS Runtimes Reference

This document provides **Part 2** (dependencies, complete symbol inventory, workspace usage sites, and line-by-line rationale) for:

- `crates/cordis-ssr/src/stream/mod.rs`
- `crates/cordis-ssr/src/stream/engine.rs`
- `crates/cordis-ssr/src/stream/blocking.rs`
- `crates/cordis-ssr/src/stream/in_order.rs`
- `crates/cordis-ssr/src/stream/splice.rs`
- `crates/cordis-ssr/src/defer_runtime.js`
- `crates/cordis-ssr/src/island_runtime.js`
- `crates/cordis-ssr/src/swap_runtime.js`

---

## 1. `crates/cordis-ssr/src/stream/mod.rs` (419 lines, `#[cfg(feature = "runtime")]`)

### Imports & Submodules

- Submodules: `mod blocking; mod engine; mod in_order; pub(crate) mod ppr; mod splice; mod walk;`.
- Internal: `error`, `escape`, `head`, `html`, `response`, `sanitize`, `scan`.
- External: `bytes::Bytes`, `futures_util::{Stream, StreamExt}`, `tokio::time::{Instant, Sleep}`.

### Constants, Structs, Types & Functions

| Symbol                                                                                                                                                                                                            | Kind                              | Lines   | Used In                                                                                                                                                                                                                                                                                                                                                                                             |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SWAP_RUNTIME_BODY` / `ISLAND_RUNTIME_BODY` / `DEFER_RUNTIME_BODY`                                                                                                                                                | `pub const &str` (`include_str!`) | 31-35   | Embeds `swap_runtime.js`, `island_runtime.js`, `defer_runtime.js` at compile time. Tested directly in Node.js VM tests.                                                                                                                                                                                                                                                                             |
| `SCRIPT_SELF_REMOVE`                                                                                                                                                                                              | `const &str`                      | 37      | Inline `Document.prototype` `currentScript` self-removal snippet appended to emitted runtime scripts (see Part 3 Finding #5).                                                                                                                                                                                                                                                                       |
| `BoxByteStream` / `HtmlStream` / `PreparedStream`                                                                                                                                                                 | `pub type` / `pub struct`         | 40-105  | `HtmlStream` wraps `StreamEngine` implementing `Stream<Item = Result<String, SsrError>>`. `PreparedStream` bundles `{ stream: HtmlStream, response: ResponseMeta }` after all blocking waves & link headers are resolved; consumed by `cordis-server/src/response/{mod,into}.rs` and `cordis-template/src/server.rs`.                                                                               |
| `TimeoutFuture`                                                                                                                                                                                                   | `pub(crate) struct`               | 107-135 | Absolute-deadline (`tokio::time::Instant`) + `AbortSignal` wrapper around any `BoxHtmlFuture` / `BoxDataFuture`. Ensures delayed first polls do not extend the deadline (verified by `timeout_future_uses_absolute_deadline_under_delayed_poll`).                                                                                                                                                   |
| `write_script_open` / `write_swap_runtime` / `write_island_runtime` / `write_defer_runtime` / `write_bootstrap_scripts` / `validate_bootstrap` / `validate_opt_nonce`                                             | `pub(crate) fn`                   | 137-215 | Centralized CSP3-nonce-enforcing script emitters and bootstrap validators.                                                                                                                                                                                                                                                                                                                          |
| `StreamCore`                                                                                                                                                                                                      | `pub(crate) struct`               | 217-270 | Shared state across OOO and in-order streaming: `opts: RenderOptions`, `head_collector`, `root_attrs`, `emitted_links: LinkHeaderSet`, `has_islands`, `has_defer`, `emitted_swap_rt`, `emitted_island_rt`, `emitted_defer_rt`, `emitted_bytes`, `next_slot_id`, `slot_count`, `deadline: Option<Instant>`, `deferred_head_seen: HashSet<String>`. Includes `synthesize_links_with` (lines 230-240). |
| `InFlightQueue<T>`                                                                                                                                                                                                | `pub(crate) struct`               | 272-358 | O(1) slot-indexed async boundary tracker: inline array of 64 slots (`Small`) that spills to `Vec` (`Large`) beyond 64 concurrent boundaries, using `FuturesUnordered` for O(1) ready wakeups instead of linear polling across 1,024 boundaries (verified by `o1_suspense_boundary_tracking_1024_boundaries_ooo_and_in_order`).                                                                      |
| `stream_from_engine`                                                                                                                                                                                              | `pub(crate) fn`                   | 360-372 | Converts `Result<StreamEngine, SsrError>` into `HtmlStream`, invoking `on_shell_error` / `on_error` on failure. **Note:** takes quirky 1-tuple `opts_cbs: (&RenderOptions,)` (see Part 3 Finding #6).                                                                                                                                                                                               |
| Public APIs: `render_to_string`, `render_to_string_with_options`, `render_stream`, `render_stream_with_options`, `prepare_stream`, `prepare_stream_with_options`, `into_box_byte_stream`, `render_to_string_sync` | `pub fn` / `pub async fn`         | 374-419 | Primary crate entrypoints used by `cordis-server`, `cordis-template`, `cordis-package-wasm`, and tests.                                                                                                                                                                                                                                                                                             |

---

## 2. `crates/cordis-ssr/src/stream/engine.rs` (449 lines)

### Imports

- `super::{blocking, in_order::InOrderState, ppr::state::PostponedState, splice, walk, InFlightQueue, StreamCore, TimeoutFuture, ...}`.

### Symbols & Rationale

| Symbol                        | Kind                | Lines   | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------- | ------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EnginePhase`                 | `enum` (private)    | 20-38   | State machine phases: `ShellPending` -> `StreamingOoo` / `StreamingInOrder` -> `EmittingTail` -> `Done`.                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `PendingBoundary`             | `struct` (private)  | 40-52   | Tracks each in-flight `Suspense` or `DeferData` future: `{ slot_id, is_defer, key, error_fallback, scanner_ctx, fut }`.                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `StreamEngine`                | `pub(crate) struct` | 54-75   | Core `Stream` engine driving both `OutOfOrder` and `InOrder` streaming and PPR resumption (`try_new_owned`, `try_from_postponed`, `poll_next`).                                                                                                                                                                                                                                                                                                                                                                                                    |
| `StreamEngine::init_ooo_core` | `fn`                | 328-365 | Walks initial shell via `walk_body_then_head`, splices hoisted `<head>` and `<html>`/`<body>` attributes, synthesizes RFC 8288 `Link` headers (note: duplicates `StreamCore::synthesize_links_with` — see Part 3 Finding #9), injects `swap_runtime.js` if any OOO slots exist, and queues pending `Suspense`/`DeferData` futures into `InFlightQueue`.                                                                                                                                                                                            |
| `StreamEngine::poll_ooo`      | `fn`                | 140-260 | Polls `InFlightQueue` + `AbortSignal` + `render_timeout`. On each completed `Suspense` boundary: walks resolved `Html` with `TemplateScanner` (capturing nested boundaries and late head/root attrs), wraps in `<template id="cordis-t-N">...</template><script nonce=...>$cordisRC(N);...</script>` (splitting formatted closing `</body></html>` tail so scripts land inside `<body>`), and updates `emitted_bytes`. On `DeferData`: emits `<script nonce=...>$cordisD("key",JSON.parse("..."));...</script>` using `write_escaped_script_json`. |
| `StreamEngine::emit_tail`     | `fn`                | 262-326 | Emits deferred `island_runtime.js` (if any islands appeared), `bootstrap_scripts` / `bootstrap_modules` / `bootstrap_script_content`, closing `</body></html>` tail, and fires `on_all_ready`.                                                                                                                                                                                                                                                                                                                                                     |

---

## 3. `crates/cordis-ssr/src/stream/blocking.rs` (256 lines)

### Symbols & Rationale

| Symbol                  | Kind                  | Lines  | Purpose                                                                                                                                                                                                                                                                                                                                                                                                 |
| ----------------------- | --------------------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `resolve_blocking_tree` | `pub(crate) async fn` | 18-256 | Frontier-based wave resolver for `Html::Blocking` nodes. Walks the tree in parallel waves up to `max_blocking_depth` (default 128), traversing into `Suspense` loading/error fallbacks and `Element`/`Fragment`/`Head` children, polling all blocking futures at the current frontier concurrently via `FuturesUnordered` under the shared `render_timeout` / `shell_timeout` / `AbortSignal` deadline. |

### Line-by-Line Rationale

- **Shared deadline across waves:** `prepare_stream_with_options` creates a single `Instant` deadline before calling `resolve_blocking_tree` and passes it into `StreamEngine`, preventing nested blocking waves + suspense boundaries from multiplying `render_timeout`.
- **Pre-await depth & walk-budget enforcement:** Depth and node-count limits are checked before polling wave N+1 so a malicious 129-level blocking chain never polls wave 129 (verified by `ooo_prepare_stream_enforces_max_blocking_depth_without_polling_wave_129`).

---

## 4. `crates/cordis-ssr/src/stream/in_order.rs` (547 lines)

### Symbols & Rationale

| Symbol                                                                 | Kind                | Lines  | Purpose                                                                                                                                                                                                                                                                       |
| ---------------------------------------------------------------------- | ------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Seg`                                                                  | `pub(crate) enum`   | 15-24  | Ordered stream segment: `Raw(String)`, `Slot { id, error_fallback, scanner_ctx }`, `DeferSlot { key }`.                                                                                                                                                                       |
| `InOrderState`                                                         | `pub(crate) struct` | 26-80  | FIFO segment queue (`VecDeque<Seg>`) + `ready_map` (stores resolved HTML for out-of-order-completing slots until they reach the head of the queue) + `head_flushed` flag + `unspliced_head` / `unspliced_root_attrs` buffers + `Html5Scanner` state for pre-flush fast slots. |
| `InOrderState::init` / `from_ppr` / `poll_next` / `flush_ready_prefix` | `pub(crate) fn`     | 82-547 | Implements zero-swap-JS ordered streaming (used by `StreamingMode::InOrder` and `StreamingMode::Auto` for bots).                                                                                                                                                              |

### Line-by-Line Rationale

- **Deferred head flush & unspliced root attrs:** Until the first `</head>` (or first pending slot blocking `</head>`) is ready, `InOrderState` buffers prefix segments so hoisted `<head>`, `<html>`, and `<body>` attributes discovered before the first blocking point are spliced directly into the real document `<head>`/`<html>`/`<body>`. Late head tags discovered _after_ `</head>` is flushed are deduplicated against `deferred_head_seen` and safely emitted in-place (with CSP nonces propagated) or dropped if in inert/rawtext context.
- **Memory-DoS cap on `ready_map`:** Fast later slots completing while an earlier slot is slow buffer in `ready_map`; `InOrderState` enforces `max_output_bytes` across buffered + emitted bytes to prevent unbounded RAM growth (verified by `in_order_ready_buffering_enforces_max_output_bytes_cap_and_prevents_memory_dos`).

---

## 5. `crates/cordis-ssr/src/stream/splice.rs` (352 lines)

### Symbols & Rationale

| Symbol                       | Kind                                  | Lines   | Purpose                                                                                                                                                                                                                                                                        |
| ---------------------------- | ------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `splice_head_and_root_attrs` | `pub(crate) fn`                       | 18-130  | Locates `</head>` (via `find_head_close`, skipping scripts, comments, rawtext, foreign content, and quoted attributes) and `<html>` / `<body>` start tags, injecting hoisted head HTML and merging `HtmlAttrs` / `BodyAttrs` in a single linear forward pass.                  |
| `merge_start_tag_attrs`      | `pub(crate) fn`                       | 132-235 | Linear-time multi-attribute splicer: parses existing attributes on `<html>`/`<body>`, merges `class` values, overrides/appends new attributes with proper HTML escaping and UTF-8-safe ASCII lowercasing, preserving braces, JSON, slashes, entities, and trailing attributes. |
| `split_closing_body_html`    | `pub(crate) fn(&str) -> (&str, &str)` | 237-285 | Splits trailing `</body></html>` (tolerant of whitespace and ASCII case) so OOO swap scripts and bootstrap scripts are injected _before_ `</body>` rather than after `</html>`.                                                                                                |
| `inject_nonces_in_html`      | `pub(crate) fn`                       | 287-330 | Uses `Html5Scanner` to find valid non-inert `<script>` and `<style>` open tags lacking a `nonce=` attribute and splices ` nonce="<nonce>"` in a single linear pass.                                                                                                            |

---

## 6. Embedded Client JS Runtimes (`src/*_runtime.js`)

### 6.1 `crates/cordis-ssr/src/swap_runtime.js` (276 lines)

- **Global API:** `window.$cordisRC(id, prefix = '')` (invoked by OOO `<script>` chunks; formatted cleanly with `oxfmt`).
- **DOM-clobbering defense (lines 2-15):** Resolves `Document.prototype` property descriptors (`documentElement`, `head`, `body`, `activeElement`, `currentScript`) and `Document.prototype.getElementById` / `createElement` via `.call(document)` so `<form id="head">` or `<img name="currentScript">` cannot hijack runtime DOM operations.
- **Swap algorithm:** Finds `<template id="cordis-c-N">` and `<template id="cordis-s-N">` / `<!--/cordis-s-N-->` boundary markers, waits for any pending stylesheet `<link rel="stylesheet">` loads (with a 5s fallback timeout), preserves `document.activeElement` focus if inside the replaced range, moves template content into the boundary, extracts hoisted `cordis-head-*` / `cordis-ha-*` / `cordis-ba-*` markers (deduplicating head elements including `<script src>` without overwriting shell-owned keys, inserting `<style>` / `<link>` into precedence-ordered buckets), announces completion to an ARIA `cordis-live` polite region, and self-removes the current `<script>`.

### 6.2 `crates/cordis-ssr/src/island_runtime.js` (251 lines)

- **Global API:** `<cordis-island>` Custom Element, `window.$cordisIslands` (Proxy-wrapped registry supporting late registration, whole-object replacement, and prototype-property safety), `window.$cordisRegisterIsland(name, fn)`.
- **Hydration directives:**
  - `load`: hydrates immediately on `connectedCallback`.
  - `idle`: schedules via `requestIdleCallback` (with optional `data-cordis-timeout` ms) or `setTimeout` fallback.
  - `visible`: observes via `IntersectionObserver` (with optional `data-cordis-margin` rootMargin).
  - `media`: watches `window.matchMedia(query)` and hydrates when matched.
  - `only`: client-only island (SSR rendered fallback only).
- **Lazy dynamic import & error isolation:** Validates `data-cordis-module` is same-origin root-relative (`/`) before calling `import(url)`. Decodes Base64 UTF-8 JSON props (`data-cordis-props`), catches sync throws and async rejections, dispatches bubbling `cordis:hydrate` / `cordis:hydrate-error` `CustomEvent`s, and cleans up queued elements in `disconnectedCallback` so detached nodes never hydrate.

### 6.3 `crates/cordis-ssr/src/defer_runtime.js` (65 lines)

- **Global API:** `window.$cordisData` (map of `key -> Promise`), `window.$cordisD(key, val)` (resolves promise or stores already-resolved value), `window.$cordisDE(key, msg)` (rejects promise with `Error(msg)`).
- **DOM-clobbering safe:** Uses `Object.create(null)` for internal resolver maps and `Document.prototype` `currentScript` lookup (`rm`) to self-remove executed data scripts.
