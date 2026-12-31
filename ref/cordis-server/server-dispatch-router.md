# `cordis-server` — Dispatch Pipeline & Radix Router (`src/server/dispatch/`, `src/server/router/`)

This document covers the HTTP dispatch pipeline (`dispatch/{mod,error,timeout}.rs`) and the two-tier exact + compressed radix router (`router/{mod,radix}.rs`). All five files are native-only (`#[cfg(not(target_arch = "wasm32"))]`).

---

## 1. `src/server/dispatch/mod.rs` (541 lines)

### Request Pipeline Stages (`execute_http_pipeline_with_snap`, Lines 122-210)

1. **In-flight accounting (`lines 123-124`)**: Increments `state.active` and creates `ActiveGuard(state)` so `Server::close()` waits for all active requests to finish.
2. **Early reject (`lines 59-67`, `125-127`)**: Returns `503 Service Unavailable` (with `force_close = true`) when `closing && return_503_on_closing`, or `431 Request Header Fields Too Large` when `hbytes > max_header_bytes`.
3. **Context attachment (`lines 128-142`)**:
   - Captures `started_at = Instant::now()` only when `has_on_response` is true.
   - Binds `app_state`, `named_routes`, and `request_decompression` via `req.attach_context(...)`.
   - Computes `req_id_val`: reuses sanitized incoming `request_id_header` if present, otherwise generates `"req-{16 hex chars}"` on a 20-byte stack buffer via `format_req_id` (`lines 51-57`) using `state.req_id` (`CachePadded<AtomicU64>`).
4. **Deadline initialization (`lines 146-151`)**: Creates a lazy `RequestDeadline` (only allocating `DeadlineState` when both global hooks and route timeout overrides exist).
5. **Panic-safe dispatch (`lines 152-169`)**:
   - Runs `dispatch_http_request` wrapped in `AssertUnwindSafe(...).catch_unwind()`.
   - Inside `dispatch_http_request` (`lines 476-509`):
     - Emits `ServerRequestEvent` if listeners exist (`lines 477-480`).
     - Fast path (`lines 481-488`): when `!has_global`, skips `pre_handlers`/`middlewares`/`on_send` completely and calls `dispatch_route_and_fallbacks`.
     - Full path (`lines 489-508`): runs `pre_handlers` -> `middlewares` (`GlobalMwChain` / `step_global_mw`, `lines 464-474`) -> `dispatch_route_and_fallbacks` -> `on_send` (setting `*on_send_ran = true`).
   - On `Err` or panic: invokes `error::handle_error`, and if `!on_send_ran && has_global && !deadline_expired(err_dl)`, still runs global `on_send` hooks best-effort (`lines 160-168`).
6. **Finalization, Security Headers, `HEAD`, & Compression (`lines 170-192`)**:
   - Extracts `HttpResponseData` via `res.into_data()`.
   - Injects `request_id_header` and `security_headers` if absent in a single batch (`set_ntex_if_absent_batch`, `line 172`).
   - For `HEAD` (`lines 174-182`): computes `content_length` from body or `Content-Length` header and replaces body with `FinalizedBody::Head { content_length }` (clearing trailers).
   - For non-`HEAD` (`lines 183-192`): runs `apply_response_compression` (`lines 213-243`, offloading buffered payloads >= 16 KiB via `compress_bytes_offload_native` and wrapping streams via `compress_stream_native`), and populates `content_length` on stream bodies from the `Content-Length` header if present.
7. **Response hooks (`lines 193-208`)**:
   - Runs `on_response_sync` hooks with zero-alloc `ResponseRef` (catching panics).
   - Runs async `on_response` hooks with owned `ResponseInfo` (catching panics).

### Route & Fallback Dispatch (`dispatch_route_and_fallbacks`, Lines 245-461, 511-540)

- **Asterisk `OPTIONS *` (`lines 416-425`)**: Responds `200` with `Allow: <server_allow_header()>` immediately.
- **Single-route fast path (`RouteLookup::Single`, `lines 428-446`)**:
  - Checks `ServerRouteCheckEvent` (`route_bailed`, `lines 79-81`).
  - Applies `RequestOverrideGuard` (`apply_route_request_overrides`, `lines 84-90`).
  - When `scoped_state.is_none()` and `req.try_activate_direct(...)` succeeds, invokes the route directly with zero `RouteStep` allocation; deactivates if the handler declines without finalizing.
  - Otherwise delegates to `#[cold] invoke_single_with_step` (`lines 399-412`) using `ChainPersistGuard` (`lines 339-351`). _(See Part 3 Finding #13 for `ChainPersistGuard` duplication with `step_route_chain`.)_
- **Multi-route chain (`RouteLookup::Matched`, `lines 355-379`, `511-540`)**:
  - Upgrades `dl` to pausable if any matched route overrides `timeout_ms`.
  - Executes `step_route_chain`, threading `RouteNextState::Routes` so handlers can delegate via `next.run()`.
- **405 / `OPTIONS` (`respond_allow`, `lines 92-116`; `resolve_other_methods`, `lines 321-337`)**:
  - Auto-answers `OPTIONS` with `200` + `Allow`.
  - Returns `405 Method Not Allowed` + `Allow` (bypassing error-hook overhead when no global/error/request hooks are registered).
- **Fallbacks & 404 (`run_fallbacks`, `lines 245-261`; `finish_unmatched_cold`, `lines 383-395`)**:
  - Iterates `snap.fallbacks.index.match_longest_first(req.path())`, setting default status `404` before each fallback; if none finalize, returns `404 Not Found`.

---

## 2. `src/server/dispatch/error.rs` (128 lines)

- `panic_message(p)` (`lines 15-17`): Extracts `&str` or `String` payload from `catch_unwind`, defaulting to `"unknown panic"`.
- `write_error_body` (`lines 31-82`) & `finish_error_response` (`lines 19-29`):
  - Supports `ErrorFormat::Legacy` (`{ status, message, code? }`, `application/json`) and RFC 9457 `ErrorFormat::ProblemDetails` (`{ type: "about:blank", title, status, detail, code? }`, `application/problem+json`).
  - When `feature = "json"` is disabled, encodes with Postcard (`POSTCARD_CONTENT_TYPE`) instead.
  - **Zero-allocation static fast paths (`lines 55-77`)**: Pre-baked static byte slices (JSON) or `LazyLock<NativeBytes>` (Postcard) for the most common `404 Not Found` and `405 Method Not Allowed` responses.
- `handle_error` (`lines 84-127`):
  1. Calls `res.reset_for_error()` (preserving CORS + `Vary` headers).
  2. Iterates longest-prefix scoped `error_hooks` chained with global `on_error` hooks (`line 88`), each bounded by `deadline` and `catch_unwind`:
     - If a hook finalizes `res` and returns `Ok(())`, stops immediately.
     - If a hook returns `Ok(())` without finalizing, resets `res` and continues to the next hook.
     - If a hook returns `Err(next_err)` or panics, replaces `err` and continues.
  3. Emits `ServerErrorEvent` cascade (`lines 112-119`) if not yet finalized or timed out.
  4. Renders the final `ServerError`: `Http(e)` uses `e.status`/`e.message`/`e.code`/`e.headers`; `Internal`/`Core` renders `500` with `code = "INTERNAL_ERROR"`, redacting the message to `"Internal Server Error"` unless `config.expose_internal_errors` is true (`lines 120-126`).

---

## 3. `src/server/dispatch/timeout.rs` (137 lines)

Lazy, pausable request/route timeout engine.

- `DeadlineState { depth: AtomicUsize, extra_ns: AtomicU64, notify: Notify }` (`lines 12-17`): Tracks nested route-timeout pauses (`depth > 0`) and accumulates paused nanoseconds (`extra_ns`) so the outer request deadline is shifted forward by the time spent inside a route with its own `timeout_ms` override.
- `RequestDeadline { timeout_ms, base: Option<Instant>, state: Option<Arc<DeadlineState>> }` (`lines 19-44`):
  - `effective()` (`lines 39-43`): Returns `base + Duration::from_nanos(extra_ns)`.
- `with_lazy_sleep` (`lines 68-77`): Polls `fut` **first** before allocating `Box::pin(tokio::time::Sleep)`. Fast synchronous/single-poll handlers never touch the Tokio timer wheel! On timeout returns `HttpError(408, "Request Timeout")`.
- `with_route_timeout` (`lines 79-110`):
  - When `override_ms` is `Some(ms)`: installs an RAII `PauseGuard` incrementing `depth` (and on final `depth` drop adding `started.elapsed()` to `extra_ns` and notifying waiters), then runs `fut` with `ms` (`0` = unlimited).
  - When `override_ms` is `None`: runs under the outer `RequestDeadline` (skipping timer when `depth > 0` or `timeout_ms == 0`).
- `with_pausable_deadline` (`lines 112-132`): Races `fut` against a loop that sleeps on `st.notify` while paused (`depth > 0`) and sleeps until `dl.effective()` when active.

---

## 4. `src/server/router/mod.rs` (395 lines)

Two-tier router combining an O(1) exact-path table with a compressed dynamic radix tree.

### `RouteTable<E>` (Mutable Builder, Lines 25-152)

- Stores `exact: RouteMap<String, ExactPathEntry<E>>`, `dyn_root: DynamicRadixNode<E>`, `dyn_count`, `methods: MaskCounts`, `index: RouteMap<u64, Vec<RouteLocation>>` (for O(1) route removal by ID), `descriptors: BTreeMap<u64, Arc<RouteDescriptor>>`, and `named: RouteMap<Box<str>, Vec<(u64, NamedTemplate)>>`.
- **Optional parameter expansion (`insert`, `lines 69-108`)**:
  - Up to `MAX_OPTIONAL_PARAMS = 4` (`:id?` / `{id?}`) segments per route (excess optional params degrade to required params).
  - Expands all `2^k` subsets in reverse bit order (most specific first), deduplicating identical `CompiledSeg` shapes and inserting each variant into either `exact` or `dyn_root`.
- **`compile_snapshot(&self)` (`lines 139-151`)**:
  - Builds `exact_len_mask: u64` (64-bit length bloom filter over all exact paths).
  - Precomputes `has_dynamic_overlap: bool` for every exact path via `dyn_root.visit_exact_path` so non-overlapping exact routes skip the dynamic radix tree entirely on lookup!
  - Compiles `DynamicRadixNode` into compressed `CompiledNode`, and builds `NamedRouteIndex` (last-registered route wins on duplicate names).

### `CompiledRouteTable<E>` (Immutable Lookup, Lines 154-342)

- `HitAcc<'s, E>` (`lines 159-197`): `Empty` | `One` | `Many(Vec)` — avoids `Vec` allocation when 0 or 1 route matches.
- `lookup_exact` (`lines 243-266`): Checks `exact_len_mask` bit before hashing; normalizes redundant slashes (`//`) on a 128-byte stack buffer for paths <= 128 bytes.
- `lookup` (`lines 295-341`):
  - **Fast path (`lines 298-311`)**: Exact hit with `!ex.has_dynamic_overlap` returns `RouteLookup::Single` directly with zero allocations, or computes `405 MethodNotAllowed` directly from `ex.mask & !M_ALL`.
  - **General path (`lines 312-340`)**: Single-pass `dyn_root.visit_lookup` collects both matching routes (`HitAcc`) and `other_mask` simultaneously so a 405 never needs a second tree walk unless `has_route_check` or a custom method (`M_CUSTOM`) is present.

### `PrefixIndex` & `PrefixMatchIter` (Lines 343-394)

- Used by `PrefixTable` in `state.rs` for scoped `fallbacks` and scoped `on_error` hooks.
- `match_longest_first(path)` (`lines 386-393`) walks path prefixes from longest to root (`""`), yielding hook IDs in reverse registration order (`BTreeSet::iter().rev()`, LIFO within each prefix).

---

## 5. `src/server/router/radix.rs` (750 lines)

### Buffers, Method Bitmasks & Path Helpers (Lines 1-198)

- `CapBuf<'a>` (`lines 12-65`): 8-slot inline slice buffer spilling to `Vec` (zero alloc for routes with <= 8 params). _(See Part 3 Finding #12.)_
- **11-bit method bitmask (`lines 66-76`, `120-129`, `145-172`, `181-193`)**: `M_GET`..`M_CONNECT`, `M_ALL`, `M_CUSTOM`. `HEAD` requests match `M_HEAD | M_GET | M_ALL` (`line 122`). `MaskCounts` reference-counts each bit in `[u32; 11]` so node method masks stay exact on route removal. `format_allow_header_from_mask` returns static `Cow::Borrowed` strings for the 4 most common `Allow` sets (`lines 166-169`).
- `next_seg` (`lines 97-105`) uses `cordis_integrity::find_byte_swar` (`find_byte`) to split segments without allocation.

### Segment Parser & `InlineMatcher` (Lines 199-314)

- `parse_segment(seg)` (`lines 278-314`) recognizes:
  - Wildcards: `*`, `*name`, `{*}`, `{*name}` -> `ParsedSeg::Wildcard`
  - Required/optional params: `:name`, `:name?`, `{name}`, `{name?}` -> `ParsedSeg::Param` / `OptParam`
  - Inline multi-param segments (e.g., `files-:id.:ext` or `v:major.:minor`): splits into `InlineMatcher { prefix, seps, suffix, min_len }` + parameter names. Rejects adjacent parameters with empty separator (`:a:b` -> treated as `Static`).
- `InlineMatcher::match_seg` & `matches_no_cap` (`lines 211-251`): Pre-checks `seg.len() >= min_len`, strips prefix/suffix, and scans single-byte separators with SWAR `find_byte` while ensuring every capture is at least one UTF-8 character. _(See Part 3 Finding #10 for duplication between `match_seg` and `matches_no_cap`.)_

### Radix Tree Compression & Traversal (Lines 315-606)

- `RadixNode<E, M>` (`lines 321-335`) parameterized by metadata `M`: `MaskCounts` (`DynamicRadixNode`) during mutation, `CompiledMeta { mask: u16, prefix: Box<str> }` (`CompiledNode`) in compiled snapshots.
- `CompiledNode::from_dynamic` (`lines 402-420`): Path-compresses chains of single-static-child nodes into a single `prefix` (`"api/v1/users"`), reducing pointer chasing during lookup.
- `CompiledNode::visit` (`lines 424-477`), `visit_other_only` (`lines 479-516`), and `visit_lookup` (`lines 518-605`):
  - Prune entire subtrees in O(1) via `(node.meta.mask & req_mask) == 0`.
  - Use an iterative loop (zero recursion) when a node has only a single static or param branch (`!has_inline && !has_wc && (has_stat ^ has_param)`).
  - Backtrack `CapBuf` via `cap.truncate(before)` across sibling branches.
  - _(See Part 3 Finding #11 for structural duplication across the three traversal methods.)_

### Reverse Routing: `UrlParam`, `render_route_template` & `NamedRouteIndex` (Lines 607-749)

- `UrlParam` (`lines 607-619`): Implemented for `(K, V)` and `&(K, V)` where `K, V: AsRef<str>`.
- `push_encoded` (`lines 625-637`): RFC 3986 unreserved fast path (`A-Za-z0-9-._~`) avoiding percent-encoding allocations for clean values; optionally encodes separator's first byte in inline segments to prevent delimiter ambiguity.
- `render_route_template` (`lines 638-706`):
  - Encodes `"."` as `"%2E"` and `".."` as `"%2E%2E"` in param segments (`lines 648-650`) and rejects `"."`, `".."`, or empty segments in wildcards (`lines 694-697`) to prevent path traversal in generated URLs.
  - **Anti-shifting validation (`lines 664-668`, `688-692`)**: Tracks `omitted_opt`; providing a later optional parameter or non-empty wildcard after omitting an earlier optional parameter returns `400 INVALID_ROUTE_PARAM` because the resulting URL would shift the later value into the earlier parameter's slot!
- `NamedRouteIndex::url_for` (`lines 716-748`): Uses an 8-slot inline parameter array spilling to `Vec` (last duplicate key wins via `.rev()`). _(See Part 3 Finding #12.)_
