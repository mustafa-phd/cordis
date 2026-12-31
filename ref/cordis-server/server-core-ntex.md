# `cordis-server` — Server Core, State, Groups, Unix Socket & ntex Adapter (`src/server/`)

This document covers the five files directly under `crates/cordis-server/src/server/`: the `Server` facade (`mod.rs`), concurrent snapshot state (`state.rs`), route groups & hook composition (`group.rs`), Unix domain sockets (`unix_socket.rs`), and the ntex runtime / `PayloadSlab` / trailer framing adapter (`ntex.rs`). All files in `src/server/` are native-only (`#[cfg(not(target_arch = "wasm32"))]`).

---

## 1. `src/server/mod.rs` (578 lines)

### Handler & Middleware Combinators (Lines 32-94)

- `RouteNext` (`lines 42-76`): Enum-backed continuation (`Noop`, `Global(Arc<GlobalMwChain>)`, `Hooks(Arc<HookMwChain>)`, `Routes(Arc<RouteChainCtx>)`) + `idx: usize`. Calling `next.run()` advances the active chain without nested `Box<dyn Fn>` closures per middleware layer.
- `HttpMiddleware` (`line 78`): `Arc<dyn Fn(Request, Response, RouteNext) -> BoxFuture<'static, Res<Option<HttpResponseData>>> + Send + Sync + 'static>`.
- `async_handler` (`lines 80-85`): Adapts `Fn(Request, Response) -> Fut<Output = Res>` into `HttpMiddleware`.
- `typed_handler` (`lines 87-90`): Adapts any `Handler<T>` (from `src/extract.rs`) into `HttpMiddleware`.
- `async_middleware` (`lines 92-94`): Adapts `Fn(Request, Response, RouteNext) -> Fut` into `HttpMiddleware`.

### Registration Macros (Lines 96-191)

- `impl_route_methods!` (`lines 96-155`): Shared between `Server` (`ctx: &Context` parameter) and `RouteGroup` (uses stored `self.ctx`). Generates:
  - `on`, `on_with_options`, `on_with_hooks`
  - `handle`, `handle_with_options`, `handle_with_hooks`
  - Verb shorthands for `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `all` (`<verb>`, `<verb>_async`, `<verb>_handler`)
  - WASM route helpers: `register_wasm_route`, `register_typed_wasm_route`, `fallback_async`, `fallback_typed_wasm`.
- `impl_hook_builders!` (`lines 157-191`): Generates `pre_handler`, `middleware`, `wrap`, `on_send` for `Server`, `RouteHooks`, and `RouteGroup`.

### `Server` & `Service` Implementation (Lines 193-577)

- `impl Service for Server` (`lines 198-209`): Registers under `"std:server"` with `Metadata = ServerIntercept`. `merge_intercept` concatenates nested fiber path prefixes via `join_prefix`, ignoring `"/"`.
- `build_state` (`lines 212-249`): Precompiles `request_id_header: Option<HeaderName>`, `security_headers: Vec<(HeaderName, HeaderValue)>`, and `request_decompression` (`None` when equal to default to skip cloning on the hot path).
- `register_in_ctx` (`lines 251-266`): Provides `"std:server"` on `ctx` and registers a fiber `EffectOutput::async_disposer` calling `srv.close().await` automatically when the Cordis scope disposes.
- `Server::start(ctx, cfg)` (`lines 268-351`):
  - **Unix socket path (`lines 273-299`)**: Rejects empty/NUL paths, TLS over UDS, and `mode > 0o777`; binds on a `spawn_blocking` thread via `bind_unix_listener` with `UnixSocketCleanup` RAII guard (cleaning up even if the `oneshot` receiver is dropped on cancellation).
  - **TCP path (`lines 300-311`)**: Rejects `unix_socket_mode` without `unix_socket`; iterates `port..=max_port` in `spawn_blocking` to bind the first available port.
  - **TLS (`lines 312-315`)**: Compiles `TlsServerConfig` via `build_ntex_tls_server_config`.
  - **ntex thread (`lines 316-349`)**: Spawns a dedicated OS thread (`"cordis-server-{port}"` or `"cordis-server-unix"`) running `ntex::run_ntex`. Waits on `rrx` for `(ntex::server::Server, ntex::rt::System)`, stores them in `state.runtime`, disarms `sock_cleanup`, and registers in `ctx` (closing cleanly if registration fails).
- `new_in_memory` (`lines 353-361`): Creates a `Server` without opening a socket, for unit tests and `Server::inject` (`lines 533-537`).
- Route/Hook/State APIs (`lines 363-531`):
  - `routes()`, `url_for()`, `group()`, `fallback()`, `prefix_fallback()`, `prefix_on_error()`, `on_error()`, `on_response()`, `on_response_sync()`, `with_state()`, `set_state()`, `remove_state()`, `derive_state()`, `state()`, `has_state()`, `public_url()`.
  - Route/fallback/prefix-error insertions use `write_dirty` (`lines 435-441`) to mark `dispatch_dirty = true` without recompiling the radix tree until the next request (`load_dispatch`), batching bulk startup registrations in O(1) per route.
- `Server::close` (`lines 539-574`):
  - Idempotent via `flags.closing.swap(true, Ordering::AcqRel)`.
  - Drains in-flight requests (`active == 0`) using `tokio::sync::Notify` (`drain`) bounded by `close_timeout_ms` (`lines 542-552`).
  - Stops ntex `Server` (graceful unless `ForceCloseConnections::Force`), stops `ntex::rt::System`, joins the OS thread in `spawn_blocking`, removes owned Unix socket file (`lines 561-565`), and clears all dispatch tables & flags while bumping `dispatch_ver`.

---

## 2. `src/server/state.rs` (304 lines)

Lock-free read-path architecture for dispatching requests across multi-worker ntex threads.

- `RouteEntry` (`lines 13-25`): Stores `desc: Arc<RouteDescriptor>`, `handler: HttpMiddleware`, `scoped_state`, and a prebuilt `static_step: Arc<RouteStep>` (avoiding per-request `RouteStep` allocation for static routes with no path params).
- `PrefixTable<T>` (`lines 30-51`): Pairs `PrefixIndex` with `HashMap<u64, T, FastBuildHasher>` for prefix-scoped fallbacks and `on_error` hooks.
- `GlobalHookSnapshot` (`lines 54-61`) & `DispatchSnapshot` (`lines 73-80`): Immutable `Arc`-wrapped snapshots of compiled routes, global hooks, app state, fallbacks, and error hooks.
- **False-sharing prevention (`lines 120-158`)**:
  - `active: CachePadded<AtomicUsize>` and `req_id: CachePadded<AtomicU64>` are isolated onto distinct 64-byte cache lines.
  - Compile-time `const _: ()` block (`lines 142-158`) asserts alignment, size, and non-overlapping 64-byte cache lines via `std::mem::offset_of!` against `flags` and `ids`.
- **Thread-local `DISPATCH_CACHE` (`lines 96-98`, `209-233`)**:
  - `DISPATCH_CACHE: RefCell<(u64, u64, Weak<DispatchSnapshot>)>` caches `(state_id, dispatch_ver, Weak<DispatchSnapshot>)` per worker thread.
  - On the hot path (`dispatch_dirty == false`), `load_dispatch()` checks `dispatch_ver`, upgrades the `Weak` in thread-local storage, and returns `Arc<DispatchSnapshot>` with **zero `RwLock` acquisition**.
  - On dirty reads (`dispatch_dirty == true`), acquires `dispatch_write`, recompiles only dirty sub-tables (`routes_dirty`, `fallbacks_dirty`, `error_hooks_dirty`), swaps `dispatch_pub`, bumps `dispatch_ver`, drops the old snapshot outside the lock, and refreshes the thread-local cache.
- `ActiveGuard<'a>` (`lines 248-256`): RAII guard decrementing `active` on drop and calling `drain.notify_waiters()` when the last in-flight request completes.
- `dispose_handle!` macro (`lines 258-303`): Generates `HttpRoute`, `FallbackHandle`, and `ServerHookHandle`, each wired to `ctx.effect(...)` for automatic fiber-scoped disposal as well as manual idempotent `.dispose()`.

---

## 3. `src/server/group.rs` (200 lines)

- `join_prefix(prefix, path)` (`lines 15-21`): Joins normalized path segments without double slashes.
- `run_pre_handlers` (`lines 23-31`) & `run_on_send_hooks` (`lines 33-38`): Sequential async hook runners (short-circuiting `pre_handlers` as soon as `res.is_finalized()`).
- `typed_wasm_middleware` (`lines 40-61`): Converts `Request` -> `HttpRequestEnvelope`, invokes `WasmHttpHandler`, validates returned headers via `out.validate_headers()`, and constructs `HttpResponseData`.
- `RouteHooks` (`lines 63-82`), `HookChain`, `HookMwChain`, `step_hook_mw`, `wrap_with_hooks` (`lines 84-132`):
  - Fast path (`line 109`): Returns `cb` untouched if all three hook lists are empty.
  - Fast path (`lines 112-114`): Skips outer async wrapper when only `middlewares` are present.
- `RouteGroup` (`lines 134-199`): Immutable-style builder inheriting `prefix`, `options` (clearing `name` on group-level `with_options`), `hooks`, and `state: Option<Arc<AppStateMap>>`. Supports nested `.group(sub)`, `.with_state()`, `.derive_state::<Outer, Inner>()` (checks group state before server state), `.fallback()`, `.on_error()` (injecting group-scoped state into the error `Request`), and all `impl_route_methods!(group)` / `impl_hook_builders!(hooks)` methods.

---

## 4. `src/server/unix_socket.rs` (61 lines)

Unix-only (`#[cfg(unix)]`) wrapper around `cordis_integrity::unix_socket`.

- `BoundUnixSocket { path, dev, ino }` (`lines 7-21`): Records `(dev, ino)` of the bound socket inode so cleanup never unlinks a socket file replaced by another process.
- `remove_unix_socket_if_owned` (`lines 23-25`): Delegates to `cordis_integrity::unix_socket::remove_unix_socket_if_owned`.
- `UnixSocketCleanup` (`lines 27-54`): RAII drop guard that dispatches blocking unlink onto `tokio::runtime::Handle::try_current().spawn_blocking` if inside a Tokio runtime, or runs synchronously otherwise.
- `bind_unix_listener(path, mode)` (`lines 56-60`): Binds the `UnixListener` (cleaning stale sockets and applying `chmod` if `mode` is `Some`) and returns `(UnixListener, UnixSocketCleanup)`.

---

## 5. `src/server/ntex.rs` (583 lines)

Bridges ntex's single-threaded `!Send` worker runtime to Cordis's `Send` async pipeline.

### `run_ntex` (Lines 25-73)

- Boots `ntex::rt::System::new("cordis-server", DefaultRuntime)`, configures `HttpServiceConfig` (`request_target_validation(true)`, `request_target_normalization(false)` so percent-encoded slashes/dots reach Cordis's router/file-validator intact, keepalive, client timeout, `max_buf_size` raised if `max_header_bytes > 65_535`).
- Constructs `web::HttpServer` with `workers`, `disable_signals()`, optional `max_connections`, and binds via `listen`, `listen_tls(..., ntex::tls::Rustls, ...)`, or `listen_uds`.

### Thread-Local `PayloadSlab` & `NtexPayloadHandle` (Lines 74-333)

- **Why it exists**: `ntex::http::Payload` is `!Send`, whereas Cordis `Request` is `Send` (and may be moved across Tokio tasks or read on the same ntex worker thread). Spawning a bridge task per request would add heavy overhead for every POST/PUT.
- **Eager polling (`poll_ntex_body_eager`, `lines 312-333`)**: Polls up to 2 non-empty chunks synchronously using `Waker::noop()`.
  - Empty payload -> `IncomingBody::Empty`.
  - Complete in 1 chunk -> `IncomingBody::Buffered(first)` (zero slab insertion, zero task spawn!).
  - More chunks or `Pending` -> inserts `(pre: [Option<NativeBytes>; 2], payload)` into thread-local `PAYLOAD_SLAB` returning `NtexPayloadHandle { owner: ThreadId, id, bridge }`.
- **Same-thread vs off-thread reads (`SlabStreamState::poll_next_native`, `lines 208-257`)**:
  - If polled on `owner` thread (`current_thread_id() == handle.owner`), borrows `PAYLOAD_SLAB` directly and polls `entry.payload` in place — **zero channels, zero tasks**.
  - If polled on another thread, calls `handle.promote()` (`lines 188-197`), which sends `SlabCmd::Promote { id, tx }` over the worker's lazy `PayloadBridge` unbounded channel; the worker spawns `drain_promoted_payload` (`lines 156-168`) pumping chunks into a bounded `mpsc::channel(4)` with backpressure (`tx.reserve().await`) and early cancellation (`select(next, tx.closed())`).
- **Drop & Slab Shrinking (`lines 134-140`, `174-186`)**: Dropping `NtexPayloadHandle` removes the slot directly if on `owner` thread, or sends `SlabCmd::Drop(id)` otherwise. `release()` shrinks the `HashMap` when `capacity > 256` and `len * 4 < capacity`.
- `SlabPayloadStream` (`lines 258-281`) & `SlabReadAll` (`lines 282-306`, using `cordis_http::ChunkBatch<NativeBytes>`) enforce `BodyLimit` (`413`) during streaming/buffering.

### Request Ingress & Response Egress (Lines 334-582)

- `handle_ntex_request` (`lines 334-361`):
  - Computes approximate header byte count and calls `check_early_reject` (503 closing / 431 headers too large).
  - Validates HTTP/2 `:authority` vs `Host` consistency via `cordis_integrity::validate_authority_and_host` (`lines 342-350`), synthesizing `Host` from `:authority` when absent on HTTP/2.
  - Captures HTTP/2 trailer sender closure (`nreq.head().stream().cloned()`) at `line 351`.
  - Runs `execute_http_pipeline_with_snap` and encodes via `encode_ntex_response`.
- **Trailers (`lines 362-467`, `516-556`)**:
  - **HTTP/2**: `frame_h2_trailer_stream` forwards chunks and calls `stream.send_trailers(&map)` once the body stream yields `None`.
  - **HTTP/1.1**: `ChunkedTrailerStream` manually writes hex chunk-size headers (coalescing chunks <= 4 KiB into `scratch` to minimize syscalls), finishes with `encode_final_chunk_with_trailers` (`0\r\nKey: Val\r\n\r\n`), sets `Transfer-Encoding: chunked`, and disables ntex's automatic chunking (`r.head_mut().no_chunking(true)`, `line 554`).
  - **HTTP/1.0**: Returns `501 Not Implemented` (`lines 518-522`).
- **Exact-length streaming (`ExactLengthStream`, `lines 468-508`)**: Wraps `Some(len)` streams in `SizedStream::new(len, ExactLengthStream)` to enforce exact byte counts. _(See Part 3 Finding #9.)_
- **HTTP/2 Hop-by-hop stripping (`lines 526-536`)**: Strips `Connection` (plus every header nominated in `Connection`), `Transfer-Encoding`, `Upgrade`, `Keep-Alive`, and `Proxy-Connection` per RFC 9113 §8.2.2.
- **Reason phrases & `Content-Length` (`lines 513`, `524`, `558-580`)**: Applies custom `status_text` if it matches a known canonical reason, preserves explicit `Content-Length: 0` on `Empty`, handles `FinalizedBody::Head` via empty `SizedStream(len)`, transfers headers via `into_ntex()` (zero-copy when `r.headers().is_empty()`), and sets `ConnectionType::Close` when requested.
