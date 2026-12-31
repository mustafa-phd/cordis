# `cordis-server` — Line-by-Line Reference & Architecture Guide

`crates/cordis-server/` implements Cordis's native Rust HTTP server (`std:server`) built on **ntex** with fiber-scoped dynamic routing, radix dispatch, postcard/JSON protocol envelopes, typed Axum-style extractors, signed cookies, SSE, TLS/mTLS (with optional post-quantum key exchange), Unix domain sockets, streaming compression, and built-in middleware.

- **Safety**: `#![forbid(unsafe_code)]` at `crates/cordis-server/src/lib.rs:1` — the entire crate is 100% safe Rust.
- **Target portability**: Core protocol, request/response, extractor, cookie, SSE, accept-negotiation, and middleware configuration types compile on `wasm32`. Native runtime pieces (`server/*`, `tls`, `http::compression`, `response::file::native`, middleware `register` functions, and `Handler` trait) are gated behind `#[cfg(not(target_arch = "wasm32"))]`.
- **Feature flags** (`crates/cordis-server/Cargo.toml:10-20`):
  - `default = ["forwarded", "static-files", "cors", "acl", "rate-limit", "tls", "compression"]`
  - `forwarded`, `cors`, `acl`, `rate-limit` (implies `forwarded`), `static-files` (`dep:cordis-fs`), `ssr` (`dep:cordis-ssr`), `tls` (`ntex/rustls`, `cordis-http/tls`), `compression` (`cordis-http/compression`), `json` (`dep:serde_json`).

---

## Submodule Reference Index (Part 2)

Detailed file-by-file, symbol-by-symbol, and line-by-line documentation is split across the following reference documents:

- [Root, Protocol, Errors, Events, Extractors, TLS & WASM](cordis-server/root-and-protocol.md) — `Cargo.toml`, `README.md`, `src/lib.rs`, `src/error.rs`, `src/events.rs`, `src/extract.rs`, `src/protocol.rs`, `src/tls.rs`, `src/wasm.rs`
- [HTTP Utilities (`src/http/`)](cordis-server/http.md) — `mod.rs`, `accept.rs`, `compression.rs`, `cookie.rs`, `sse.rs`
- [Built-in Middleware (`src/middleware/`)](cordis-server/middleware.md) — `mod.rs`, `acl.rs`, `cors.rs`, `forwarded.rs`, `rate_limit.rs`, `static_files.rs`, `tracing.rs`
- [Request & Parameters (`src/request/`)](cordis-server/request.md) — `mod.rs`, `body.rs`, `params.rs`
- [Response, File Responder & `IntoResponse` (`src/response/`)](cordis-server/response.md) — `mod.rs`, `body.rs`, `file.rs`, `into.rs`
- [Server Core, State, Groups, Unix Socket & ntex Adapter (`src/server/`)](cordis-server/server-core-ntex.md) — `mod.rs`, `state.rs`, `group.rs`, `unix_socket.rs`, `ntex.rs`
- [Dispatch Pipeline & Radix Router (`src/server/dispatch/`, `src/server/router/`)](cordis-server/server-dispatch-router.md) — `dispatch/{mod,error,timeout}.rs`, `router/{mod,radix}.rs`
- [Integration Tests & Benchmarks (`tests/`)](cordis-server/tests.md) — `perf_bench.rs` and all 13 files under `tests/suite/`

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete Directory & File Tree (52 Files)

```text
crates/cordis-server/
├── Cargo.toml                            (52 lines)   Package manifest, features, target-specific deps
├── README.md                             (21 lines)   Crate summary and quick-start snippet
├── src/
│   ├── lib.rs                            (147 lines)  Crate root, helper macros, public re-exports, config_schema()
│   ├── error.rs                          (109 lines)  HttpError, ServerError, default_status_message()
│   ├── events.rs                         (15 lines)   Cordis event keys: server/{request,route-check,route-request,error}
│   ├── extract.rs                        (172 lines)  FromRef, FromRequestParts, FromRequest, Path/Query/Form/State/Extension/MatchedPath, Handler<T>
│   ├── protocol.rs                       (313 lines)  Portable wasm32 config/protocol/route descriptor types + zeroize TLS config
│   ├── tls.rs                            (47 lines)   Native rustls/ntex TlsServerConfig builder (PEM/DER, mTLS, ALPN, PQ-KEX, TLS versions)
│   ├── wasm.rs                           (6 lines)    WasmPluginHandler & WasmHttpHandler function type aliases
│   ├── http/
│   │   ├── mod.rs                        (117 lines)  Header/method/query/Vary/HTTP-date/status helpers
│   │   ├── accept.rs                     (317 lines)  RFC 9110 Accept/Accept-Encoding/Accept-Language content negotiation
│   │   ├── compression.rs                (42 lines)   Native response compression & streaming request decompression helpers
│   │   ├── cookie.rs                     (154 lines)  Cookie parsing, Set-Cookie formatting, BLAKE3-keyed signed cookies + key rotation
│   │   └── sse.rs                        (233 lines)  Server-Sent Events formatting (SseEvent) & native Sse streaming channel
│   ├── middleware/
│   │   ├── mod.rs                        (20 lines)   Feature-gated middleware submodules & register() re-exports
│   │   ├── acl.rs                        (81 lines)   Host ACL middleware (exact + wildcard/suffix matching, 64-bit len bloom mask)
│   │   ├── cors.rs                       (264 lines)  CORS middleware (preflight, origin authority fast-path, precompiled headers)
│   │   ├── forwarded.rs                  (89 lines)   X-Forwarded-* / RFC 7239 Forwarded parsing with TrustProxyMatcher
│   │   ├── rate_limit.rs                 (314 lines)  16-shard fixed-window rate limiter with intrusive slot arena & bounded expiry
│   │   ├── static_files.rs               (336 lines)  Static directory server, glob include/exclude, precompressed variants, SPA fallback
│   │   └── tracing.rs                    (293 lines)  Structured logfmt access logger with background writer thread & on_response_sync hook
│   ├── request/
│   │   ├── mod.rs                        (654 lines)  Request (2-word handle), RequestInner, LazyRequestData, body/header/cookie/param/state APIs
│   │   ├── body.rs                       (175 lines)  RequestBody (Buffered/NativeStream/Stream), BodyLimit enforcement, decompression
│   │   └── params.rs                     (309 lines)  MatchedParams (inline 4-slot / Vec), ParamVal, RouteParams, ParamsDeserializer
│   ├── response/
│   │   ├── mod.rs                        (529 lines)  Response (Arc<ResponseSlot>), ResponseBatch, security headers, SSR/streaming helpers
│   │   ├── body.rs                       (312 lines)  FinalizedBody, HttpResponseData, ResponseParts, ResponseRef, ContentDisposition, trailers
│   │   ├── file.rs                       (929 lines)  Shared file responder: Range/ETag/If-None-Match/If-Range, RootCache TOCTOU guard, NamedFile
│   │   └── into.rs                       (257 lines)  IntoResponse, IntoResponseParts, Json, Html, Text, Postcard, Redirect, AppendHeaders
│   └── server/
│       ├── mod.rs                        (578 lines)  Server service, Cordis Service impl, route/group/hook/fallback/state registration, listen/close
│       ├── state.rs                      (304 lines)  ServerState, DispatchSnapshot, cache-line padded atomics, thread-local Weak snapshot cache
│       ├── group.rs                      (200 lines)  RouteGroup scoped prefix/options/hooks builder
│       ├── unix_socket.rs                (61 lines)   Unix domain socket listener binding, stale socket cleanup, chmod permissions
│       ├── ntex.rs                       (583 lines)  ntex HttpServer runner, thread-local PayloadSlab, eager body poll, H1/H2 trailers & framing
│       ├── dispatch/
│       │   ├── mod.rs                    (541 lines)  End-to-end request pipeline, pre_handlers, middlewares, route chain, fallback, on_send, compression
│       │   ├── error.rs                  (128 lines)  Scoped/global on_error hooks, ServerErrorEvent, Legacy & RFC 9457 ProblemDetails rendering
│       │   └── timeout.rs                (137 lines)  RequestDeadline (lazy tokio::time::Sleep), DeadlineState pause/resume, with_deadline()
│       └── router/
│           ├── mod.rs                    (395 lines)  RouterTable, RouteEntry, CompiledRouter, PrefixIndex, NamedRouteIndex, method masks
│           └── radix.rs                  (750 lines)  Compressed radix tree, InlineMatcher (SWAR find_byte), single-pass lookup, url_for()
└── tests/
    ├── perf_bench.rs                     (852 lines)  Standalone micro/e2e performance benchmark harness (#[ignore])
    └── suite/
        ├── main.rs                       (35 lines)   Integration test binary entry point declaring 12 submodules
        ├── common.rs                     (1118 lines) Shared test server helpers, raw HTTP/1.1 & TLS clients, assertions
        ├── arch_pass.rs                  (562 lines)  Architecture pass: snapshot caching, zero-alloc params, dispatch invariants
        ├── compression_and_streaming.rs  (3375 lines) Compression, request decompression, streaming, chunked/H2 trailers, SSE
        ├── extractors_and_routing.rs     (1184 lines) Extractors, typed handlers, radix/optional/wildcard routing, url_for, groups
        ├── fixes_and_features.rs         (1627 lines) Regression tests for security headers, cookies, Range, timeouts, error formats, SSR
        ├── hotpath_zero_alloc.rs         (276 lines)  Counting allocator tests enforcing zero-allocation hot paths
        ├── params_cookies_tracing.rs     (824 lines)  ParamsDeserializer, signed cookies/key rotation, tracing logfmt & backpressure
        ├── payload_slab.rs               (956 lines)  PayloadSlab lifecycle, eager polling, off-thread promotion, overflow drop queue
        ├── perf_and_file_responder.rs    (813 lines)  NamedFile, SendFileOptions, RootCache TOCTOU/symlink escape checks, caching
        ├── routing_and_middleware.rs     (5472 lines) Comprehensive routing, ACL, CORS, forwarded, rate-limit, static files, TLS/mTLS
        ├── scoped_error_hooks.rs         (484 lines)  Scoped on_error longest-prefix resolution, RouteGroup hooks, fallback errors
        └── unix_socket.rs                (372 lines)  Unix domain socket binding, mode bits, stale cleanup, client requests
```

### 1.2 Internal Module Communication Graph

```text
                        ┌────────────────────────────────────┐
                        │           src/lib.rs               │
                        │ (macros, re-exports, config_schema)│
                        └─────────────────┬──────────────────┘
                                          │
          ┌───────────────────────────────┼───────────────────────────────┐
          ▼                               ▼                               ▼
  ┌───────────────┐              ┌────────────────┐              ┌────────────────┐
  │ protocol.rs   │◄─────────────│   error.rs     │              │   events.rs    │
  │ (configs,     │              │ (HttpError,    │              │ (4 EventKeys)  │
  │  descriptors) │              │  ServerError)  │              └───────┬────────┘
  └───────┬───────┘              └────────┬───────┘                      │
          │                               │                              │
          ▼                               ▼                              ▼
  ┌───────────────┐              ┌────────────────┐              ┌────────────────┐
  │   http/*      │◄────────────►│   request/*    │◄────────────►│  response/*    │
  │ (accept,      │              │ (Request,      │              │ (Response,     │
  │  cookie, sse, │              │  RequestBody,  │              │  FinalizedBody,│
  │  compression) │              │  MatchedParams)│              │  file, into)   │
  └───────┬───────┘              └────────┬───────┘              └───────┬────────┘
          │                               │                              │
          │                      ┌────────▼───────┐                      │
          │                      │   extract.rs   │◄─────────────────────┘
          │                      │ (FromRequest*, │
          │                      │  Handler<T>)   │
          │                      └────────┬───────┘
          ▼                               ▼
  ┌───────────────┐              ┌────────────────────────────────────────────────┐
  │ middleware/*  │─────────────►│                 src/server/*                   │
  │ (acl, cors,   │  registers   │  mod.rs ──► state.rs (DispatchSnapshot)        │
  │  forwarded,   │  hooks/mw/   │    ├──► group.rs (RouteGroup)                  │
  │  rate_limit,  │  routes on   │    ├──► router/{mod,radix}.rs (CompiledRouter) │
  │  static_files,│  Server      │    ├──► dispatch/{mod,error,timeout}.rs        │
  │  tracing)     │              │    ├──► ntex.rs (HttpServer + PayloadSlab)     │
  └───────────────┘              │    ├──► unix_socket.rs (UDS listener)          │
                                 │    └──► ../tls.rs (TlsServerConfig)            │
                                 └────────────────────────────────────────────────┘
```

### 1.3 End-to-End Request & Lifecycle Data Flow

1. **Startup (`Server::listen` -> `server/ntex.rs`)**:
   - `Server` implements `cordis_core::Service` (`server/mod.rs`). On `start()`, `Server::listen` binds a TCP listener (with `port..=max_port` fallback) or Unix domain socket (`server/unix_socket.rs`), optionally constructs `ntex::tls::server::TlsServerConfig` (`tls.rs`), and spawns a dedicated OS thread running `ntex::rt::System` hosting `ntex::web::HttpServer`.
   - Route/middleware/hook registrations mutate `ServerState` (`server/state.rs`) under `RwLock`, marking `dispatch_dirty = true` and bumping `dispatch_ver`.

2. **Ingress (`server/ntex.rs` -> `Request` construction)**:
   - Each incoming `ntex::web::HttpRequest` + `ntex::http::Payload` is adapted without spawning a per-request task: `PayloadSlab` (thread-local) stores the `!Send` `ntex::http::Payload` behind a `Send` `NtexPayloadHandle`. `poll_ntex_body_eager` polls up to 2 chunks synchronously with `Waker::noop()` before lazily promoting to a bounded `tokio::sync::mpsc::channel(4)` only if the body is read off-thread or remains pending.
   - `ntex.rs` checks `max_header_bytes` (early 431) and constructs `Request` (a 2-word handle: `Arc<RequestInner>` + `Option<Arc<RouteStep>>`) and `Response` (`Arc<ResponseSlot>`).

3. **Dispatch Pipeline (`server/dispatch/mod.rs`)**:
   - Acquires an `Arc<DispatchSnapshot>` via thread-local `DISPATCH_CACHE` (`Weak<DispatchSnapshot>` validated against `dispatch_ver`), recompiling the immutable radix router + hook vectors lazily only when `dispatch_dirty` is set.
   - Runs `check_early_reject` (closing -> 503 if `return_503_on_closing`; oversized headers -> 431).
   - Attaches `Context` (`ctx`), `ServerState` (for `req.state::<T>()`), `RequestDeadline` (`dispatch/timeout.rs`), and `request_id` (`CachePadded<AtomicU64>` counter or incoming `request_id_header`).
   - Emits `ServerRequestEvent` (`"server/request"`), runs global `pre_handlers`, then global `middlewares`.
   - Calls `dispatch_route_and_fallbacks`:
     - Looks up `(exact_routes | CompiledNode::visit_lookup)` in a single pass, collecting both matched route entries and the 11-bit `other_mask` for `405 Method Not Allowed` (`Allow` header).
     - Evaluates route `check` filters (`ServerRouteCheckEvent`), optional route-level `timeout_ms` (pausing outer `RequestDeadline`), per-route `pre_handlers`/`middlewares`/`on_send`, and handler chain (`RouteNext`).
     - Falls back to registered `fallback` handlers, or produces `405` (with `Allow`) or `404`.
   - Runs global `on_send` hooks.
   - On any `Err(ServerError)`: invokes `dispatch/error.rs` — longest-prefix scoped `on_error` hooks (`PrefixIndex`) -> global `on_error` hooks -> `ServerErrorEvent` (`"server/error"`) -> default error renderer (`ErrorFormat::Legacy` or RFC 9457 `ProblemDetails`, in JSON or Postcard depending on `Accept`).
   - Applies `SecurityHeadersConfig` and `request_id_header`, strips body for `HEAD` or applies response compression (`http/compression.rs`), executes `on_response_sync` (zero-alloc hook used by `middleware/tracing.rs`), and spawns/runs async `on_response` hooks.

4. **Egress (`server/ntex.rs`)**:
   - Finalizes `Response` into `HttpResponseData` (`FinalizedBody`: `Empty`, `Bytes`, `NativeBytes`, `Stream`, `NativeStream`), strips hop-by-hop headers on HTTP/2, handles trailers (manual HTTP/1.1 chunked framing with `no_chunking(true)` via `ChunkedTrailerStream`, HTTP/2 `send_trailers` via `frame_h2_trailer_stream`, or `501 Not Implemented` on HTTP/1.0), and wraps known-length streams in `ExactLengthStream`.

### 1.4 Cross-Crate Consumers & Boundaries

| Workspace Crate       | Files                                                                | How It Communicates with `cordis-server`                                                                                                                                                                                                                                                                                                                                          |
| --------------------- | -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cordis-cli`          | `crates/cordis-cli/src/runtime/mod.rs`                               | Parses `@cordisjs/server` plugin configuration into `ServerConfig`, `AclConfig`, `CorsConfig`, `RateLimitConfig`, `Vec<StaticConfig>`, and `TracingConfig`; registers `Server` as a Cordis service and mounts built-in middleware via their `register()` functions.                                                                                                               |
| `cordis-cli`          | `crates/cordis-cli/src/hmr/server.rs`                                | `HmrHttpControl::mount` attaches a `Server::fallback` handler using `async_middleware`, `Request`, `Response`, `CookieOptions`, `SameSite`, `parse_cookie_header_into`, `POSTCARD_CONTENT_TYPE`, `ServerError`, `FallbackHandle`, and SSE (`SseEvent` / streaming).                                                                                                               |
| `cordis-package-wasm` | `crates/cordis-package-wasm/src/bridges/net/server/{mod,routing}.rs` | `ServerRouteRegistry` bridges WASM guest plugins onto native `Server` using `BodyLimit`, `BoxByteStream`, `HttpError`, `HttpMiddleware`, `HttpRoute`, `RouteOptions`, `Response`, `Server`, `ServerError`. Note: `routing.rs` independently re-implements route segment classification (`RouteSegKind`) and `MAX_OPTIONAL_ROUTE_PARAMS = 4` for reserved-prefix shadowing checks. |
| `cordis-template`     | `crates/cordis-template/src/server.rs`                               | Mounts SSR and streaming template routes on `Server` via `ctx.get_service::<Server>()`, returning `Arc<HttpRoute>`, using `HttpError`, `HttpMiddleware`, `NativeBytes`, `Request`, `RouteOptions`, `RoutePath`, `Server`, `ServerError`, `res.set_html_with_options`, and `res.native_stream`.                                                                                    |
| `cordis-integrity`    | `crates/cordis-integrity/tests/suite/integrity.rs`                   | References the `"cordis-server:signed-cookie:v2\0"` BLAKE3 domain separation string defined in `crates/cordis-server/src/http/cookie.rs`.                                                                                                                                                                                                                                         |

**Upstream internal crates consumed by `cordis-server`**:

- `cordis-core`: `Context`, `Service`, `Fiber`, `Effect`, `CoreError`, `EventKey`, `SyncMode`, `AsyncCascadeMode`, `cordis_core::lock::lock`, `FastMap`.
- `cordis-http`: `HttpHeaders`, `CompressionEncoding`, `TlsVersion`, `pq_crypto_provider`, `parse_pem_certs`, `compress_bytes`, `decompress_bytes`, `streaming_decompressor`.
- `cordis-integrity`: `HttpRequestEnvelope`, `HttpResponseEnvelope`, `POSTCARD_CONTENT_TYPE`, `PostcardError`, `PostcardDecodeError`, `constant_time_eq_bytes`, `blake3_keyed_hash`, `encode_postcard`, `decode_postcard`, `base64url` / hex helpers.
- `cordis-spec`: `SchemaType`, `ObjectBuilder`, `ConfigValue` (for `config_schema()`).
- `cordis-fs` (optional, `static-files` feature, native): filesystem utilities for static file serving.
- `cordis-ssr` (optional, `ssr` feature): `SsrResponseOptions`, `apply_response_headers`.

---

## Part 3 — Exaggerated / Redundant Code Findings

The following 15 findings were identified during the line-by-line audit of `crates/cordis-server/`. No code in `crates/` was modified; these are documented for follow-up cleanup.

### 1. Missing `422 Unprocessable Entity` in `wasm32` `default_status_message` table

- **Location**: `crates/cordis-server/src/error.rs:9-31` (vs `error.rs:89`)
- **Issue**: `ServerError::unprocessable_entity` constructs status `422` (`error.rs:89`), yet the `wasm32` static lookup table `S` in `default_status_message` omits `(422, "Unprocessable Entity")`, causing `HttpError::new(422, None::<&str>)` on `wasm32` to fall back to `"HTTP Error"` while native builds return `"Unprocessable Entity"` via `ntex::http::StatusCode::canonical_reason()`.
- **Recommendation**: Add `(422, "Unprocessable Entity")` to `S` (or share a single canonical reason-phrase table from `cordis-http`).

### 2. Single-variant enums `RoutePatternDescriptor` and `RouteKind`

- **Location**: `crates/cordis-server/src/protocol.rs:294-300`; destructured in `src/extract.rs:56`, `src/request/mod.rs:481`, `src/server/dispatch/mod.rs:327`, `src/server/router/mod.rs:112`
- **Issue**: Both `RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern }` and `RouteKind::Http { method }` have only a single variant, forcing irrefutable `let ... = ...` destructuring at every call site with no second variant (e.g., WebSocket or regex) in the codebase.
- **Recommendation**: Either flatten them into structs (`RoutePatternDescriptor { prefix, pattern, full_pattern }` and `method: String`) or document the planned future variants and add accessor methods (`RoutePatternDescriptor::full_pattern(&self) -> &str`) to eliminate repeated irrefutable destructuring.

### 3. Incomplete `From` conversions on `RouteOptionValue`

- **Location**: `crates/cordis-server/src/protocol.rs:251-257`
- **Issue**: `RouteOptionValue` has three variants (`Bool(bool)`, `Int(i64)`, `String(String)`) and `RouteOptions::with_meta` takes `impl Into<RouteOptionValue>`, yet only `From<&str>` is implemented — callers passing `bool`, `i64`, or `String` must manually wrap them in `RouteOptionValue::Bool(...)` / `Int(...)` / `String(...)`.
- **Recommendation**: Extend the `impl_from!` block at `protocol.rs:257` to also implement `From<bool>`, `From<i64>`, and `From<String>`.

### 4. Redundant OWS trimming and duplicate `accept-encoding` check in `append_vary_accept_encoding`

- **Location**: `crates/cordis-server/src/http/mod.rs:22`
- **Issue**: The closure calls `trim_http_ows(p)` twice on the same token (`matches!(trim_http_ows(p), "*" | "Accept-Encoding" | "accept-encoding") || trim_http_ows(p).eq_ignore_ascii_case("accept-encoding")`), and explicitly matches `"Accept-Encoding" | "accept-encoding"` right before an ASCII case-insensitive check for the exact same string.
- **Recommendation**: Bind `let t = trim_http_ows(p); t == "*" || t.eq_ignore_ascii_case("accept-encoding")`.

### 5. Two separate thread-local HTTP-date caches with duplicated upper-bound checks

- **Location**: `crates/cordis-server/src/http/mod.rs:37-63`
- **Issue**: `DATE_CACHE` (`Cell<(u64, [u8; 29], usize)>`) and `DATE_HV_CACHE` (`RefCell<(u64, HeaderValue)>`) both format the current second via `httpdate` and repeat the same `s <= 253_402_300_799` year-9999 guard independently.
- **Recommendation**: Consolidate into a single thread-local helper returning the formatted 29-byte ASCII slice (or caching `HeaderValue` derived from the shared byte buffer) with a single `MAX_HTTP_DATE_SECS` constant.

### 6. Dead `max > 0` defensive branches in `rate_limit.rs`

- **Location**: `crates/cordis-server/src/middleware/rate_limit.rs:97`, `151`, `242`
- **Issue**: `RateLimitStore::check_at` returns early at line 242 whenever `self.max == 0`. Consequently, the `if max > 0` / `max == 0` checks inside `Shard::finalize_window` (line 97) and `Shard::check` (line 151) are unreachable through the only caller.
- **Recommendation**: Remove the dead `max == 0` branches in `Shard::check` / `finalize_window` (or enforce `NonZeroU64` internally on `Shard` methods).

### 7. Redundant `has_allowed_headers: bool` field in `CompiledCors`

- **Location**: `crates/cordis-server/src/middleware/cors.rs:130-131`, `168-169`
- **Issue**: `CompiledCors` stores both `allowed_headers_val: Option<HeaderValue>` and `has_allowed_headers: bool`, where `has_allowed_headers` is true if and only if `allowed_headers_val` was populated from a non-empty list (save for invalid header values that `HeaderValue::from_str` rejects).
- **Recommendation**: Drop `has_allowed_headers` and check `allowed_headers_val.is_some()` (or validate header names at config compile time).

### 8. Inconsistent mutex poison handling in `middleware/tracing.rs`

- **Location**: `crates/cordis-server/src/middleware/tracing.rs:226`
- **Issue**: `BackgroundWriter::drop` uses `self.thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner)` directly instead of the workspace-standard `cordis_core::lock::lock(&self.thread)` helper used across the rest of `cordis-server`.
- **Recommendation**: Replace with `cordis_core::lock::lock(&self.thread)` for consistency.

### 9. Duplicated exact-length streaming enforcement (`StaticNativeStream` vs `ExactLengthStream`)

- **Location**: `crates/cordis-server/src/response/file.rs:231-277` vs `crates/cordis-server/src/server/ntex.rs:468-501`
- **Issue**: Both `StaticNativeStream` (for static files) and `ExactLengthStream` (for all known-length `NativeStream` responses in `ntex.rs`) track `rem: u64`, skip empty chunks, error on overflow, and error on premature EOF/truncation. Because `file.rs` emits `FinalizedBody::NativeStream` with `content_length: Some(len)`, `ntex.rs` wraps `StaticNativeStream` inside `ExactLengthStream` — executing the exact same accounting twice per chunk on large file downloads.
- **Recommendation**: Extract a single shared exact-length stream wrapper (or let `ntex.rs` be the sole enforcer when `content_length` is set and keep `StaticNativeStream` focused purely on file I/O + `bytes_remaining`).

### 10. Duplicated matching loop in `InlineMatcher::match_seg` vs `matches_no_cap`

- **Location**: `crates/cordis-server/src/server/router/radix.rs:211-251`
- **Issue**: `InlineMatcher::match_seg` and `InlineMatcher::matches_no_cap` duplicate the exact same prefix/suffix/SWAR-delimited segment matching loop verbatim, differing only in whether capture offsets are pushed to `CapBuf`.
- **Recommendation**: Unify into a single `#[inline(always)]` helper parameterized by `const CAPTURE: bool` (or a callback/optional `&mut CapBuf`) so LLVM monomorphizes the zero-overhead non-capturing path without duplicated logic.

### 11. Structural duplication across `CompiledNode::visit`, `visit_other_only`, and `visit_lookup`

- **Location**: `crates/cordis-server/src/server/router/radix.rs:424-605`
- **Issue**: Three separate recursive traversal methods (`visit`, `visit_other_only`, `visit_lookup`) repeat the same single-child fast-path loop, prefix stripping, static child binary search, inline matcher loop, param child descent, and wildcard fallback.
- **Recommendation**: Consolidate into a single generic traversal parameterized by a lightweight visitor trait (or `const COLLECT_OTHER: bool` + `const COLLECT_MATCHES: bool`), eliminating ~120 lines of duplicated tree-walking logic.

### 12. Three separate hand-rolled inline-array-then-spill buffers

- **Location**: `crates/cordis-server/src/server/router/radix.rs:12-65` (`CapBuf`, cap 8), `crates/cordis-server/src/server/router/radix.rs:718-747` (`url_for` inline param buffer, cap 8), `crates/cordis-server/src/response/file.rs:195-223` (`SegBuf`, cap 16)
- **Issue**: Three independent mini-`SmallVec` implementations exist in the crate with nearly identical `Inline([T; N], usize)` / `Heap(Vec<T>)` enums and push/slice methods.
- **Recommendation**: Extract a single `pub(crate) enum InlineBuf<T, const N: usize>` helper in `src/lib.rs` (or a tiny internal module) and reuse it across `radix.rs` and `file.rs`.

### 13. Duplicated `ChainPersistGuard` setup and disarm predicate in `dispatch/mod.rs`

- **Location**: `crates/cordis-server/src/server/dispatch/mod.rs:399-412` and `526-539`
- **Issue**: Both `invoke_single_with_step` and `step_route_chain` construct `ChainPersistGuard`, run the handler future, and apply the identical disarm check (`matches!(out, Ok(Some(_))) || res.is_finalized()`) to decide whether to persist `RouteStep` params on the request.
- **Recommendation**: Factor out a small `ChainPersistGuard::finish(&mut self, out: &Res<Option<HttpResponseData>>, res: &Response)` method or shared helper function.

### 14. `RefCell` workaround in `apply_ssr_options_inner`

- **Location**: `crates/cordis-server/src/response/mod.rs:469-475`
- **Issue**: `apply_ssr_options_inner` wraps `&mut HttpResponseData` in a `std::cell::RefCell` solely so four separate closures passed to `cordis_ssr::apply_response_headers` can mutably borrow it.
- **Recommendation**: Update `cordis_ssr::apply_response_headers` to accept a small trait or `&mut impl SsrHeaderSink` instead of four independent `FnMut` closures, removing the runtime `RefCell` borrow overhead.

### 15. Duplicated HTTP/TLS test helpers across `tests/suite/`

- **Location**: `tests/suite/payload_slab.rs` (`send_raw_http`), `tests/suite/compression_and_streaming.rs` (`read_raw_response_eof`), `tests/suite/routing_and_middleware.rs:2911,3037` (`TlsProbeErr` vs `TlsVersionProbeErr`)
- **Issue**: Several test modules define local raw TCP/HTTP/TLS helper functions and error enums that overlap with `tests/suite/common.rs` or with each other (`TlsProbeErr` and `TlsVersionProbeErr` in the same file).
- **Recommendation**: Consolidate shared raw HTTP/TLS probe helpers into `tests/suite/common.rs` and merge the duplicate TLS probe error enums.
