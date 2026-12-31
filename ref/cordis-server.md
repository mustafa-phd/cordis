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
- [Integration Tests & Benchmarks (`tests/`)](cordis-server/tests.md) — `perf_bench.rs` and all 14 files under `tests/suite/`

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete Directory & File Tree (53 Files, 31,079 Lines)

```text
crates/cordis-server/
├── Cargo.toml                            (51 lines)   Package manifest, features, target-specific deps
├── README.md                             (20 lines)   Crate summary and quick-start snippet
├── src/
│   ├── lib.rs                            (231 lines)  Crate root, InlineBuf<T, N>, helper macros, public re-exports, config_schema() & middleware schemas
│   ├── error.rs                          (109 lines)  HttpError, ServerError, default_status_message() (incl. 422 on wasm32)
│   ├── events.rs                         (14 lines)   Cordis event keys: server/{request,route-check,route-request,error}
│   ├── extract.rs                        (209 lines)  FromRef, FromRequestParts (incl. metadata extractors), FromRequest, Path/Query/Form/State/Extension/MatchedPath/CookieJar/SignedCookieJar, Handler<T>
│   ├── protocol.rs                       (334 lines)  Portable wasm32 config/protocol/route descriptor types + zeroize TLS config
│   ├── tls.rs                            (46 lines)   Native rustls/ntex TlsServerConfig builder (PEM/DER, mTLS, ALPN, PQ-KEX, TLS versions)
│   ├── wasm.rs                           (5 lines)    WasmPluginHandler & WasmHttpHandler function type aliases
│   ├── http/
│   │   ├── mod.rs                        (142 lines)  Header/method/query/Vary/unified HTTP-date cache/status helpers
│   │   ├── accept.rs                     (316 lines)  RFC 9110 Accept/Accept-Encoding/Accept-Language content negotiation
│   │   ├── compression.rs                (41 lines)   Native response compression & streaming request decompression helpers
│   │   ├── cookie.rs                     (252 lines)  Cookie parsing, CookieJar, SignedCookieJar, Set-Cookie formatting, BLAKE3-keyed signed cookies + key rotation
│   │   └── sse.rs                        (232 lines)  Server-Sent Events formatting (SseEvent) & native Sse streaming channel
│   ├── middleware/
│   │   ├── mod.rs                        (19 lines)   Feature-gated middleware submodules & register() re-exports
│   │   ├── acl.rs                        (58 lines)   Host ACL middleware (exact + wildcard/suffix matching, 64-bit len bloom mask)
│   │   ├── cors.rs                       (303 lines)  CORS middleware (strict Exact/List origin & allowed_headers validation, preflight, precompiled headers)
│   │   ├── forwarded.rs                  (350 lines)  Right-to-left X-Forwarded-* / RFC 7239 Forwarded parsing with escaped host cache & TrustProxyMatcher
│   │   ├── rate_limit.rs                 (414 lines)  16-shard cache-padded fixed-window rate limiter indexed by precomputed hash
│   │   ├── static_files.rs               (397 lines)  Static directory server, glob include/exclude, precompressed variants, SPA fallback
│   │   └── tracing.rs                    (301 lines)  Structured logfmt access logger with background writer thread & on_response_sync hook
│   ├── request/
│   │   ├── mod.rs                        (789 lines)  Request (2-word handle), RequestInner, LazyRequestData, body/header/cookie/param/state APIs
│   │   ├── body.rs                       (174 lines)  RequestBody (Buffered/NativeStream/Stream), BodyLimit enforcement, decompression
│   │   └── params.rs                     (308 lines)  MatchedParams (inline 4-slot / Vec), ParamVal, RouteParams, ParamsDeserializer
│   ├── response/
│   │   ├── mod.rs                        (531 lines)  Response (Arc<ResponseSlot>), ResponseBatch, security headers, SsrHeaderSink impl, SSR/streaming helpers
│   │   ├── body.rs                       (362 lines)  ExactLengthStream, FinalizedBody, HttpResponseData, ResponseParts, ResponseRef, ContentDisposition, trailers
│   │   ├── file.rs                       (1025 lines) Shared file responder: Range/ETag/If-None-Match/If-Range, TTL RootCache TOCTOU guard, NamedFile
│   │   └── into.rs                       (276 lines)  IntoResponse, IntoResponseParts, Json, Html, Text, Postcard, Redirect, AppendHeaders
│   └── server/
│       ├── mod.rs                        (584 lines)  Server service, Cordis Service impl, route/group/hook/fallback/state registration, listen/close
│       ├── state.rs                      (307 lines)  ServerState, DispatchSnapshot, cache-line padded atomics, thread-local Weak snapshot cache
│       ├── group.rs                      (199 lines)  RouteGroup scoped prefix/options/hooks builder
│       ├── unix_socket.rs                (60 lines)   Unix domain socket listener binding, stale socket cleanup, chmod permissions
│       ├── ntex.rs                       (548 lines)  ntex HttpServer runner, thread-local PayloadSlab, eager body poll, H1/H2 trailers & framing
│       ├── dispatch/
│       │   ├── mod.rs                    (565 lines)  End-to-end request pipeline, pre_handlers, middlewares, route chain, fallback, on_send, compression
│       │   ├── error.rs                  (127 lines)  Scoped/global on_error hooks, ServerErrorEvent, Legacy & RFC 9457 ProblemDetails rendering
│       │   └── timeout.rs                (136 lines)  RequestDeadline (lazy tokio::time::Sleep), DeadlineState pause/resume, with_deadline()
│       └── router/
│           ├── mod.rs                    (394 lines)  RouterTable, RouteEntry, CompiledRouter, PrefixIndex, NamedRouteIndex, method masks
│           └── radix.rs                  (757 lines)  Compressed radix tree, unified InlineMatcher::match_with, visitor-based single-pass lookup, url_for()
└── tests/
    ├── perf_bench.rs                     (851 lines)  Standalone micro/e2e performance benchmark harness (#[ignore])
    └── suite/
        ├── main.rs                       (36 lines)   Integration test binary entry point declaring 13 submodules
        ├── common.rs                     (1147 lines) Shared test server helpers, raw HTTP/1.1 & TLS clients, TlsProbeErr, assertions
        ├── arch_pass.rs                  (561 lines)  Architecture pass: snapshot caching, zero-alloc params, dispatch invariants
        ├── compression_and_streaming.rs  (3446 lines) Compression, request decompression, streaming, chunked/H2 trailers, SSE
        ├── extractors_and_routing.rs     (1291 lines) Extractors, typed handlers, radix/optional/wildcard routing, url_for, groups
        ├── fixes_and_features.rs         (1981 lines) Regression tests for security headers, cookies, Range, timeouts, error formats, SSR
        ├── hotpath_zero_alloc.rs         (275 lines)  Counting allocator tests enforcing zero-allocation hot paths
        ├── http_conformance.rs           (543 lines)  RFC 9112/9113 HTTP/1.1 & HTTP/2 conformance checks
        ├── params_cookies_tracing.rs     (1071 lines) ParamsDeserializer, signed cookies/key rotation, tracing logfmt & backpressure
        ├── payload_slab.rs               (955 lines)  PayloadSlab lifecycle, eager polling, off-thread promotion, overflow drop queue
        ├── perf_and_file_responder.rs    (1371 lines) NamedFile, SendFileOptions, RootCache TTL/TOCTOU/symlink escape checks, caching
        ├── routing_and_middleware.rs     (5690 lines) Comprehensive routing, ACL, CORS, forwarded, rate-limit, static files, TLS/mTLS
        ├── scoped_error_hooks.rs         (483 lines)  Scoped on_error longest-prefix resolution, RouteGroup hooks, fallback errors
        └── unix_socket.rs                (392 lines)  Unix domain socket binding, mode bits, stale cleanup, client requests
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
| `cordis-template`     | `crates/cordis-template/src/service/server.rs`                       | Mounts SSR and streaming template routes on `Server` via `ctx.get_service::<Server>()`, returning `Arc<HttpRoute>`, using `HttpError`, `HttpMiddleware`, `NativeBytes`, `Request`, `RouteOptions`, `RoutePath`, `Server`, `ServerError`, `res.set_html_with_options`, and `res.native_stream`.                                                                                    |
| `cordis-integrity`    | `crates/cordis-integrity/tests/suite/integrity.rs`                   | References the `"cordis-server:signed-cookie:v2\0"` BLAKE3 domain separation string defined in `crates/cordis-server/src/http/cookie.rs`.                                                                                                                                                                                                                                         |

**Upstream internal crates consumed by `cordis-server`**:

- `cordis-core`: `Context`, `Service`, `Fiber`, `Effect`, `CoreError`, `EventKey`, `SyncMode`, `AsyncCascadeMode`, `cordis_core::lock::lock`, `FastMap`.
- `cordis-http`: `HttpHeaders`, `CompressionEncoding`, `TlsVersion`, `pq_crypto_provider`, `parse_pem_certs`, `compress_bytes`, `decompress_bytes`, `streaming_decompressor`.
- `cordis-integrity`: `HttpRequestEnvelope`, `HttpResponseEnvelope`, `POSTCARD_CONTENT_TYPE`, `PostcardError`, `PostcardDecodeError`, `constant_time_eq_bytes`, `blake3_keyed_hash`, `encode_postcard`, `decode_postcard`, `base64url` / hex helpers.
- `cordis-spec`: `SchemaType`, `ObjectBuilder`, `ConfigValue` (for `config_schema()`).
- `cordis-fs` (optional, `static-files` feature, native): filesystem utilities for static file serving.
- `cordis-ssr` (optional, `ssr` feature): `SsrResponseOptions`, `SsrHeaderSink`, `apply_response_headers_to`.

---

## Part 3 — Exaggerated / Redundant Code Findings

14 of the 15 prior audit findings have been **resolved** on `origin/main` (PRs `#2539`, `#2550`, `#2561`, `#2571`, `#2577`, `#2583`, `#2589`, `#2608`, `#2637`, `#2642`): `422` added to `wasm32` status table, `RouteOptionValue` `From` impls completed, `append_vary_accept_encoding` & `DATE_CACHE` unified, dead `rate_limit` `max == 0` branches & `has_allowed_headers` removed, `cordis_core::lock::lock` used in `tracing.rs`, `StaticNativeStream`/`ExactLengthStream` double-wrapping removed, `InlineMatcher::match_with` & `CompiledNode` visitor unified, `InlineBuf<T, N>` extracted, `ChainPersistGuard` consolidated, `SsrHeaderSink` implemented directly on `HttpResponseData` (removing `RefCell`), and `TlsProbeErr` consolidated into `tests/suite/common.rs`.

Only 1 low-severity API-compatibility finding remains:

### 1. Single-variant enums `RoutePatternDescriptor` and `RouteKind`

- **Location**: `crates/cordis-server/src/protocol.rs:309-325`
- **Issue**: Both `RoutePatternDescriptor::Pattern { prefix, pattern, full_pattern }` and `RouteKind::Http { method }` remain single-variant enums (kept for forward-compatible protocol evolution; `RoutePatternDescriptor` now provides helper methods at `protocol.rs:312`).
- **Recommendation**: Keep as-is if additional variants (e.g., WebSocket or regex) are planned, or flatten into structs on a breaking protocol revision.
