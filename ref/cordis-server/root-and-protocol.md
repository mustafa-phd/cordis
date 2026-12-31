# `cordis-server` — Root, Protocol, Errors, Events, Extractors, TLS & WASM

This document covers the crate manifest, README, root module, error model, Cordis events, typed extractors/handlers, portable protocol/configuration types, native TLS builder, and WASM handler aliases.

---

## 1. `Cargo.toml` (52 lines) & `README.md` (21 lines)

### `Cargo.toml`

- **Lines 1-8**: Package metadata (`name = "cordis-server"`, inherits `version`, `edition`, `rust-version`, `license`, `repository` from workspace).
- **Lines 10-20**: Feature flags:
  - `default = ["forwarded", "static-files", "cors", "acl", "rate-limit", "tls", "compression"]` — enables the full native server battery except opt-in `ssr` and `json` (note: `serde_json` is optional so minimal postcard-only builds avoid JSON overhead).
  - `rate-limit = ["forwarded"]` — `ClientIpKeyExtractor` relies on `forwarded` to resolve trusted client IPs.
  - `static-files = ["dep:cordis-fs"]`, `ssr = ["dep:cordis-ssr"]`, `tls = ["ntex/rustls", "cordis-http/tls"]`, `compression = ["cordis-http/compression"]`, `json = ["dep:serde_json"]`.
- **Lines 22-36 (Portable dependencies)**: `bytes`, `cordis-core`, `cordis-http` (`default-features = false`), `cordis-integrity` (`features = ["hash"]`), `cordis-spec`, optional `cordis-ssr`, `futures-util`, `httpdate`, `percent-encoding`, `serde`, optional `serde_json`, `serde_urlencoded`, `url`, `zeroize`.
- **Lines 38-41 (Native-only dependencies, `cfg(not(target_arch = "wasm32"))`)**: optional `cordis-fs`, `ntex` (`features = ["tokio"]`), `tokio` (`features = ["rt", "sync", "time"]`).
- **Lines 43-44 (`cfg(unix)`)**: `cordis-integrity` with `features = ["std"]` (needed for Unix socket / std helpers).
- **Lines 46-48 (Native dev-dependencies)**: `rcgen` (self-signed test certs for TLS/mTLS tests) and `tokio` (`io-util`, `macros`, `net`, `rt-multi-thread`, `test-util`).
- **Lines 50-51**: `[lints] workspace = true`.

### `README.md`

- **Lines 1-21**: Concise crate overview describing `cordis-server` as the `std:server` HTTP service for Cordis (ntex runtime, dynamic fiber-scoped routing, postcard envelopes, built-in middleware) and showing a minimal `Server::new` registration example.

---

## 2. `src/lib.rs` (147 lines)

### Imports & Safety

- **Line 1**: `#![forbid(unsafe_code)]` — guarantees memory-safe Rust across all modules.
- **Lines 23-27**: `bytes::Bytes`, `cordis_http::HttpHeaders`, `futures_util::Stream`, `std::any::{Any, TypeId}`, `std::{collections::HashMap, pin::Pin, sync::Arc}`.

### Internal Macros (Lines 4-46)

- `ensure!($cond, $err)` (`lines 4-10`): Early-return `Err($err)` guard used across validation paths (e.g., `request`, `response/file`, `router`, `tls`).
- `bail_if!($cond [, $ret])` (`lines 11-22`): Early-return void or value guard for concise control flow.
- `impl_from!` (`lines 28-30`): Generates `From<$src> for $dst` impl blocks in one line; used in `error.rs`, `protocol.rs`, `response/into.rs`.
- `impl_zeroize_on_drop!` (`lines 31-46`): Implements `zeroize::Zeroize`, `zeroize::ZeroizeOnDrop`, and `Drop` calling `zeroize(self)`; used by `ServerTlsConfig` (`protocol.rs:147`) and `CookieKey` (`http/cookie.rs`) to scrub private keys and HMAC/BLAKE3 secrets from memory on drop.

### Module Declarations (Lines 47-59)

- Private modules whose types are selectively re-exported: `error`, `request`, `response`.
- Public modules: `events`, `extract`, `http`, `middleware`, `protocol`, `wasm`.
- Native-only public modules: `server` (`cfg(not(target_arch = "wasm32"))`), `tls` (`cfg(all(not(target_arch = "wasm32"), feature = "tls"))`).

### Type Aliases & Internal Helpers (Lines 60-75)

- `type Res<T> = Result<T, ServerError>` (`line 60`): Crate-internal shorthand used everywhere.
- `pub type Headers = HttpHeaders` (`line 61`): Re-exported alias for `cordis_http::HttpHeaders`.
- `pub type BoxByteStream` (`line 62`): `Pin<Box<dyn Stream<Item = Res<Bytes>> + Send>>` — portable streaming body type (used by `cordis-package-wasm` and `Request`/`Response`).
- `pub type BoxNativeByteStream` (`lines 63-64`, native): `Pin<Box<dyn Stream<Item = Res<NativeBytes>> + Send>>` — zero-copy `ntex::util::Bytes` stream used by `file.rs`, `cordis-template`, and `ntex.rs`.
- `pub(crate) fn downcast_arc<T>` (`lines 65-67`): Looks up `TypeId::of::<T>()` in a type-erased `HashMap<TypeId, Arc<dyn Any + Send + Sync>>` and downcasts to `Arc<T>`. Used by `Request::state` and `Request::ext`.
- `pub(crate) fn fmt_stack<const N: usize>` (`lines 68-75`, native): Formats any `Display` value into a fixed stack buffer `[u8; N]` via `std::io::Cursor` with zero heap allocation. Used for header numbers (`Content-Length`, `Retry-After`, `X-RateLimit-*`, status codes) in `rate_limit.rs`, `tracing.rs`, `response/file.rs`.

### Public Re-exports (Lines 76-111)

- Flattens ergonomics so consumers (`cordis-cli`, `cordis-package-wasm`, `cordis-template`, tests) can import `cordis_server::{Server, Request, Response, ServerError, RouteOptions, ...}` directly from crate root.
- Native-only re-exports (`lines 107-111`): `server::{FallbackHandle, HttpMiddleware, HttpRoute, RouteGroup, RouteHooks, RouteNext, Server, ServerHookHandle, async_handler, async_middleware, typed_handler}`, `extract::Handler`, `http::sse::Sse`, `ntex::http::StatusCode`, `ntex::util::Bytes as NativeBytes`, `server::router::UrlParam`.

### `pub fn config_schema() -> &'static cordis_spec::SchemaType` (Lines 113-146)

- Builds and caches (via `std::sync::LazyLock`) the `cordis_spec::SchemaType` schema describing `ServerConfig` for Cordis's config validation/UI system (`@cordisjs/server`).
- Models `host` (default `"127.0.0.1"`), `port`/`max_port` (`0..=65535`), `body_limit` (`{ Bytes: >=0 } | "Unlimited"`), `force_close_connections` (`"Idle" | "Force"`), `workers` (`>=1`), `unix_socket_mode` (`0..=0o777`), `error_format` (`"Legacy" | "ProblemDetails"`), lenient object placeholders for nested configs (`compression`, `request_decompression`, `security_headers`, `tls`), and non-negative integer timeout/limit fields (`keep_alive_ms`, `client_request_timeout_ms`, `request_timeout_ms`, `max_connections`, `max_header_bytes`).

---

## 3. `src/error.rs` (109 lines)

### Imports

- `cordis_core::CoreError`, `std::fmt`.

### Items & Line-by-Line Rationale

- `pub fn default_status_message(status: u16) -> &'static str` (`lines 4-33`):
  - On native (`lines 5-6`): delegates to `ntex::http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("HTTP Error")` so all IANA status codes get standard reason phrases without maintaining a duplicate table.
  - On `wasm32` (`lines 7-32`): linear scan over a 20-entry `const S: &[(u16, &str)]` table. _(Note: omits `422 Unprocessable Entity` — see Part 3 Finding #1.)_
- `pub struct HttpError` (`lines 34-59`):
  - Fields: `status: u16`, `message: String`, `code: Option<String>`, `headers: Vec<(String, String)>`.
  - `HttpError::new(status, msg)` (`lines 42-44`): falls back to `default_status_message(status)` when `msg` is `None`.
  - Builder methods: `with_code` (`lines 45-48`) attaches a machine-readable error code (serialized in both `Legacy` and `ProblemDetails` error bodies); `with_header` (`lines 49-52`) attaches extra HTTP headers (e.g., `Allow` on 405, `Retry-After` on 429).
  - Implements `Display` (writes `self.message`) and `std::error::Error`.
- `pub enum ServerError` (`lines 60-108`):
  - Variants: `Http(HttpError)` (client/domain HTTP error), `Internal(String)` (500 internal error, redacted unless `expose_internal_errors` is true), `Core(CoreError)` (propagated from `cordis-core`).
  - `server_error_ctors!` macro (`line 66`) generates 14 convenience constructors (`lines 87-90`): `bad_request` (400), `unauthorized` (401), `forbidden` (403), `not_found` (404), `method_not_allowed` (405), `request_timeout` (408), `conflict` (409), `payload_too_large` (413), `unsupported_media_type` (415), `unprocessable_entity` (422), `too_many_requests` (429), `bad_gateway` (502), `service_unavailable` (503), `gateway_timeout` (504).
  - `with_code` (`lines 74-79`) and `with_header` (`lines 80-85`): mutate the inner `HttpError` if `Self::Http`, no-op for `Internal`/`Core`.
  - `impl_from!` (`lines 92-98`): converts `HttpError`, `CoreError` (unwrapping `CoreError::Panic(m)` into `ServerError::Internal(m)` so panic messages are treated as internal errors), `cordis_integrity::PostcardError`, `PostcardDecodeError`, and `std::convert::Infallible`.

### Workspace Usage

- Used pervasively across every module in `cordis-server`, plus `cordis-cli`, `cordis-package-wasm`, and `cordis-template`.

---

## 4. `src/events.rs` (15 lines)

### Imports

- `crate::{Request, Response, RouteDescriptor, ServerError}`, `cordis_core::{AsyncCascadeMode, EventKey, SyncMode}`, `std::sync::Arc`.

### Macro & Event Keys (Lines 4-14)

- `ev!` macro (`lines 4-10`) defines a `#[derive(Clone)] pub struct $Payload`, a unit marker `pub struct $Event`, and `impl EventKey for $Event`.
- Four Cordis event keys emitted by `server/dispatch/`:
  1. `ServerRequestEvent` (`"server/request"`, `AsyncCascadeMode`, `Output = Result<(), ServerError>`, `ServerRequestPayload { req, res }`) — emitted at the start of every dispatched request (`dispatch/mod.rs`).
  2. `ServerRouteCheckEvent` (`"server/route-check"`, `SyncMode`, `Output = Option<bool>`, `ServerRouteCheckPayload { req, route }`) — synchronous guard allowing listeners to veto (`Some(false)`) or accept (`Some(true)`) a candidate route match during dispatch.
  3. `ServerRouteRequestEvent` (`"server/route-request"`, `AsyncCascadeMode`, `Output = Result<(), ServerError>`, `ServerRouteRequestPayload { req, res, route }`) — emitted right before invoking a matched route's handler chain.
  4. `ServerErrorEvent` (`"server/error"`, `AsyncCascadeMode`, `Output = Result<(), ServerError>`, `ServerErrorPayload { error, req, res }`) — emitted in `dispatch/error.rs` when an error is not yet finalized by scoped/global `on_error` hooks.

---

## 5. `src/extract.rs` (172 lines)

### Imports

- `crate::response::{Json, HttpResponseData, IntoResponse, Response, Postcard}`, `crate::{Headers, Request, Res, ServerError, protocol::{RouteDescriptor, RoutePatternDescriptor}}`, `bytes::Bytes`, `futures_util::future::BoxFuture` (native), `serde::de::DeserializeOwned`, `std::ops::{Deref, DerefMut}`, `std::{fmt, future::Future, sync::Arc}`.

### Core Traits (Lines 16-30)

- `pub trait FromRef<T>` (`lines 16-24`): Sub-state extraction trait with blanket `impl<T: Clone> FromRef<T> for T`.
- `pub trait FromRequestParts: Sized` (`lines 25-27`): Non-consuming extractor borrowing `&Request` (`fn from_request_parts(req: &Request) -> impl Future<Output = Res<Self>> + Send`). Multiple `FromRequestParts` arguments can appear in any order before the final consuming argument.
- `pub trait FromRequest: Sized` (`lines 28-30`): Consuming extractor taking `Request` by value (used for body extractors like `Bytes`, `String`, `Form<T>`, `Postcard<T>`, `Json<T>`, or raw `Request`).

### Wrapper Newtypes (Lines 31-86)

- `def_wrappers!` (`lines 31-50`):
  - Value wrappers (`Deref` + `DerefMut`): `Path<T>`, `Query<T>`, `Form<T>`.
  - `Arc` wrappers (`Clone` via `Arc::clone`, `Deref` to `T`): `State<T>`, `Extension<T>`.
- `pub struct MatchedPath(Arc<RouteDescriptor>)` (`lines 51-86`):
  - Exposes `as_str(&self) -> &str` returning `full_pattern` from `RoutePatternDescriptor::Pattern` (`lines 55-58`).
  - Implements `Deref<Target = str>`, `AsRef<str>`, `Debug`, `Display`, `PartialEq`, `Eq`.

### Extractor Implementations (Lines 87-136)

- `impl_extract!` macro (`lines 87-94`) generates zero-boilerplate `FromRequestParts` (via `std::future::ready`) and async `FromRequest` impls:
  - **Parts extractors (`lines 95-103`)**:
    - `Path<T: DeserializeOwned + Send>` -> `req.params_as()`
    - `Query<T: DeserializeOwned + Send>` -> `req.query_as()`
    - `State<T: Send + Sync + 'static>` -> `req.state::<T>()` (500 with `type_name::<T>()` if missing)
    - `Extension<T: Send + Sync + 'static>` -> `req.ext::<T>()` (500 with `type_name::<T>()` if missing)
    - `Headers` -> `req.headers().clone()`
    - `MatchedPath` -> `req.matched_route_descriptor()`
  - **Combinators (`lines 104-127`)**:
    - `Option<T: FromRequestParts>` swallows extraction errors into `Ok(None)`.
    - `Result<T: FromRequestParts, ServerError>` captures extraction errors as `Ok(Err(e))` so handlers can inspect or customize error responses.
    - Blanket `impl<T: FromRequestParts + Send> FromRequest for T` allows any parts extractor to also occupy the final handler parameter slot.
    - `impl FromRequest for Request` passes `req` straight through.
  - **Consuming body extractors (`lines 128-136`)**:
    - `Bytes` -> `req.body_bytes().await`
    - `String` -> `req.text().await`
    - `Form<T>` -> `req.form_as().await`
    - `Postcard<T>` -> `req.postcard().await`
    - `Json<T>` (`#[cfg(feature = "json")]`) -> `req.json().await`

### Native `Handler<T>` Trait (Lines 137-172)

- `pub trait Handler<T>: Send + Sync + 'static` (`lines 138-140`): Erases typed async functions into `BoxFuture<'static, Res<Option<HttpResponseData>>>`, invoked via `typed_handler()` in `server/mod.rs`.
- `Handler<()>` (`lines 142-150`): Zero-argument async handler `Fn() -> Fut` where `Fut::Output: IntoResponse`.
- `impl_handlers!` (`lines 152-171`): Implements `Handler<(T1, ..., Tn)>` for arities 1 through 8. All leading arguments `T1..T_{n-1}` implement `FromRequestParts`, the last argument implements `FromRequest`, and the return value is written into `&res` via `IntoResponse::into_response(&res)?`.

---

## 6. `src/protocol.rs` (313 lines)

Portable `wasm32`-compatible configuration, protocol, and route descriptor types.

### Imports & Re-exports (Lines 3-7)

- Re-exports `HttpError`, `ServerError`, `default_status_message` from `crate::error`.
- Re-exports `CompressionEncoding`, `TlsVersion` from `cordis_http`.
- Re-exports `HttpRequestEnvelope`, `HttpResponseEnvelope`, `POSTCARD_CONTENT_TYPE` from `cordis_integrity`.

### Configuration Types

- `cfg_disabled!` macro (`line 9`): Adds `pub fn disabled() -> Self` setting `enabled: false` on `CompressionConfig`, `RequestDecompressionConfig`, and `SecurityHeadersConfig` (`line 79`).
- `CompressionConfig` (`lines 10-22`): `enabled: true`, `threshold: 1024`, `encodings: [Zstd, Br, Gzip, Deflate]`, `mime_types: Option<Vec<String>>`.
- `RequestDecompressionConfig` (`lines 23-36`): `enabled: true`, `encodings: [Gzip, Deflate, Br, Zstd]`, `max_decompression_ratio: 100` (zip-bomb defense), `max_layers: 4` (nested Content-Encoding cap).
- `BodyLimit` (`lines 37-58`): `Bytes(usize)` (default `1_048_576` = 1 MiB) | `Unlimited`. `from_bytes(0)` maps to `Unlimited`; `pub(crate) const fn as_option(self) -> Option<usize>`.
- `ForceCloseConnections` (`lines 59-64`): `Idle` (default) | `Force` — controls shutdown behavior in `Server::close`.
- `SecurityHeadersConfig` (`lines 65-78`): `enabled: true`, defaults `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `custom: Vec<(String, String)>`.
- `ct_eq_opt_bytes` (`lines 80-87`): Constant-time equality helper delegating to `cordis_integrity::constant_time_eq_bytes` for comparing TLS private keys without timing side channels.
- `ServerTlsConfig` (`lines 88-169`):
  - Supports PEM (`cert_chain_pem`, `private_key_pem`, `client_ca_pem`) and DER (`cert_chain_der`, `private_key_der`, `client_ca_der`), mTLS (`require_client_cert`), `alpn_protocols`, `require_pq_kex`, and `min_tls_version`/`max_tls_version`.
  - Custom `PartialEq` (`lines 113-129`) uses `ct_eq_opt_bytes` for `private_key_pem` and `private_key_der`.
  - Custom `Debug` (`lines 130-146`) prints `"[REDACTED]"` for private keys and lengths for cert/CA vectors so secrets never leak to logs.
  - `impl_zeroize_on_drop!` (`lines 147-154`) wipes private key buffers on drop.
  - Constructors `from_pem`, `from_der`, and `validate_version_bounds` (`lines 155-169`).
- `ServerConfig` (`lines 170-244`):
  - Defaults (`lines 199-227`): `host: "127.0.0.1"`, `port: 0`, `return_503_on_closing: true`, `close_timeout_ms: Some(10_000)`, `request_id_header: Some("x-request-id")`, `keep_alive_ms: 15_000`, `client_request_timeout_ms: 10_000`, `request_timeout_ms: 30_000`, `max_connections: 1024`, `max_header_bytes: 16_384`, `error_format: Legacy`, `expose_internal_errors: false`.
  - Builder helpers: `new(port)`, `with_tls`, `with_unix_socket`, `with_unix_socket_mode`.
- `ErrorFormat` (`lines 245-250`): `Legacy` (default) | `ProblemDetails` (RFC 9457).

### Route Metadata & Descriptors (Lines 251-313)

- `RouteOptionValue` (`lines 251-257`): `Bool(bool)` | `Int(i64)` | `String(String)`, with `From<&str>`. _(See Part 3 Finding #3.)_
- `RouteOptions` (`lines 258-288`): Per-route overrides (`body_limit`, `metadata`, `timeout_ms`, `request_decompression`, `name`).
  - `route_opt_setters!` macro (`line 269`) generates `with_body_limit`, `with_timeout_ms`, `with_request_decompression`.
  - `name()` (`lines 276-279`) ignores empty strings rather than clearing an existing name.
  - `merge_overrides(&mut self, o: &Self)` (`lines 284-287`): merges group/parent defaults with child route overrides (`o` wins on `Some`, metadata keys merged). Intentionally does **not** inherit `name` so route names remain unique per route.
- `ServerIntercept` (`lines 289-292`): `{ path: Option<String> }` — used by `Context` / fiber intercepts to scope route prefixes automatically.
- `RoutePatternDescriptor` (`lines 293-296`), `RouteKind` (`lines 297-300`), `RouteDescriptor` (`lines 301-312`): Serializable metadata attached to every registered route (`id`, `kind`, `pattern`, `options`) and exposed via `ServerRouteCheckEvent`, `ServerRouteRequestEvent`, and `MatchedPath`. _(See Part 3 Finding #2.)_

---

## 7. `src/tls.rs` (47 lines)

Native-only (`#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]`) rustls/ntex TLS server configuration builder.

### Imports & Constants

- `crate::{ServerError, ServerTlsConfig, TlsVersion}`, `ntex::tls::server::{ClientAuth, TlsServerConfig}`, `ntex::tls::x509::{Certificate, Identity}`, `std::sync::Arc`.
- `const TLS12_CIPHER_SUITES: [&str; 6]` (`lines 6-9`): Six AEAD ECDHE cipher suites (ECDSA/RSA with AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305) applied when `max_tls_version == Some(TlsVersion::Tls12)` to prevent TLS 1.3 negotiation while keeping modern forward-secret TLS 1.2 suites.

### `pub fn build_ntex_tls_server_config(cfg: &ServerTlsConfig) -> Result<TlsServerConfig, ServerError>` (Lines 11-46)

1. **Line 12**: Calls `cfg.validate_version_bounds()?` (rejects `min > max` or `require_pq_kex` combined with `max_tls_version == Tls12`).
2. **Line 14**: Obtains the rustls crypto provider from `cordis_http::pq_crypto_provider(cfg.require_pq_kex)`.
3. **Lines 15-22**: Builds `Identity` from either PEM (`cert_chain_pem` + `private_key_pem`) or DER (`cert_chain_der` non-empty + `private_key_der`), erroring if neither pair is complete.
4. **Line 23**: Defaults ALPN protocols to `["h2", "http/1.1"]` when `cfg.alpn_protocols` is empty so HTTP/2 is negotiated automatically over TLS.
5. **Lines 24-30**: Configures `TlsServerConfig` with the provider, ALPN, minimum TLS version (forcing TLS 1.3 if `require_pq_kex` is true), and `TLS12_CIPHER_SUITES` if capped at TLS 1.2.
6. **Lines 31-45**: Parses all `client_ca_pem` (via `cordis_http::parse_pem_certs`) and `client_ca_der` certificates into `Vec<Certificate>`, then maps `(!cas.is_empty(), cfg.require_client_cert)`:
   - `(true, true)` -> `ClientAuth::Required(cas)` (strict mTLS)
   - `(true, false)` -> `ClientAuth::Optional(cas)` (optional client cert verification)
   - `(false, true)` -> `Err(ServerError::internal("client CA required"))` (prevents misconfigured mTLS)
   - `(false, false)` -> no client auth.

---

## 8. `src/wasm.rs` (6 lines)

- Defines two portable `Arc<dyn Fn(...) -> BoxFuture<...>>` handler type aliases for WASM guest/host RPC bridges:
  - `pub type WasmPluginHandler` (`line 4`): raw `Vec<u8> -> Result<Vec<u8>, ServerError>` (postcard-encoded bytes).
  - `pub type WasmHttpHandler` (`line 5`): structured `HttpRequestEnvelope -> Result<HttpResponseEnvelope, ServerError>`.
