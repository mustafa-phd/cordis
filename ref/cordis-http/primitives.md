# `crates/cordis-http` — Primitives (`addr`, `error`, `url`, `headers`, `settings`)

Part 2 line-by-line reference for the foundational data types, parsers, header containers, error taxonomy, and configuration/validation modules.

---

## 1. `crates/cordis-http/src/addr.rs` (128 lines)

Zero-allocation IPv4, IPv6, bracketed IPv6, port, and `host:port` parsers used by `url.rs`, `proxy.rs`, and `crates/cordis-server`.

### Imports

- `std::net::{IpAddr, Ipv4Addr, Ipv6Addr}` (`L1`)

### Functions & Line-by-Line Rationale

| Symbol                                                             | Lines      | Visibility   | Workspace Call Sites                                                           | Purpose & Rationale                                                                                                                                                                                                            |
| ------------------------------------------------------------------ | ---------- | ------------ | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `parse_port_bytes(b: &[u8]) -> Option<u16>`                        | `L4-8`     | `pub`        | `url.rs`, `proxy.rs`, `addr.rs`, `crates/cordis-server/src/request/mod.rs:518` | Rejects empty slices and >5 digits; accumulates `u32` and bounds-checks `<= u16::MAX` without UTF-8 or `str::parse` overhead.                                                                                                  |
| `parse_ipv4_prefix(b: &[u8]) -> Option<(Ipv4Addr, &[u8])>`         | `L9-32`    | private      | `parse_ipv4`, `parse_ipv4_opt_port`, `parse_ipv6`                              | Strict decimal dotted-quad parser forbidding leading zeros (`01` rejected as potential octal ambiguity per RFC 3986/SSRF defense) and returning remaining slice for embedded IPv4-in-IPv6 or `:port` suffixes.                 |
| `parse_ipv4(b: &[u8]) -> Option<Ipv4Addr>`                         | `L34-39`   | `pub(crate)` | `parse_ip`, `proxy.rs`                                                         | Wraps `parse_ipv4_prefix` requiring full consumption of `b`.                                                                                                                                                                   |
| `parse_ipv4_opt_port(b: &[u8]) -> Option<Ipv4Addr>`                | `L41-45`   | private      | `parse_ip`                                                                     | Parses `a.b.c.d` or `a.b.c.d:port` (used when `parse_ip` receives `Forwarded` / `X-Forwarded-For` tokens with ports).                                                                                                          |
| `parse_ipv6(s: &str) -> Option<Ipv6Addr>`                          | `L47-93`   | `pub(crate)` | `parse_bracketed_ipv6`, `parse_ip`                                             | Full RFC 4291/5952 IPv6 parser supporting `::` compression (at most once), 1–4 hex digits per group, and trailing IPv4-mapped quads (`::ffff:1.2.3.4`). Avoids `std::net::Ipv6Addr::from_str` overhead on hot ACL/proxy paths. |
| `parse_bracketed_ipv6(s: &str) -> Option<(Ipv6Addr, Option<u16>)>` | `L95-102`  | `pub`        | `proxy.rs`, `addr::parse_ip`, `addr::split_host_port`                          | Parses `[addr]` or `[addr]:port` after stripping optional `%zone` (rejected here if unstripped — `parse_ip` strips `%zone` first).                                                                                             |
| `split_host_port(s: &str) -> Option<(&str, Option<u16>)>`          | `L104-111` | `pub`        | `proxy.rs`                                                                     | Splits `[ipv6]:port`, `[ipv6]`, `host:port`, or bare `host`; returns `None` for malformed brackets or invalid ports.                                                                                                           |
| `parse_ip(raw: &str) -> Option<IpAddr>`                            | `L113-128` | `pub`        | `crates/cordis-server/src/middleware/forwarded.rs:2` (re-exported), `proxy.rs` | Trims whitespace, strips optional RFC 6874 `%zone` IDs, handles bracketed IPv6 (with optional `:port`), bare IPv6, and IPv4 (with optional `:port`).                                                                           |

---

## 2. `crates/cordis-http/src/error.rs` (166 lines)

Structured, serializable error taxonomy shared across client, transport, codecs, and WASM bridges.

### Imports

- `crate::{body::HttpResponse, url::sanitize_url}` (`L1`)
- `serde::{Deserialize, Serialize}` (`L2`)
- `std::{fmt, sync::Arc}` (`L3`)

### Types, Constants & Methods

| Symbol                                                                                                                                                                                                                                                                                                                                                                                                                    | Lines      | Visibility   | Purpose & Rationale                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ConfigValidationError`                                                                                                                                                                                                                                                                                                                                                                                                   | `L5-14`    | `pub struct` | `{ path: String, message: String }`; implements `Display` (`"invalid HTTP config at {path}: {message}"`) and `Error`. Returned by `validate_http_config` and `Http::register`.                                                                                                                                                                                                                                                                                 |
| `HttpErrorCode`                                                                                                                                                                                                                                                                                                                                                                                                           | `L17-45`   | `pub enum`   | 18 variants (`#[serde(rename_all = "SCREAMING_SNAKE_CASE")]`): `Timeout`, `NetworkError`, `DnsError`, `ConnectionRefused`, `TlsCertificateError`, `TlsProtocolError`, `StatusError`, `AbortError`, `Aborted`, `ConfigError`, `RedirectError`, `PolicyDenied`, `ParseError`, `DecompressionError`, `RequestBodyTooLarge`, `ResponseBodyTooLarge`, `HeaderSectionTooLarge`, `ProtocolError`.                                                                     |
| `HttpErrorCode::as_str`                                                                                                                                                                                                                                                                                                                                                                                                   | `L36-41`   | `pub fn`     | Maps each variant to its canonical `SCREAMING_SNAKE_CASE` string.                                                                                                                                                                                                                                                                                                                                                                                              |
| `HttpErrorCode::is_retryable`                                                                                                                                                                                                                                                                                                                                                                                             | `L42-44`   | `pub fn`     | Returns `true` ONLY for `Timeout`, `NetworkError`, `DnsError`, `ConnectionRefused`. Deliberately excludes `TlsCertificateError`, `TlsProtocolError`, `PolicyDenied`, `ConfigError`, `ProtocolError`, and body/header-size errors so fatal policy/TLS/framing failures never burn retry budget.                                                                                                                                                                 |
| `HttpErrorMeta`                                                                                                                                                                                                                                                                                                                                                                                                           | `L47-53`   | `pub struct` | `{ code: Option<HttpErrorCode>, status: Option<u16>, method: Option<String>, url: Option<String> }` (`Serialize`/`Deserialize`).                                                                                                                                                                                                                                                                                                                               |
| `HttpError`                                                                                                                                                                                                                                                                                                                                                                                                               | `L55-76`   | `pub struct` | `{ message: String, meta: HttpErrorMeta, response: Option<Box<HttpResponse>>, cause: Option<Arc<dyn Error + Send + Sync>> }`. Custom `Debug` omits raw `response` body internals; `Display` prints `message`; `Error::source` exposes `cause`.                                                                                                                                                                                                                 |
| `HttpError` getters & predicates (`code`, `status`, `method`, `url`, `is_*`, `meta`, `message`, `response`, `cause`, `is_retryable`)                                                                                                                                                                                                                                                                                      | `L78-131`  | `pub fn`     | Macro-generated (`L78-117`) predicates for every `HttpErrorCode` variant (`is_timeout`, `is_network`, `is_dns`, `is_connection_refused`, `is_tls_certificate`, `is_tls_protocol`, `is_status`, `is_abort`, `is_config`, `is_redirect`, `is_policy_denied`, `is_parse`, `is_decompression`, `is_request_body_too_large`, `is_response_body_too_large`, `is_header_section_too_large`, `is_protocol`). Note: `is_abort` matches both `AbortError` and `Aborted`. |
| `HttpError` constructors (`new`, `simple`, `timeout`, `with_code`, `network`, `redirect_error`, `with_cause`, `status_error`, plus macro-generated `config_error`, `policy_denied`, `parse_error`, `decompression_error`, `aborted`, `request_body_too_large`, `response_body_too_large`, `header_section_too_large`, `protocol_error`, `dns_error`, `connection_refused`, `tls_certificate_error`, `tls_protocol_error`) | `L133-166` | `pub fn`     | Every constructor that accepts a `url: &str` runs `sanitize_url(url)` (`L136, 144, 148, 155, 162`) so embedded credentials and sensitive query parameters are stripped before error messages ever reach logs or callers.                                                                                                                                                                                                                                       |

### Cross-Crate Call Sites

- `crates/cordis-package-wasm/src/runtime/wasi_http/{lift,body,outbound,resources}.rs` maps `HttpErrorCode` variants directly to WASI `wasi:http/types@0.2.0` `ErrorCode` values.
- `crates/cordis-server/src/request/body.rs:168` maps decompression `HttpError` to `ServerError`.

---

## 3. `crates/cordis-http/src/url.rs` (310 lines)

URL resolution, MIME lookup, lenient percent-decoding, Postcard serialization helpers, credential/query redaction, and a tiny thread-local LRU slot cache.

### Imports

- `crate::{addr::parse_port_bytes, error::HttpError}` (`L1`)
- `serde::{Serialize, de::DeserializeOwned}` (`L2`)
- `std::{borrow::Cow, cell::Cell, cell::RefCell}` (`L3`)
- `url::Url` (`L4`)
- `pub use cordis_integrity::http::decode_percent_strict;` (`L97`)

### Constants, Types & Functions

| Symbol                                                                         | Lines                 | Visibility                        | Purpose & Rationale                                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------------------------------------------ | --------------------- | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `SAFE_URL_BYTE` / `LOWER_HOST_BYTE` / `SIMPLE_PATH_BYTE`                       | `L16`, `L17`, `L217`  | private / `pub(crate)`            | `byte_table!` 256-entry lookup tables for fast ASCII scanning without regex or UTF-8 decoding.                                                                                                                                                                                                                                                               |
| `mime_type_for_path(path: &str) -> &'static str`                               | `L19-63`              | `pub fn`                          | Maps ~50 common file extensions (HTML, CSS, JS/MJS, JSON, WASM, images, fonts, audio/video, archives, docs) to static MIME types, defaulting to `application/octet-stream`. Re-exported by `crates/cordis-server/src/middleware/static_files.rs:1` and used by `multipart.rs`.                                                                               |
| `hex_byte` / `decode_percent_lenient`                                          | `L65-89`              | private / `pub fn`                | Zero-copy (`Cow::Borrowed`) when no valid `%XX` exists; leaves malformed `%` sequences intact (unlike `decode_percent_strict`). Re-exported by `crates/cordis-server/src/http/mod.rs:64`.                                                                                                                                                                    |
| `to_postcard_bytes` / `from_postcard_bytes`                                    | `L91-96`              | `pub fn`                          | Thin wrappers around `postcard::to_allocvec` / `postcard::from_bytes` mapping errors to `HttpError::parse_error`. Used by `body/request.rs`, `body/response.rs`, and `cordis-server` tests.                                                                                                                                                                  |
| `resolve_url` / `resolve_url_with_base`                                        | `L98-105`, `L218-236` | `pub fn` / `pub(crate)`           | Resolves `raw` against optional `base_url` (pre-parsed `&Url` in `resolve_url_with_base`), appends query `params` via `query_pairs_mut()`, and sanitizes error URLs via `sanitize_url` so invalid URLs with credentials never leak secrets in `HttpError`.                                                                                                   |
| `is_sensitive_query_key`                                                       | `L107-156`            | private                           | Case-insensitive match against 20+ sensitive query key patterns (`token`, `access_token`, `api_key`, `apikey`, `key`, `secret`, `password`, `passwd`, `pwd`, `auth`, `sig`, `signature`, `x-amz-signature`, `x-amz-credential`, `x-amz-security-token`, `x-goog-signature`, `x-goog-credential`, `session`, `jwt`, `bearer`, `code`, `client_secret`, etc.). |
| `has_sensitive_query` / `url_requires_sanitization` / `redact_sensitive_query` | `L158-184`            | `pub(crate)` / private            | Fast-path checks before allocating; replaces values of sensitive query keys with `[REDACTED]` while preserving non-sensitive keys and parameter order.                                                                                                                                                                                                       |
| `strip_parsed_userinfo` / `sanitize_parsed_url_owned` / `sanitize_parsed_url`  | `L186-215`            | private / `pub(crate)` / `pub fn` | Clears `username` and `password` on `Url` and redacts sensitive query parameters. Used by `client.rs`, `transport/native/fetch.rs`, `proxy.rs`, and `RedirectHop` `Debug`.                                                                                                                                                                                   |
| `try_fast_sanitize_http_url` / `sanitize_url`                                  | `L238-285`            | private / `pub fn`                | Fast path for `http://` / `https://` strings without userinfo/sensitive query; strips `user:pass@` before the first `/`/`?`/`#` or falls back to `Url::parse` + `sanitize_parsed_url`.                                                                                                                                                                       |
| `TlsSlotCache<V, const N: usize>`                                              | `L287-310`            | `pub(crate) struct`               | Fixed-size `N`-slot thread-local ring/MRU cache (`RefCell<[(String, V); N]>`-style `Vec` + `Cell<usize>`) used by `proxy.rs` (`NO_PROXY` rules) to avoid locking global `Mutex` on repeated lookups.                                                                                                                                                         |

---

## 4. `crates/cordis-http/src/headers.rs` (601 lines)

Multi-value HTTP header container, overlay patch system (`HeaderPatch`), and redirect replay helper (`HeaderReplay`).

### Imports

- Re-exports from `cordis_integrity`: `is_valid_http_field_value`, `is_valid_http_token`, `is_valid_header_name`, `is_valid_header_value` (`L1-4`).
- Native (`not(target_arch = "wasm32")`): `ntex::http::header::{ACCEPT_ENCODING, HeaderName, HeaderValue, SET_COOKIE}` (`L5`), `std::sync::OnceLock` (`L8`).
- Shared: `serde`, `std::{borrow::Cow, collections::HashMap, fmt, sync::{Arc, LazyLock}}` (`L6-9`).

### Constants & Helpers

- `AUTO_ACCEPT_ENCODING` (`L11-13`): `"gzip, deflate, br, zstd"` when `feature = "compression"`, else `"identity"`.
- `sanitize_header_value(v: &str) -> Cow<'_, str>` (`L15-26`): Returns `Cow::Borrowed` when no `\r`, `\n`, or `\0` is present; otherwise strips CR/LF/NUL to prevent CRLF header injection. Used heavily by `crates/cordis-server`.
- `into_lower`, `join_header_vals`, `lower_key` (`L28-41`): Header key lowercasing and RFC 9110 comma-space joining (`", "`).
- `EMPTY_HEADERS` (`L46`): Shared `LazyLock<Arc<HeaderMapInner>>` so `HttpHeaders::default()` / `HttpHeaders::new()` perform **zero heap allocations**.
- `is_sensitive_header_name(name: &str) -> bool` (`L47-72`): Matches `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `api-key`, `x-auth-token`, `x-access-token`, `x-csrf-token`, `x-xsrf-token`, `x-amz-security-token`, `x-session-token`, `proxy-authenticate`, `www-authenticate` — redacted as `"[REDACTED]"` in `Debug` output for both `HttpHeaders` and `HeaderPatch`.

### `HttpHeaders` (`L74-300`)

- **Representation**: `Arc<HeaderMapInner>` where `HeaderMapInner = ntex::http::HeaderMap` on native (`L43`) and `HashMap<String, Vec<String>>` on `wasm32` (`L45`). Copy-on-write via `Arc::make_mut` makes cloning `HttpConfig` / `CompiledConfig` O(1).
- **Wire Serialization (`L93-124`)**: `HeadersWire` serializes as a `Vec<(String, Vec<String>)>` (or map) so postcard/JSON roundtrips preserve multi-value headers identically on native and `wasm32`.
- **Core API (`L126-192`)**: `new`, `is_empty`, `len`, `contains` / `has`, `get` / `get_first`, `get_all`, `get_joined`, `set`, `set_str`, `append`, `append_str`, `delete` / `remove_discard`, `with`, `apply_auto_accept_encoding`, `set_if_absent`, `extend_from`, `override_from`.
  - **Rationale for `apply_auto_accept_encoding` (`L156-164`)**: Inserts `Accept-Encoding: gzip, deflate, br, zstd` only when `auto_decompress` is enabled AND the caller did not explicitly supply `Accept-Encoding`; returns `true` iff auto-decompression should run on the response.
- **Native `ntex::http::HeaderMap` Fast Paths (`L194-263`)**: `get_ntex_joined`, `as_ntex`, `from_ntex`, `from_ntex_owned`, `into_ntex`, `set_ntex_if_absent`, `write_to_ntex`, `write_owned_to_ntex`, `set_ntex_if_absent_batch` — avoid string re-parsing when transferring headers between `HttpHeaders` and `ntex::client::ClientRequest`.
- **`wasm32` Fallback (`L265-299`)**: Mirrors `contains`, `get`, `get_all_iter`, `iter`, `set_str_mode`, `remove_discard`, `remove`, `set_owned`, `retain_keys` on `HashMap<String, Vec<String>>`.

### `HeaderPatch`, `HeaderPatchOp`, `CompiledPatch` (`L301-560`)

- **`HeaderPatchOp`** (`L301-314`): `Set(String)`, `Append(String)`, `Omit`. Custom `Debug` redacts values for sensitive keys.
- **`INVALID_BASIC_AUTH_SENTINEL`** (`L315`): `"\0basic-auth-username-colon"` — deferred error sentinel pushed when `basic_auth` receives a username containing `:` (RFC 7617 forbids colons in Basic usernames), caught during `validate_for_overlay()`.
- **`CompiledPatch`** (`L326-339`, native): Pre-parses `HeaderName` / `HeaderValue` once inside `OnceLock<Option<CompiledPatch>>` on `HeaderPatchInner` (`L340-358`), turning repeated per-request header overlays into O(1) `HeaderMap` inserts with zero string validation/allocation.
- **`HeaderPatch`** (`L359-560`): `Arc<HeaderPatchInner>` wrapper with `Serialize`/`Deserialize` (normalizing keys to ASCII lowercase on deserialize), `PartialEq`/`Eq` (comparing `ops`), `set`/`append`/`omit`/`push_*`/`extend_from`, `validate_for_overlay()`, `apply_to_unique()`, and `apply_to()`.

### `HeaderReplay` (`L563-601`)

- Stores lazy references to `(compiled_base, request_patch, default_content_type, auto_decompress, custom_host)` so `Http::request_inner` avoids cloning `HttpHeaders` up front unless a redirect or retry actually occurs (`rebuild()` reconstructs the `HttpHeaders` on demand).

---

## 5. `crates/cordis-http/src/settings.rs` (412 lines)

Client/request configuration structs, redirect & HTTP-version policies, TCP socket options, and full config validation.

### Imports

- `crate::security::{cached_http_rustls_client_config, ClientIdentity, DnsResolver, HttpTlsConfig, SharedDnsResolver}` (`L2, 7`)
- `crate::{error::ConfigValidationError, headers::HeaderPatch, headers::HttpHeaders, proxy::CompiledProxy, proxy::ProxyConfig, retry::RetryConfig, retry::validate_retry_config}` (`L3-7`)
- `cordis_core::AbortSignal`, `serde`, `std::{collections::HashMap, fmt, future::Future, net::{IpAddr, SocketAddr}, pin::Pin, sync::Arc, time::Duration}`, `url::Url` (`L8-11`)

### Constants & Core Types

| Symbol                               | Lines     | Visibility   | Purpose & Rationale                                                                                                                                                                                                              |
| ------------------------------------ | --------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DEFAULT_MAX_BODY_BYTES`             | `L12`     | `pub const`  | `64 * 1024 * 1024` (64 MiB) — default response body memory cap (exempted for `text/event-stream` unless explicitly configured).                                                                                                  |
| `DEFAULT_MAX_DECOMPRESSION_RATIO`    | `L13`     | `pub const`  | `100` (100:1) — default decompression-bomb ratio guard.                                                                                                                                                                          |
| `DEFAULT_POOL_IDLE_TIMEOUT_MS`       | `L14`     | `pub const`  | `60_000` (60s) — default keep-alive idle eviction timeout.                                                                                                                                                                       |
| `DEFAULT_POOL_MAX_IDLE_PER_HOST`     | `L15`     | `pub const`  | `8` — default idle connection cap per authority.                                                                                                                                                                                 |
| `duration_to_ms(d: Duration) -> u64` | `L16-19`  | `pub(crate)` | Clamps `d.as_millis()` to `u64::MAX`, rounding any sub-millisecond non-zero `Duration` up to `1` ms so `Duration::from_micros(500)` never becomes `0` (which means "disabled/immediate").                                        |
| `RedirectMode`                       | `L21-27`  | `pub enum`   | `Follow` (default), `Error`, `Manual`.                                                                                                                                                                                           |
| `HttpVersionPolicy`                  | `L29-35`  | `pub enum`   | `Auto` (default: ALPN h2+http/1.1 on HTTPS, HTTP/1.1 on HTTP), `Http1Only`, `Http2Only` (HTTPS + strict h2 ALPN), `Http2PriorKnowledge` (cleartext h2c on HTTP/UDS; strict h2 ALPN on HTTPS).                                    |
| `TcpKeepaliveConfig`                 | `L37-56`  | `pub struct` | `{ idle: Duration, interval: Option<Duration>, retries: Option<u32> }` with fluent `.new()`, `.interval()`, `.retries()`.                                                                                                        |
| `RedirectHop`                        | `L58-87`  | `pub struct` | `{ status, from, to, method, count, headers }`. Custom `Debug` sanitizes `from` and `to` URLs to prevent credential leakage.                                                                                                     |
| `RedirectAction`                     | `L89-102` | `pub struct` | `{ follow: bool, pinned_addrs: Option<Vec<SocketAddr>> }`; constructors `follow()`, `follow_pinned(addrs)`, `stop()`. Allows `RedirectHook` (e.g., `cordis-package-wasm` policy engine) to approve and pre-pin redirect targets. |
| `RedirectHook`                       | `L104`    | `pub type`   | `Arc<dyn Fn(RedirectHop) -> Pin<Box<dyn Future<Output = Result<RedirectAction, HttpError>> + Send>> + Send + Sync>`.                                                                                                             |

### `HttpConfig` (`L127-282`)

- **Fields**: `base_url`, `headers: Option<HttpHeaders>`, `header_patch: Option<HeaderPatch>`, `timeout_ms`, `connect_timeout_ms`, `headers_timeout_ms`, `body_timeout_ms`, `keep_alive`, `pool_idle_timeout_ms`, `pool_max_idle_per_host`, `max_redirects`, `redirect: Option<RedirectMode>`, `max_body_bytes`, `max_decompression_ratio`, `auto_decompress`, `https_only`, `block_private_ips`, `allow_loopback`, `capture_trailers`, `http_version: Option<HttpVersionPolicy>`, `unix_socket: Option<String>`, `tcp_nodelay`, `local_address: Option<IpAddr>`, `tcp_keepalive: Option<TcpKeepaliveConfig>`, `proxy: Option<ProxyConfig>`, `retry: Option<RetryConfig>`, `tls: Option<HttpTlsConfig>`, `resolve_overrides: Option<HashMap<String, Vec<SocketAddr>>>`, `dns_resolver: Option<SharedDnsResolver>`, `redirect_hook: Option<RedirectHook>`.
- **Security**: Custom `Debug` (`L166-195`) prints `base_url` through `sanitize_url`, omits `dns_resolver`/`redirect_hook` internals, and relies on redacted `Debug` impls of `HttpHeaders`, `ProxyConfig`, `HttpTlsConfig`.
- **Fluent builders (`L197-235`)**: Generated via `builder_opt!`, `builder_val!`, `builder_str!` plus `resolve`, `resolve_to_addrs`, `dns_resolver`, `effective_pool_idle_timeout`, `http1_only`, `http2_only`, `http2_prior_knowledge`, `timeout(Duration)`, etc.
- **Merging (`L236-282`)**:
  - `merge(&self, ov: &Self)` and `merge_all(configs)` layer configs left-to-right: scalars use `ov.or(base)`, `headers` use `override_from`, `header_patch` extends in order, `retry` merges field-wise via `RetryConfig::merge`, `resolve_overrides` merges per-host (lowercased key), and `is_empty()` enables O(1) skip in `Http::resolve_config`.

### `RequestConfig` (`L284-360`)

- **Fields**: `method: Option<String>`, `params: Vec<(String, String)>`, `body: Option<RequestBody>`, `signal: Option<AbortSignal>`, `config: HttpConfig`, `pinned_addrs: Option<Vec<SocketAddr>>`, plus dual-state fields `redirect`, `block_private_ips`, `allow_loopback`, `https_only` (see Part 3 Finding #1 in [`ref/cordis-http.md`](../cordis-http.md)).
- **Key methods**: `try_clone(&self)` clones all fields and delegates to `RequestBody::try_clone_replayable()` (returns `None` for non-replayable streams); `query<T: Serialize>` encodes query pairs via `serde_urlencoded`.

### Validators (`L362-412`)

- `validate_tcp_keepalive` (`L362-366`): Rejects zero `idle`, zero `interval`, or zero `retries`.
- `validate_unix_socket_path` (`L368-376`): Rejects empty path, NUL bytes (`\0`), combination with `proxy`, and combination with `local_address`.
- `validate_http_config_full` (`L378-408`): Validates `base_url` (must be `http`/`https` with host), `headers`/`header_patch` tokens & values, `timeout_ms`/`connect_timeout_ms`/`headers_timeout_ms`/`body_timeout_ms` (>0), `max_redirects` (≤100), `max_body_bytes` (>0), `pool_max_idle_per_host` (>0), `unix_socket`, `tcp_keepalive`, `retry` (`validate_retry_config`), `proxy` (`CompiledProxy::compile`), `tls` (`validate_version_bounds`, non-empty CA/cert/key buffers, and on `feature = "tls"` calls `cached_http_rustls_client_config` to fail fast on malformed PEM/DER). Returns `(Option<Url>, Option<Arc<CompiledProxy>>)` so `CompiledConfig::compile` reuses the parsed artifacts without re-parsing.
- `validate_http_config` (`L410-412`): Public wrapper discarding the compiled artifacts.
