# `cordis-server` — HTTP Utilities (`src/http/`)

This document covers the five files in `crates/cordis-server/src/http/`: header/date/conditional-request helpers (`mod.rs`), content negotiation (`accept.rs`), response compression selection (`compression.rs`), cookie parsing/formatting/signing (`cookie.rs`), and Server-Sent Events (`sse.rs`).

---

## 1. `src/http/mod.rs` (117 lines)

### Imports & Submodules (Lines 1-6)

- Declares `pub mod accept`, `pub mod compression` (`cfg(all(not(target_arch = "wasm32"), feature = "compression"))`), `pub mod cookie`, `pub mod sse`.
- Re-exports `cordis_http::decode_percent_lenient` (`line 64`).
- Imports `crate::Headers`.

### Low-Level Byte & Header Helpers (Lines 8-29)

- `pub(crate) fn scan_lut_or(bytes: &[u8], lut: &[u8; 256]) -> u8` (`lines 8-13`):
  - Processes 4 bytes per iteration (`as_chunks::<4>()`) OR-ing table lookup bits into an accumulator. Used by `accept.rs` (`TCHAR_WC_LUT`) and `cookie.rs` (`COOKIE_LUT`) to validate tokens/attributes branchlessly without per-byte early returns.
- `pub(crate) fn trim_http_ows(s: &str) -> &str` (`lines 14-19`):
  - Trims RFC 9110 optional whitespace (`' '` and `'\t'`) with a fast-path check on first and last bytes (`line 17`) so already-trimmed strings return immediately without scanning.
- `pub(crate) fn append_vary_accept_encoding(h: &mut Headers)` (`lines 20-24`, native + `static-files`/`compression`):
  - Inspects existing `Vary` headers (comma-separated) for `"*"` or `"Accept-Encoding"` (case-insensitive) and appends `Vary: Accept-Encoding` only if absent. _(See Part 3 Finding #4 for redundant `trim_http_ows` and match arm.)_
- `pub(crate) fn sanitized_header_value(s: &str) -> Option<ntex::http::header::HeaderValue>` (`lines 25-29`, native):
  - Sanitizes CRLF/control chars via `cordis_http::sanitize_header_value` before constructing an ntex `HeaderValue`.

### HTTP Date Formatting & Thread-Local Caching (Lines 30-63)

- `pub fn format_http_date(s: u64) -> Option<String>` (`lines 30-32`): Public wrapper over `format_http_date_buf`.
- `fn mtime_to_system_time(mtime_ms: Option<i64>) -> Option<SystemTime>` (`lines 33-35`): Converts non-negative millisecond timestamps to second-precision `SystemTime` (matching HTTP-date 1-second granularity).
- `pub(crate) fn format_http_date_buf(s: u64) -> Option<[u8; 29]>` (`lines 37-47`):
  - Rejects timestamps past year 9999 (`s <= 253_402_300_799`) where IMF-fixdate exceeds 29 ASCII bytes.
  - Caches `(ts, [u8; 29])` in thread-local `DATE_CACHE: Cell<(u64, [u8; 29])>` so repeated `Last-Modified` / `Expires` formatting within the same second avoids `httpdate::fmt_http_date` allocations.
- `pub(crate) fn format_http_date_hv(s: u64) -> Option<HeaderValue>` (`lines 48-63`, native + `static-files`):
  - Second thread-local cache (`DATE_HV_CACHE: RefCell<(u64, HeaderValue)>`) returning a cloned `HeaderValue` for `Last-Modified` in `response/file.rs`. _(See Part 3 Finding #5.)_

### Conditional Requests: `If-None-Match`, `If-Modified-Since`, `If-Range` (Lines 65-116)

- `get_hdr!` macro (`lines 65-76`): Reads joined header values using ntex's pre-typed `HeaderName` on native (`get_ntex_joined`) and string lookup on `wasm32` (`get_joined`).
- `fn matches_if_none_match(header: &str, target: &str) -> bool` (`lines 77-101`):
  - Implements RFC 9110 weak ETag comparison (`strip_prefix("W/")` on both sides) while splitting on commas **outside** double quotes (`in_quotes` state machine) so commas inside quoted ETag values do not break parsing. Rejects unclosed quotes (`!in_quotes`).
- `pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool` (`lines 102-109`):
  - Per RFC 9110 §13.1.2/13.1.3, `If-None-Match` takes precedence over `If-Modified-Since`: if present, returns `true` for `*` or weak ETag match; otherwise falls back to `res_time <= ims_time`. Used by `response/file.rs` and `Request::is_fresh`.
- `pub fn if_range_matches(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool` (`lines 110-116`):
  - Per RFC 9110 §13.1.5, returns `true` if `If-Range` is absent. Rejects weak ETags (`W/` or `w/`) on either the request or resource (strong comparison required for byte ranges). For quoted ETags requires exact byte equality; for HTTP-date requires exact second equality (`res_time == ir_time`). Used by `response/file.rs` before serving `206 Partial Content`.

---

## 2. `src/http/accept.rs` (317 lines)

RFC 9110 content negotiation for `Accept` (media types) and `Accept-Encoding` (compression / precompressed static files).

### Constants & Data Structures (Lines 1-24)

- `MAX_ACCEPT_RANGES = 64` (`line 4`), `MAX_MEDIA_PARAMS = 16` (`line 5`): DoS bounds against adversarial `Accept` headers with hundreds of ranges or parameters.
- `TCHAR_WC_LUT: [u8; 256]` (`lines 6-17`): Compile-time lookup table encoding RFC 9110 `tchar` (`0`), wildcard `'*'` (`1`), and invalid bytes (`2`) for `scan_lut_or`.
- `type MediaParam<'a> = (Cow<'a, str>, Cow<'a, str>)` (`line 18`) and `struct MediaRange<'a> { ty, sub, params: Option<Box<[MediaParam<'a>]>>, q: u16 }` (`lines 19-24`): Quality values are fixed-point `0..=1000` (`u16`) to avoid floating-point rounding/NaN issues.

### Media Type Parsing & Specificity (Lines 26-145)

- `validate_token_and_wc` (`lines 26-29`): Uses `scan_lut_or` to simultaneously validate `tchar` membership and detect whether `'*'` appeared.
- `parse_type_subtype` (`lines 30-35`): Splits `type/subtype`, enforcing that `'*'` is only valid as `*/*` or `type/*` when `allow_wc` is true (rejecting malformed `*/html` or `text/*a`).
- `media_specificity` (`lines 36-44`): Returns `Some(2)` (exact `type/subtype`), `Some(1)` (`type/*`), `Some(0)` (`*/*`), or `None`.
- `parse_qvalue` (`lines 45-57`): Strictly parses RFC 9110 `qvalue` (`0`, `0.xxx`, `1`, `1.000`) into `0..=1000`.
- `try_parse_simple_range` (`lines 58-65`) & `parse_offered_simple` (`lines 66-69`): Zero-allocation fast path for media ranges without quoted strings or non-`q` parameters.
- `split_unquoted` (`lines 71-94`): Quote- and backslash-escape-aware delimiter iterator for `;` and `,`.
- `params_subset_sorted` (`lines 95-105`): Two-pointer merge check verifying every parameter required by the client's media range exists with an identical value in the server's offered media type.
- `unquote_param` (`lines 106-118`): Validates unquoted `tchar` tokens (borrowing `Cow::Borrowed`) or unescapes RFC 9110 `quoted-string` (`Cow::Owned`).
- `parse_media_type_full` (`lines 119-145`): Full parser handling arbitrary media parameters, lowercasing parameter keys only when ASCII uppercase is present, deduplicating keys (last wins), capping at `MAX_MEDIA_PARAMS`, stopping parameter parsing at `q=...` (per RFC 9110 §12.5.1, everything after `q` is an accept-ext), and sorting parameters for `params_subset_sorted`.

### Media Type Negotiation Entry Point (Lines 146-246)

- `match_simple_ranges` (`lines 146-167`): Matches offered candidates against stack-buffered simple ranges with early exit on exact match at `q == 1000`.
- `#[cold] negotiate_media_type_full` (`lines 168-216`): Full parameter-aware fallback supporting quoted commas, media-type parameters, specificity tuple `(base_specificity, matched_param_count)`, and `q > 0` filtering.
- `pub fn negotiate_media_type<'a>(header: Option<&str>, offered: &'a [&'a str]) -> Option<&'a str>` (`lines 217-246`):
  - **Fast path 1 (`line 221`)**: Missing or empty `Accept` returns `offered[0]`.
  - **Fast path 2 (`line 222`)**: Literal `"*/*"` returns the first valid offered media type.
  - **Fast path 3 (`lines 226-229`)**: Single range without `,`, `;`, or `"` avoids all allocation.
  - **Fast path 4 (`lines 230-244`)**: Up to 16 comma-separated simple ranges (with optional `;q=...`, no quotes) parsed into a stack array `[("", "", 0u16); 16]`.
  - **Fallback (`line 245`)**: Calls `negotiate_media_type_full`.
  - Used by `Request::accepts` and `dispatch/error.rs` (choosing Postcard vs JSON).

### `mod enc` — `Accept-Encoding` Negotiation (Lines 248-316, native + `compression`/`static-files`)

- `token_index` (`lines 251-260`): Maps `zstd` -> 0, `br` -> 1, `gzip`/`x-gzip` -> 2, `deflate` -> 3 (fast lowercase match with case-insensitive fallback).
- `score_known_encodings` (`lines 261-280`): Parses `q`-values across all 4 encodings plus wildcard `*`, keeping the maximum `q` per encoding.
- `pub(crate) fn encoding_q_triple(header: &str) -> (u16, u16, u16)` (`lines 281-285`, `static-files`): Returns `(q_zstd, q_br, q_gzip)` for precompressed `.zst`/`.br`/`.gz` file selection in `middleware/static_files.rs`.
- `pub(in crate::http) fn negotiate_compression_encoding` (`lines 286-311`, `compression`):
  - Fast path (`lines 297-303`): When no `;` is present, builds a 4-bit bitmask of client-accepted encodings and picks the first matching encoding in server preference order (`offered`).
  - General path (`lines 304-310`): Uses `score_known_encodings`, choosing the highest `q > 0` encoding (ties broken by server `offered` order).

---

## 3. `src/http/compression.rs` (42 lines)

Native-only (`cfg(all(not(target_arch = "wasm32"), feature = "compression"))`).

- `pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024` (`line 4`): Payloads >= 16 KiB are offloaded to `tokio::task::spawn_blocking` in `server/dispatch/mod.rs` so CPU-bound compression never stalls the ntex I/O worker thread.
- `pub fn select_compression(cfg: &CompressionConfig, status: u16, ae: Option<&str>, h: &Headers, len: Option<u64>) -> Option<CompressionEncoding>` (`lines 5-32`):
  - Rejects if `ae` is `None`, `!cfg.enabled`, `cfg.encodings.is_empty()`, status is `< 200` or `204 | 206 | 304`, or known body length `< cfg.threshold`.
  - Extracts media type from `Content-Type` (stripping `; params`), unconditionally excludes `text/event-stream` (`line 12`, SSE must never be buffered/compressed).
  - Checks `cfg.mime_types` allow-list if configured, otherwise defaults to `text/*`, `application/json`, `application/wasm`, `application/xml`, `application/javascript`, or any `*+json` / `*+xml` structured suffix (`lines 13-26`).
  - Blocks double-compression if `Content-Encoding` is already non-empty, and respects `Cache-Control: no-transform` (`lines 27-30`).
  - Delegates final encoding selection to `super::accept::negotiate_compression_encoding`.
- `pub fn apply_compression_headers(h: &mut Headers, enc: CompressionEncoding)` (`lines 33-41`):
  - Removes `Content-Length` (compressed length differs), sets `Content-Encoding`, weakens strong ETags (`"abc"` -> `W/"abc"` per RFC 9110 §8.8.3.3 since byte representation changed), and calls `append_vary_accept_encoding(h)`.

---

## 4. `src/http/cookie.rs` (154 lines)

Portable (`wasm32`-compatible) cookie parser, `Set-Cookie` formatter, and BLAKE3-keyed cookie signing with key rotation.

### Configuration Types (Lines 6-47)

- `pub enum SameSite { Strict, Lax, None }` (`lines 6-11`).
- `pub struct CookieOptions` (`lines 12-47`): Defaults to `path: Some("/")`, `http_only: true`, `secure: false`, `same_site: Some(SameSite::Lax)`, `partitioned: false`. Uses `cookie_opt_setters!` macro (`lines 30-33`) for fluent `with_*` builders.

### Cookie Request Parsing (Lines 48-66)

- `unquote_cookie_value` (`lines 48-52`): Trims OWS and strips optional matching double quotes per RFC 6265 §4.1.1.
- `pub(crate) fn find_cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str>` (`lines 53-59`): Zero-allocation scan for a single cookie used by `Request::cookie(name)` without populating a `HashMap`.
- `pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>)` (`lines 60-66`): Pre-reserves based on `;` count and preserves first-seen precedence (RFC 6265: more-specific path cookies appear first). Used by `Request::cookies` and `cordis-cli/src/hmr/server.rs`.

### Signed Cookies & Key Rotation (Lines 67-104)

- `pub type CookieKey = SymmetricKey`, `pub type CookieKeyRing = SymmetricKeyRing` (`lines 67-68`, from `cordis_integrity::symmetric_key`).
- `pub struct VerifiedCookie<'a> { pub value: &'a str, pub rotated: bool }` (`lines 84-88`): `rotated == true` signals that the cookie verified under a secondary (older) key in `CookieKeyRing` and should be re-signed with the primary key.
- `const SIGNED_COOKIE_DOMAIN: &[u8] = b"cordis-server:signed-cookie:v2\0"` (`line 89`): Domain separation tag preventing cross-protocol MAC collisions (also asserted in `cordis-integrity/tests/suite/integrity.rs`).
- `compute_cookie_mac` (`lines 90-104`): Computes a 32-byte BLAKE3 keyed hash over `SIGNED_COOKIE_DOMAIN || len_le64(name) || name || len_le64(value) || value`. Uses a 256-byte stack buffer for the common short-cookie fast path (`lines 93-99`) to feed the hasher in a single `update()` call.
- `sign_cookie_value` (`lines 69-77`): Formats `"{value}.{hex_mac}"`.
- `verify_cookie_value` (`lines 78-83`): Splits at `rsplit_once('.')`, decodes 32-byte hex tag, and checks all keys in `ring` via `cordis_integrity::constant_time_eq_32`.

### `Set-Cookie` Formatting (Lines 105-153)

- `const COOKIE_LUT: [u8; 256]` (`lines 105-113`): Bit 0 marks bytes forbidden in RFC 6265 `cookie-octet`; bit 1 marks bytes forbidden in `Domain`/`Path` attributes (controls, non-ASCII, `;`).
- `pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String>` (`lines 114-153`):
  - Enforces RFC 6265 token validity on `name`, `cookie-octet` validity on `value` (unquoted), and rejects `SameSite=None` or `Partitioned` without `Secure` (`lines 117-120`).
  - Formats `Max-Age` via `cordis_integrity::ascii::fmt_i64` (no `fmt` overhead), `Expires` via `format_http_date_buf`, validates `Domain`/`Path` against bit 1 of `COOKIE_LUT`, and appends `HttpOnly`, `Secure`, `SameSite`, `Partitioned`.

---

## 5. `src/http/sse.rs` (233 lines)

Server-Sent Events (WHATWG EventSource) frame builder and native streaming responder.

### SWAR Line-Break Scanning (Lines 27-45)

- `CR_MASK`, `LF_MASK`, and `find_crlf_swar(bytes: &[u8]) -> Option<usize>`: Scans 8 bytes at a time using `cordis_integrity::ascii::has_zero_byte` to locate `\r` or `\n` in `SseEvent::data` and validate single-line fields (`event`, `id`, `comment`) against CRLF/NUL injection.

### `SseEvent` & `SseKeepAlive` (Lines 46-177)

- `pub const SSE_CONTENT_TYPE: &str = "text/event-stream"` (`line 46`).
- `SseEvent` (`lines 47-140`): Wraps `SseBuf` (`ntex::util::BytesMut` on native to avoid buffer copies when handing frames to ntex, `bytes::BytesMut` on `wasm32`).
  - `new()` pre-allocates 256 bytes.
  - `event()`, `id()` (also rejects `\0` per WHATWG spec), `comment()` validate via SWAR and append `"<prefix><val>\n"`.
  - `retry(Duration)` formats milliseconds with `fmt_u128`.
  - `data()` splits multi-line payloads on `\r\n`, `\n`, or `\r` using `find_crlf_swar`, emitting a separate `data: ` line per line.
  - `json_data()` (`#[cfg(feature = "json")]`, `lines 126-139`) streams `serde_json::to_writer` directly into `self.buf` via `SseBufWriter` (zero intermediate `String`).
  - `into_bytes()` / `into_native_frame()` appends the terminating blank line `\n` and freezes the buffer.
- `SseKeepAlive` (`lines 145-177`): Defaults to 15-second interval sending `":\n\n"` comment frame; customizable via `interval()`, `text()`, and `event()`.

### Native `Response::sse*` & `Sse<S>` (`mod native`, Lines 178-232)

- `Response::sse_stream` (`lines 183-189`): Sets `Content-Type: text/event-stream` and `Cache-Control: no-cache`, finalizing as `FinalizedBody::NativeStream { stream, content_length: None }`.
- `Response::sse` (`lines 190-193`): Maps `Stream<Item = Result<SseEvent, E>>` directly into `NativeBytes`.
- `Response::sse_with_keepalive` (`lines 194-209`): Uses `tokio::time::interval_at` (`MissedTickBehavior::Delay`) inside `futures_util::stream::poll_fn`. Whenever an event arrives, `ticker.reset()` postpones the next keep-alive so idle frames are only emitted during genuine quiet intervals; zero duration bypasses the timer.
- `pub struct Sse<S>` (`lines 211-229`): Ergonomic `IntoResponse` wrapper supporting `Sse::new(stream).keep_alive(ka)` for typed handlers.
