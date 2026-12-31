# `cordis-server` — Response, File Responder & `IntoResponse` (`src/response/`)

This document covers the four files in `crates/cordis-server/src/response/`: the core `Response` & `HttpResponseData` types (`mod.rs`), `FinalizedBody` / `ResponseTrailers` / `ResponseInfo` / `ResponseRef` (`body.rs`), the shared file responder & `NamedFile` (`file.rs`), and the `IntoResponse` / `IntoResponseParts` trait system (`into.rs`).

---

## 1. `src/response/mod.rs` (529 lines)

### Static Content-Type Constants & Helpers (Lines 29-64)

- `StaticCt`: `ntex::http::header::HeaderValue` on native (zero-alloc `from_static`), `&'static str` on `wasm32`.
- `CT_TEXT_PLAIN`, `CT_TEXT_HTML`, `CT_JSON` (`feature = "json"`), `CT_POSTCARD` (`lines 41-45`).
- `set_static_ct(h, ct, overwrite)` (`lines 47-56`): Sets `Content-Type` unconditionally when `overwrite == true` (e.g., `json`, `postcard`), or only if absent when `overwrite == false` (e.g., `text`, `html` so callers can override with a custom MIME type beforehand).
- `sanitize_status_text(raw)` (`lines 58-64`): Strips CR/LF/control bytes via `cordis_http::sanitize_header_value`, returning `None` if empty.

### `HttpResponseData` (Lines 66-133)

- Owned, finalized HTTP response representation: `status: u16`, `status_text: Option<String>`, `headers: Headers`, `body: FinalizedBody`, `force_close: bool`, `trailers: Option<ResponseTrailers>`.
- `set_status` (`lines 118-123`): Resets `status_text` to `None` whenever the numeric status changes so stale custom reason phrases do not leak across status changes.
- `fwd_body!` macro (`lines 75-79`, `125-132`): Forwards `bytes`, `bytes_with_limit`, `into_text`, `into_text_with_limit`, `into_json`, `into_json_with_limit` directly to `FinalizedBody`.

### `Response`, `ResponseSlot`, `ResponseBatch` (Lines 135-449)

- `ResponseSlot { finalized: AtomicBool, inner: Mutex<ResponseInner> }` (`lines 150-161`):
  - `finalized: AtomicBool` lets `is_finalized()` (`line 300`) check status with a single `Acquire` load without acquiring the mutex (hot path in `dispatch/mod.rs`).
- `ResponseBatch<'a>` (`lines 163-234`): Holds the `MutexGuard` across multiple header/status/body mutations in one lock acquisition (`res.batch(|b| ...)`).
- `fwd_batch!` macro (`lines 247-275`): Implements `status`, `set_status_text`, `remove_header`, `set_header`, `append_header`, `bytes`, `text`, `html`, `no_content` on `Response`.
- Serialization & cookie helpers:
  - `postcard(&self, value)` (`lines 320-322`), `json(&self, v)` (`lines 369-379`, streams directly into `NativeBytesWriter(BytesMut::with_capacity(128))` on native).
  - `set_cookie`, `set_signed_cookie`, `clear_cookie` (`lines 324-334`, setting `max_age: Some(0), expires: Some(0)`).
  - `redirect` (303), `redirect_temporary` (307), `redirect_permanent` (308), `redirect_with_status` (`lines 336-346`, `381-394`, validating `300..=399` and rejecting control bytes in `location`).
  - `stream`, `stream_with_trailers`, `native_bytes`, `native_stream` (`lines 348-354`, `413-423`).
- `reset_for_error(&self)` (`lines 425-436`, native): Called by `dispatch/error.rs` before running error handlers. Resets status/body/trailers and strips all headers **except** CORS headers (`access-control-*`) and `vary` so browser clients still receive CORS headers on 4xx/5xx error responses.
- `into_data(self)` (`lines 438-448`, native): Uses `Arc::try_unwrap(self.slot)` to extract `HttpResponseData` lock-free when no clones remain, falling back to `take_data()` under mutex if a clone is still held.

### File & SSR Extensions (Lines 451-528)

- `send_file` & `download` (`lines 451-464`, native + `static-files`): Delegate to `file::native::serve_single_file`, with `download` setting `ContentDisposition::attachment_filename(filename)?`.
- `#[cfg(feature = "ssr")]` (`lines 466-528`):
  - `apply_ssr_options_inner` (`lines 468-476`): Applies status and headers from `cordis_ssr::RenderOptions` via `impl cordis_ssr::SsrHeaderSink for HttpResponseData` (no `RefCell`).
  - `set_html_with_options`, `set_prepared_stream`, `set_html_stream_prepared`, `set_html_stream_with_options` (validating CSP nonces with `is_valid_csp_nonce` and failing closed with 500 `text/plain` + `nosniff` if nonce resolution fails).

---

## 2. `src/response/body.rs` (312 lines)

### `FinalizedBody` (Lines 17-146)

- Variants:
  - `Empty`
  - `Head { content_length: Option<u64> }` — produced by `dispatch/mod.rs` when stripping the body of a `HEAD` request while preserving `Content-Length`.
  - `Bytes(BodyBytes)` (`NativeBytes` on native, `Bytes` on `wasm32`)
  - `Stream { stream: BoxByteStream, content_length: Option<u64> }`
  - `NativeStream { stream: BoxNativeByteStream, content_length: Option<u64> }` (native)
- `collect_limited_stream` (`lines 34-50`): Pre-checks `content_length` against `max` before pulling any chunks, then accumulates with `checked_add` and enforces `total <= max` (`413 PAYLOAD_TOO_LARGE`).
- Conversions: `as_bytes()`, `into_stream()`, `into_native_stream()`, `into_bytes[_with_limit]()`, `into_text[_with_limit]()`, `into_json[_with_limit]()`.

### `ResponseTrailers` (Lines 148-189)

- `is_forbidden_trailer_name(name)` (`lines 148-155`): Enforces RFC 9110 §6.5.1 by blocking 35 forbidden trailer headers (message framing like `content-length`/`transfer-encoding`, routing like `host`, auth/cookies, conditionals, `content-type`, `cache-control`, `vary`, etc.).
- `filter_valid_trailers` (`lines 157-165`): Drops invalid token names, forbidden trailer names, and invalid header values; returns `None` if nothing survives.
- `ResponseTrailers` (`lines 167-189`): `Arc<Mutex<Option<Headers>>>` handle shared between the streaming producer (which calls `set(headers)` before finishing the stream) and `server/ntex.rs` (which reads `with_headers` after the stream yields `None`).

### `ResponseInfo` & `ResponseRef<'a>` (Lines 191-311)

- `ResponseInfo` (`lines 191-247`): Owned snapshot (`status`, `latency`, `request_id: Option<Arc<str>>`, `matched_route: Option<Arc<str>>`, `path: Arc<str>`, `headers: Arc<Headers>`) passed to async `on_response` hooks.
- `ResponseRef<'a>` (`lines 249-311`): Zero-allocation `Copy` borrowed view passed to `on_response_sync` hooks (like `middleware/tracing.rs`), with `to_owned_info()` for sinks that need an owned `ResponseInfo`.

---

## 3. `src/response/file.rs` (929 lines)

Shared file-serving engine powering both `middleware/static_files.rs` and single-file `Response::send_file` / `Response::download` / `NamedFile`.

### Portable Types (Lines 4-174)

- `DispositionType` (`Inline` | `Attachment`) & `ContentDisposition` (`lines 4-112`):
  - Validates filename is non-empty with no ASCII control bytes (`lines 16-19`).
  - `to_header_value()` (`lines 58-105`): Produces RFC 6266 / RFC 5987 headers — sanitizes `/` and `\` to `_` in the ASCII `filename="..."` fallback (defaulting to `"download"` if no ASCII chars survive) and appends `filename*=UTF-8''...` percent-encoded via `is_rfc5987_attr_char` whenever non-ASCII characters are present.
- `SendFileOptions` (`lines 114-174`, `feature = "static-files"`): `etag: true`, `last_modified: true`, `accept_ranges: true`, `precompressed: false`, `cache_control`, `dotfiles: Ignore`, `root`, `disposition`, `content_type`, with `send_file_opt_builders!` macro.

### Native File Engine (`pub(crate) mod native`, Lines 176-928)

- `INLINE_STATIC_LIMIT = 64 * 1024` (`line 192`): Files <= 64 KiB are read inline into `NativeBytes`; larger files stream via `StaticNativeStream`.
- `SegBuf<'a>` (`lines 195-223`): Thin wrapper over `crate::InlineBuf<&str, 16>` for path segments.
- `StaticNativeStream` (`lines 231-282`): Streams `cordis_fs::ByteStream` chunks while enforcing exact `rem: u64` length (erroring if the file grows or truncates mid-transfer). Delegates exact-length accounting to `ExactLengthStream` in `response/body.rs` without double-wrapping.
- Path & precompression helpers (`lines 284-339`):
  - `resolve_root_url`, `push_segments`, `push_file_variants` (prepends `.zst`/`.br`/`.gz` candidates before the uncompressed logical URL), `negotiate_precompressed` (uses `accept::encoding_q_triple` sorted by `q` desc, then zstd > br > gzip), `format_etag` (`W/"{size:x}-{mtime_ms:x}[-{pre}]"` on a 64-byte stack buffer).
- `consume_or_stream_body` & `finalize_opened_body` (`lines 341-403`): Validates `OpenedBody::Inline` length against `s.size` (triggering `VersionMismatch` retry if changed), slices ranges zero-copy on inline `NativeBytes`, or opens a sliced stream with optimistic concurrency version (`s.version.take()`).
- **TOCTOU-Safe Root Confinement Cache (`lines 444-616`)**:
  - `RootCache` (per-middleware `RwLock<Option<CachedConfinedRoot>>`) and `SINGLE_FILE_ROOT_CACHE` (global 64-entry FIFO `RwLock<SharedRootCache>`).
  - `capture_root_validation` (`lines 510-539`) walks every ancestor prefix of both `raw_root` and `canonical_root` (skipping Windows drive roots via `is_windows_drive_root`), recording `(entry_type, dev, ino, symlink_mtime)` via `lstat` plus target directory `(dev, ino)` via `stat`.
  - `validate_cached_root` (`lines 541-555`) re-verifies every recorded ancestor before reusing a cached `ConfinedRoot` (`FsIntercept::allow(pfx, READ)`), immediately detecting symlink swaps or directory replacements without calling `realpath` on cache hits.
- `request_file_params` (`lines 626-631`): Sets `inline_limit = 0` for `HEAD` or conditional requests (`If-None-Match` / `If-Modified-Since`) so `cordis-fs` avoids reading file bytes when a `304` or `HEAD` response is likely.
- `retry_fs_transient` (`lines 633-641`): Retries up to 4 times on `Unknown | Busy | VersionMismatch` (handles concurrent file updates cleanly).
- `prepare_file_outcome` (`lines 715-756`): Computes ETag & `Last-Modified`, checks `is_fresh` -> `NotModified (304)`, checks `Range` + `if_range_matches` -> `206` or `416`, finalizes body, and resolves MIME type.
- `apply_file_outcome` (`lines 796-849`): Writes 304, 416 (`Content-Range: bytes */total`), or 200/206 headers (`ETag`, `Last-Modified`, `Cache-Control`, `Content-Encoding`, `Vary: Accept-Encoding`, `Content-Type`, `Content-Disposition`, `Accept-Ranges: bytes`, `Content-Range`, `Content-Length`) and body in a single `res.finish_with(...)` lock.
- `pub struct NamedFile` (`lines 863-927`): High-level `IntoResponse` type supporting `open`, `open_with_options`, `open_for_request`, `with_disposition`, `into_attachment`, `with_content_type`, `with_cache_control`, `content_type()`, `content_length()`.

---

## 4. `src/response/into.rs` (257 lines)

Axum-inspired composable response conversion system.

- `IntoResponse` (`lines 11-19`): `fn into_response(self, res: &Response) -> Res<()>` plus `to_response_data(self)` convenience method.
- `ResponseParts<'a>` (`lines 21-36`) & `IntoResponseParts` (`lines 38-41`): Header-only response modifiers (`()`, `Option<P>`, `Headers` (overwrite), `[(K, V); N]` (appends `set-cookie`, sets all others), `AppendHeaders<Headers | [(K, V); N] | Vec<(K, V)> | &[(K, V)]>`).
- Wrapper newtypes (`lines 142-175`): `Json<T>` (`feature = "json"`), `Html<T>`, `Text<T>`, `Postcard<T>`, `Redirect` (`to` 303, `temporary` 307, `permanent` 308, `with_status`).
- `impl_into_resp!` (`lines 177-228`): Implements `IntoResponse` for `()`, `String`, `&'static str` (zero-copy `from_static`), `Bytes`, `NativeBytes` (native), `Vec<u8>`, `&'static [u8]`, `HttpResponseData`, `Json<T>`, `Postcard<T>`, `Html<T>`, `Text<T>`, `Redirect`, `cordis_ssr::PreparedStream` (`feature = "ssr"`), `(u16, T)`, `StatusCode` & `(StatusCode, T)` (native), `Headers`, `[(K, V); N]`, `AppendHeaders<I>`, and `Result<T, E: Into<ServerError>>`.
- `impl_into_response_tuples!` (`lines 230-256`): Recursively generates `IntoResponse` for tuples combining 1 to 4 `IntoResponseParts` with a trailing `B: IntoResponse`, optionally prefixed by `u16` or `ntex::http::StatusCode`. Applies `body.into_response(res)?` first, then applies all header parts and status override inside a single `res.batch(...)` lock so explicit tuple parts/status override defaults set by the body.
