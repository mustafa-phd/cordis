# `crates/cordis-http` — Bodies, Multipart & SSE (`body/*`, `multipart`, `sse`)

Part 2 line-by-line reference for request/response body abstractions, zero-copy `bytes`↔`ntex` adapters, multipart form encoding/streaming, and WHATWG Server-Sent Events parsing.

---

## 1. `crates/cordis-http/src/body/mod.rs` (186 lines)

Shared body types, buffer conversion utilities, `ChunkBatch`, and response decompression dispatch.

### Imports & Submodules

- `mod request; mod response;` (`L1-2`), re-exporting `RequestBody`, `HttpResponse`, `ResponseBody` (`L4-5`).
- `crate::{error::HttpError, headers::HttpHeaders}`, `bytes::Bytes`, `futures_util::stream::Stream`, `serde`, `std::{borrow::Cow, future::Future, pin::Pin}` (`L7-11`).

### Types & Functions

| Symbol                                                            | Lines      | Visibility            | Workspace Call Sites                                                                                                                                                 | Purpose & Rationale                                                                                                                                                                                                                                                                                                                                                                                        |
| ----------------------------------------------------------------- | ---------- | --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bytes_to_native(data: Bytes) -> ntex::util::Bytes`               | `L15-25`   | `pub fn` (native)     | `body/request.rs`, `multipart.rs`, `transport/native/fetch.rs`, `crates/cordis-server/src/server/ntex.rs:8`, `crates/cordis-server/src/response/body.rs:58, 100`     | Converts `bytes::Bytes` → `ntex::util::Bytes` using `from_owner(data)` for non-empty buffers (**zero-copy**, no `memcpy`) and `Bytes::new()` for empty buffers.                                                                                                                                                                                                                                            |
| `native_to_bytes(b: ntex::util::Bytes) -> Bytes`                  | `L27-31`   | `pub fn` (native)     | `body/request.rs`, `codec/compress.rs`, `transport/native/fetch.rs`, `crates/cordis-server/src/http/sse.rs:106`, `crates/cordis-server/src/response/body.rs:91, 135` | Converts `ntex::util::Bytes` → `bytes::Bytes` via `Bytes::from_owner(b)` (**zero-copy**) with empty fast path.                                                                                                                                                                                                                                                                                             |
| `NativeBytesWriter(pub ntex::util::BytesMut)`                     | `L33-45`   | `pub struct` (native) | `codec/compress.rs`, `crates/cordis-server/src/response/mod.rs:21`                                                                                                   | `std::io::Write` adapter directly into `ntex::util::BytesMut`, avoiding intermediate `Vec<u8>` copies when encoding brotli/JSON/SSE frames.                                                                                                                                                                                                                                                                |
| `HttpVersion`                                                     | `L48-55`   | `pub enum`            | `body/response.rs`, `transport/native/fetch.rs`                                                                                                                      | `Http09`, `Http10`, `Http11`, `Http2`, `Http3` (`Serialize`/`Deserialize`).                                                                                                                                                                                                                                                                                                                                |
| `CompressionEncoding`                                             | `L57-78`   | `pub enum`            | `codec/*`, `crates/cordis-server/src/protocol.rs:4` (re-exported)                                                                                                    | `Gzip`, `Deflate`, `Brotli`, `Zstd`. `as_str()` returns `"gzip"`/`"deflate"`/`"br"`/`"zstd"`; `parse()` handles case-insensitive `"gzip"`/`"x-gzip"`/`"deflate"`/`"br"`/`"zstd"`.                                                                                                                                                                                                                          |
| `BoxByteStream` / `BoxNativeByteStream` / `TrailersFuture`        | `L80-83`   | `pub type`            | `body/*`, `transport/*`, `crates/cordis-package-wasm/src/runtime/wasi_http/*`                                                                                        | Type-erased `Send` pinned streams and trailers future (`Result<Option<HttpHeaders>, HttpError>`).                                                                                                                                                                                                                                                                                                          |
| `ready_trailers(trailers: Option<HttpHeaders>) -> TrailersFuture` | `L85-88`   | `pub fn`              | `body/response.rs`, `crates/cordis-package-wasm/src/runtime/wasi_http/outbound.rs:22`                                                                                | Wraps an immediately available `Option<HttpHeaders>` in `Box::pin(std::future::ready(Ok(trailers)))`.                                                                                                                                                                                                                                                                                                      |
| `HttpRequestMeta`                                                 | `L90-94`   | `pub struct`          | `body/response.rs`, `client.rs`                                                                                                                                      | `{ method: Cow<'static, str>, url: String }` attached to `HttpResponse` for status/body error diagnostics.                                                                                                                                                                                                                                                                                                 |
| `ChunkBatch<B>`                                                   | `L96-142`  | `pub enum`            | `codec/mod.rs`, `codec/compress.rs`, `crates/cordis-server/src/server/ntex.rs:205, 285`                                                                              | `Empty` / `Single(B)` / `Multi(Vec<u8>)` accumulator: avoids allocating or copying when a stream yields a single chunk, only coalescing into `Vec<u8>` on the second chunk.                                                                                                                                                                                                                                |
| `iter_content_encoding_tokens`                                    | `L144-146` | `pub fn`              | `maybe_decompress_response`, `crates/cordis-server/src/request/body.rs:61`                                                                                           | Splits comma-delimited `Content-Encoding` header values, trims ASCII whitespace, and filters empty tokens.                                                                                                                                                                                                                                                                                                 |
| `maybe_decompress_response`                                       | `L148-186` | `pub(crate) fn`       | `client.rs` (`HopCtx::finalize`)                                                                                                                                     | Skips HEAD requests and 204/304 statuses (no body per RFC 9110). Parses all `Content-Encoding` tokens; ignores `"identity"`; if any unknown encoding is present, leaves the body untouched (fail-open for custom encodings); otherwise reverses the layer list (outermost decoded first) and delegates to `codec::wrap_response` (or returns `DecompressionError` when `compression` feature is disabled). |

---

## 2. `crates/cordis-http/src/body/request.rs` (230 lines)

Request body container supporting buffered zero-copy payloads, streaming uploads, and optional trailing headers.

### Imports

- `super::{BoxByteStream, TrailersFuture}` + native `BoxNativeByteStream, native_to_bytes` (`L1-3`)
- `crate::{error::HttpError, headers::HttpHeaders, url::to_postcard_bytes}`, `bytes::Bytes`, `futures_util::stream::{self, Stream, StreamExt}`, `serde::Serialize`, `std::{borrow::Cow, fmt, future::Future, sync::{Arc, Mutex}}` (`L4-10`)

### `RequestBody` Enum (`L13-38`)

- `Empty`
- `Bytes { data: Bytes, content_type: Option<Cow<'static, str>>, trailers: Option<Arc<Mutex<Option<TrailersFuture>>>> }`
- `NativeBytes { data: ntex::util::Bytes, content_type: Option<Cow<'static, str>>, trailers: Option<Arc<Mutex<Option<TrailersFuture>>>> }` (`not(wasm32)`)
- `Stream { stream: Arc<Mutex<Option<BoxByteStream>>>, content_length: Option<u64>, content_type: Option<Cow<'static, str>>, trailers: Option<Arc<Mutex<Option<TrailersFuture>>>> }`
- `NativeStream { stream: Arc<Mutex<Option<BoxNativeByteStream>>>, content_length: Option<u64>, content_type: Option<Cow<'static, str>>, trailers: Option<Arc<Mutex<Option<TrailersFuture>>>> }` (`not(wasm32)`)
- **Design rationale**: Wrapping one-shot streams and trailer futures in `Arc<Mutex<Option<...>>>` lets `RequestBody` stay `Clone` (required by `FetchInit` and `HttpFetchEvent` cascade hooks) while enforcing single-consumption semantics (`take_stream` / `take_trailers` return `None` if already consumed).

### Methods (`L79-230`)

- **Constructors**: `empty()`, `text()`, `bytes()`, `native_bytes()`, `stream()`, `stream_with_trailers()`, `native_stream()`, `native_stream_with_trailers()`, `postcard<T>()`, `form<T>()` (`serde_urlencoded`), `form_pairs()`, `multipart(Form)`, `json<T>()` (`cfg(feature = "json")`), `from_owned_with_content_type()` (`pub(crate)`).
- **Trailers**: `with_trailers(self, f)` attaches a `TrailersFuture` (promoting `Empty` to an empty `Bytes` variant with trailers), `has_trailers(&self)`, `take_trailers(&self)`.
- **Consumption & Replay**:
  - `is_replayable(&self) -> bool` (`L163-165`): `true` for `Empty`, `Bytes`, `NativeBytes` **only when `trailers.is_none()`** (a `TrailersFuture` is one-shot and cannot be replayed across retries/redirects).
  - `try_clone_replayable(&self) -> Option<Self>` (`L167-169`): O(1) refcount clone for replayable bodies, `None` for streams or bodies with trailers.
  - `take_stream(&self)` (`L134-142`): Takes `Stream`, or adapts `NativeStream` via `native_to_bytes` so callers expecting `BoxByteStream` (e.g., custom `HttpTransport` or `WasmStubTransport`) work seamlessly even for multipart/native streams.
  - `take_native_stream(&self)` (`L144-149`): Native-only zero-copy stream extraction for `NtexHttpTransport`.
  - `content_length(&self)` (`L187-194`): Returns `None` if `has_trailers()` is true (HTTP/1.1 trailers require chunked transfer encoding, not `Content-Length`).
  - `as_bytes(&self)` (`L207-215`), `default_content_type(&self)` (`L217-225`).

---

## 3. `crates/cordis-http/src/body/response.rs` (408 lines)

Response body streaming/buffering with atomic cancellation, deadline enforcement, size-budget checks, and trailer delivery, plus the `HttpResponse` wrapper.

### Internal Types (`L21-45`)

- `BodyInner` (`L21-26`): `Empty`, `Buffered(Bytes)`, `Stream(BoxByteStream)`, `Consumed`.
- `TrailersSlot` (`L28-33`): `None`, `Ready(Option<HttpHeaders>)`, `Pending(TrailersFuture)`. Avoids boxing a future when trailers are already known (e.g., inline single-read H1 chunked fast path).
- `ResponseBodyInner` (`L35-38`): `{ state: Mutex<ResponseBodyState>, cancelled: AtomicBool }`.
- `ResponseBodyState` (`L40-44`): `{ body: BodyInner, trailers: TrailersSlot }`.

### `ResponseBody` (`L46-288`)

- **Fields**: `inner: Arc<ResponseBodyInner>`, `max_body_bytes: Option<usize>`, `max_body_is_default: bool`, `declared_content_length: Option<u64>`, `cancelled_hook: Option<Arc<dyn Fn() + Send + Sync>>`.
- **Key methods & rationale**:
  - `set_max_body_bytes_with_source` (`L85-88`): Tracks whether `max_body_bytes` came from `DEFAULT_MAX_BODY_BYTES` (`is_default = true`) or explicit user configuration (`is_default = false`). This lets `client.rs` exempt `text/event-stream` (SSE) from the implicit 64 MiB default while still honoring an explicit user limit.
  - `check_declared_len_with` (`L156-163`): Fast-fails with `ResponseBodyTooLarge` before reading a single byte if `Content-Length > max_body_bytes`.
  - `cancel(&self)` (`L151-154`): Sets `cancelled = true` (`Ordering::Release`), transitions `body` to `Consumed` (dropping the underlying channel receiver immediately so the ntex worker stops reading), and invokes `cancelled_hook`.
  - `into_stream(&self)` / `sse_stream(&self)` / `stream_with_limit(&self, max)` (`L192-227`): Single-consumption stream extraction. `stream_with_limit` wraps the underlying stream with cumulative byte counting and `ResponseBodyTooLarge` enforcement. `sse_stream` skips the implicit default body limit while preserving explicit limits.
  - `chunk(&mut self)` (`L229-242`): Pulls the next `Bytes` chunk incrementally (moving `Buffered` out on first call or polling `Stream` with `max_body_bytes` enforcement).
  - `wrap_deadline(&self, dl, ms, method, url)` (`L244-261`, native): Wraps an unconsumed `Stream` with `tokio::time::timeout_at(dl, ...)` so an overall `timeout_ms` continues to govern body streaming after headers arrive.
  - `bytes(&self)` (`L263-287`): Consumes the entire body into `Bytes`, using `ChunkBatch` (zero-copy for single-chunk/buffered responses) and enforcing `max_body_bytes` incrementally.
  - `trailers(&self)` / `take_trailers_receiver(&self)` / `set_trailers` / `set_ready_trailers` (`L112-150`): Resolves `TrailersSlot::Ready` immediately or awaits `TrailersSlot::Pending`.

### `HttpResponse` (`L290-408`)

- **Fields**: `pub status: u16`, `pub status_text: Cow<'static, str>`, `pub headers: HttpHeaders`, `pub url: String`, `pub body: ResponseBody`, `remote_addr: Option<SocketAddr>`, `version: Option<HttpVersion>`, `content_length: Option<u64>`, `request_meta: Option<HttpRequestMeta>`.
- **Key methods**:
  - Constructors: `new`, `empty`, `streaming`, `from_parts` (`pub(crate)`).
  - Accessors: `ok()` (`200..300`), `remote_addr()`, `version()`, `content_length()`.
  - Status guards: `error_for_status(self)` (`L383-385`) and `error_for_status_ref(&self)` (`L387-389`) return `HttpError::status_error` on non-2xx.
  - Body consumers: `chunk()`, `bytes()`, `text()` (`String::from_utf8_lossy` / `from_utf8`), `json_bytes()`, `json<T>()` (`cfg(feature = "json")`), `postcard<T>()`, `trailers()`.
  - SSE: `sse(&self)` (`L401-403`) and `sse_with_config(&self, config)` (`L405-407`) construct `SseStream` from `self.body.sse_stream()`.

---

## 4. `crates/cordis-http/src/multipart.rs` (391 lines)

RFC 7578 `multipart/form-data` builder with automatic inline-buffering vs zero-copy streaming selection.

### Imports & Constants

- `crate::body::{RequestBody, bytes_to_native}`, `crate::error::HttpError`, `crate::headers::{is_valid_http_field_value, is_valid_http_token}`, `crate::url::mime_type_for_path`, `bytes::Bytes`, `futures_util::stream::Stream` (`L3-17`).
- `INLINE_BUFFERED_PART_MAX: usize = 4096` (`L19`): When a form has streaming parts, small buffered parts (≤4 KiB) are coalesced inline with their boundary headers into a single chunk to minimize write syscalls.
- `StreamChunk` (`L22-24`): `ntex::util::Bytes` on native, `bytes::Bytes` on `wasm32`.

### Boundary & Header Escaping (`L27-73`)

- `generate_boundary()` (`L27-43`): Generates `"----cordis-boundary-{16 hex}{16 hex}"` using `RandomState` + atomic `SEQ` (`L35`) so boundaries are unpredictable and collision-free without extra RNG dependencies.
- `is_valid_boundary(boundary: &str)` (`L45-51`): RFC 2046 validation (1..=70 ASCII chars, legal `bcharsnospace` set, no trailing space).
- `escaped_param_len` / `write_escaped_param` (`L53-73`): Percent-encodes `\r` (`%0D`), `\n` (`%0A`), and `"` (`%22`) in `name` / `filename` parameters per WHATWG Fetch / RFC 7578 to prevent header injection.

### `Part` & `Form` (`L75-320`)

- `PartBody` (`L75-99`): `Buffered(StreamChunk)` or `Stream { stream: BoxChunkStream, length: Option<u64> }`.
- `Part` (`L101-191`): Constructors `text`, `bytes`, `native_bytes`, `stream`, `stream_with_length`, `native_stream`, `native_stream_with_length`; modifiers `file_name`, `mime_str` (validates field value), `header` (validates token + field value). `effective_mime()` returns explicit MIME or falls back to `mime_type_for_path(file_name)`.
- `part_header_len` / `write_part_header` / `closing_boundary_len` / `write_closing_boundary` (`L193-242`): Exact byte-length precomputation so `Form::into_body` can set an exact `Content-Length` whenever all parts have known lengths (even streaming parts created via `stream_with_length`).
- `Form::into_body(self) -> RequestBody` (`L285-314`):
  - **All-buffered fast path**: Pre-allocates exact total size into one contiguous `Vec<u8>` (or `Bytes`), returning `RequestBody::Bytes`/`NativeBytes` (which is replayable!).
  - **Streaming path**: Returns `RequestBody::NativeStream` (native) / `RequestBody::Stream` (`wasm32`) backed by `MultipartStream`, carrying exact `total_len: Option<u64>` when every part has a known length.

### `MultipartStream` (`L322-391`)

- State machine (`StreamState`: `NextPart`, `Body(BoxChunkStream)`, `Done`) driving `poll_next`:
  - Emits boundary + headers (coalescing small buffered parts ≤ `INLINE_BUFFERED_PART_MAX` into the same buffer), yields large buffered parts zero-copy, forwards streaming part chunks, and emits the closing `--{boundary}--\r\n`.

---

## 5. `crates/cordis-http/src/sse.rs` (393 lines)

Incremental WHATWG HTML EventSource (Server-Sent Events) parser.

### Constants & Public Types (`L13-76`)

- `UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF]` (`L13`).
- `DEFAULT_SSE_MAX_LINE_BYTES: usize = 64 * 1024` (`L16`).
- `DEFAULT_SSE_MAX_EVENT_BYTES: usize = 1024 * 1024` (`L18`).
- `SseConfig` (`L22-48`): Configurable `max_line_bytes` and `max_event_bytes` (0 = unlimited) preventing unbounded memory growth from malicious streams lacking newlines or blank lines.
- `SseEvent` (`L51-75`): `{ event: Option<String>, data: String, id: Option<String>, retry: Option<u64> }`; helpers `event_type()` (defaults to `"message"`), `retry_duration()`, and `json<T>()` (`cfg(feature = "json")`).

### `SseParser` (`L77-215`)

- **Line-ending & BOM handling**: Strips a single leading UTF-8 BOM even when split across 1-byte chunks; handles `\r\n`, `\n`, and bare `\r` line terminators per WHATWG spec.
- **`process_line_bytes` (`L134-189`)**:
  - Empty line → `dispatch_event()` (emits `SseEvent` only if at least one `data:` line was seen; resets `event`/`data` buffers while retaining `last_event_id` and `retry_ms`).
  - Leading `:` → comment (ignored).
  - Splits at first `:` (or whole line as field name with empty value), strips at most one leading ASCII space (`0x20`) from value.
  - Fields:
    - `"event"` → sets pending `event_type` (bounded by `max_event_bytes`).
    - `"data"` → appends to `data_buf` with `\n` separator between multiple `data:` lines (bounded by `max_event_bytes`).
    - `"id"` → updates `last_event_id` **only if value contains no NUL (`\0`)** per WHATWG spec.
    - `"retry"` → updates `retry_ms` **only if value is non-empty ASCII digits** parsing to `u64`.
    - Unknown fields → ignored.
  - Any limit violation calls `fail()` which latches `failed = true` and clears internal buffers so subsequent polls terminate cleanly.

### `SseStream` (`L217-393`)

- Wraps `BoxByteStream` + `SseParser` + current chunk slice cursor (`cur: Bytes`, `pos: usize`) so multiple events in a single TCP chunk are emitted without re-allocating or copying.
- Accessors: `last_event_id()`, `retry_ms()`, `retry()`, `next_event()`.
- Implements `futures_util::Stream<Item = Result<SseEvent, HttpError>>` (`L362-393`): loops draining `parse_cur_chunk()` before polling `self.inner`; on EOF, flushes any pending buffered line without dispatching an unterminated event (per WHATWG spec: an event without a trailing blank line is discarded on EOF).
