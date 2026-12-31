# `cordis-server` — Request & Route Parameters (`src/request/`)

This document covers the three files in `crates/cordis-server/src/request/`: the core `Request` handle (`mod.rs`), body consumption & decompression (`body.rs`), and zero-allocation route parameter capture & serde deserialization (`params.rs`).

---

## 1. `src/request/mod.rs` (654 lines)

### Architecture & Size Invariant

- `pub struct Request` (`lines 196-201`) holds `inner: Arc<RequestInner>` and (on native) `step: Option<Arc<RouteStep>>`.
- **Line 204**: Compile-time assertion `const _: () = assert!(size_of::<Request>() == 2 * size_of::<usize>());` ensures cloning/passing `Request` across async frames and middleware chains costs at most two pointer-sized words (with `Option<Arc<RouteStep>>` using niche optimization).
- `LazyRequestData` (`lines 81-88`) is stored behind `OnceLock<Box<LazyRequestData>>` (`line 101`) so requests that never inspect parsed query pairs, formatted `remote_addr` strings, full cookie maps, or extensions pay zero allocation for those fields.

### Helper Constants & Functions (Lines 34-80, 168-179)

- `InnerBytes` (`lines 34-37`): `NativeBytes` on native, `Bytes` on `wasm32`.
- `UNLIMITED_BODY_LIMIT = usize::MAX` (`line 39`), `encode_body_limit` / `decode_body_limit` (`lines 41-49`): Encodes `BodyLimit` into a single `AtomicUsize` so route-level body limit overrides (`RequestOverrideGuard`) mutate atomically without locking.
- `payload_too_large()` (`lines 51-53`): Canonical `413 Payload Too Large` with `code = "PAYLOAD_TOO_LARGE"`.
- `into_bytes` (`lines 55-60`): Zero-copy conversion from `NativeBytes` to `Bytes` via `Bytes::from_owner`.
- `canonical_method` (`lines 62-76`): Maps the 9 standard HTTP methods to `Cow::Borrowed(&'static str)`, falling back to `Cow::Owned(m.to_ascii_uppercase())` for custom methods.
- `AppStateMap` (`line 79`): `HashMap<TypeId, Arc<dyn Any + Send + Sync>>`.
- `TARGET_BYTE_LUT: [u8; 256]` (`lines 168-179`): Lookup table for RFC 9110 request-target validation (`0` = valid, `1` = `'%'` requiring strict percent-encoding check, `2` = forbidden control/space/delimiter).

### `RequestInner` & Cold `Clone` (Lines 90-166)

- Fields (`lines 91-112`): `method`, `url`, `path_len` (index of `?` found via `cordis_integrity::find_byte_swar` at `line 451`), `headers`, `body: Mutex<IncomingBody>`, `body_limit: AtomicUsize`, `decompression_override: AtomicU8` (`0` = default, `1` = force off, `2` = force on), `remote_ip`, `lazy`, `app_state`, `named_routes`, `decompression`, `matched_route`, `matched_params`, `matched_active: AtomicBool`.
- `#[cold] impl Clone for RequestInner` (`lines 114-166`): Only triggered by `Arc::make_mut` in builder methods (`with_header`, `with_body`, etc.). Upgrades `IncomingBody::NtexSlabUnique` into `NtexSlabShared(Arc<Mutex<Option<NtexPayloadHandle>>>)` (`lines 131-137`) so a single ntex payload handle is never double-owned.

### `RouteStep` & Per-Route Activation (Lines 181-194, 547-653)

- `RouteStep { params, route, state }` (`lines 182-194`): Lightweight per-route overlay attached via `with_prebuilt_step`, `with_step`, or `with_scoped_state` (`lines 604-619`) when multiple matching routes form a chain (`next.run()`).
- **Direct activation fast path (`lines 575-602`)**: When a single route matches (no chain), `try_activate_direct` writes `matched_route` and `matched_params` directly into `RequestInner`'s `OnceLock`s and sets `matched_active = true` — avoiding allocating a `RouteStep` `Arc` altogether. `deactivate_direct` clears `matched_active` if the route declines without finalizing.
- `RequestOverrideGuard<'a>` (`lines 548-567`, `635-652`): RAII guard restoring `body_limit` and `decompression_override` atomics on drop when leaving a route scope.
- `attach_context` (`lines 622-632`): Called once per request by `server/dispatch/mod.rs` to bind `app_state`, `named_routes`, and `decompression` config.

### Public Request API (Lines 206-545, 571-573)

- **Builders**: `verb_ctors!` (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`), `new`, `method_url`, `with_header`, `with_append_header`, `with_headers`, `with_body`, `with_text`, `with_json`, `with_body_limit`, `with_remote_ip`. Updating `Cookie` headers invalidates `lazy.cookies` (`lines 416-418`, `437-439`).
- **Metadata**: `method()`, `url()`, `path()`, `remote_addr()`, `remote_ip()`, `headers()`, `header(k)`, `header_first(k)`, `accepts(offered)`, `matched_route()`, `url_for(name, params)`.
- **Parameters**: `params()` (lazily materializes `RouteParams` into `OnceLock`), `param(k)` (zero-alloc), `param_as::<T>(k)` (`FromStr`), `params_as::<T>()` (`ParamsDeserializer`).
- **Query**:
  - `query()` (`lines 382-388`): Parses full query string via `url::form_urlencoded::parse` into `lazy.query`.
  - `query_as::<T>()` (`lines 283-286`): Deserializes via `serde_urlencoded` (`code = "INVALID_QUERY"`).
  - `query_param(key)` (`lines 525-544`): **Zero-allocation fast path** scans raw query string directly when no `%` or `+` encoding is present (`lines 527-538`); falls back to `query()` with linear scan for <= 12 pairs or a lazily built `HashMap<String, usize>` (`query_index`) for larger query strings.
- **Cookies**:
  - `cookie(name)` (`lines 491-503`): Scans raw `Cookie` header(s) via `http::cookie::find_cookie_value` without building `HashMap` unless `cookies()` was already materialized.
  - `cookies()` (`lines 390-396`), `signed_cookie_verified(name, ring)`, `signed_cookie(name, ring)` (`lines 370-376`).
- **State & Extensions**: `insert_ext`, `ext`, `remove_ext`, `has_ext` (`lines 329-343`); `state` (checks route-scoped state before app-wide state), `has_state`, `state_from::<Outer, Inner>` (`lines 345-368`).
- **`has_valid_target()` (`lines 506-522`)**: Validates origin-form (`/path`, rejecting `//scheme-relative`), asterisk-form (`*` only for `OPTIONS`), authority-form (`host:port` with non-zero port for `CONNECT`), and absolute-form (`http://host/...` without `@` userinfo) per RFC 9110/9112.

---

## 2. `src/request/body.rs` (175 lines)

### `IncomingBody` State Machine (Lines 17-29)

- `Empty` (default), `Buffered(InnerBytes)`, `NtexSlabUnique(NtexPayloadHandle)` (native), `NtexSlabShared(Arc<Mutex<Option<NtexPayloadHandle>>>)` (native, created only if `RequestInner` is cloned), `PayloadError(Box<(Option<InnerBytes>, ServerError)>)` (native, deferred error from eager polling in `ntex.rs`), `Consumed`.

### Body Consumption & Limits (Lines 31-165)

- `take_checked_body` (`lines 44-51`): Atomically swaps `self.inner.body` to `IncomingBody::Consumed` (preventing double-read) and enforces `effective_body_limit()` on buffered bodies.
- `resolve_content_encodings` (`lines 53-70`, native + `compression`):
  - Honors `decompression_override` (`1` = disabled, `2` = enabled, `0` = server config default).
  - Iterates `Content-Encoding` tokens via `cordis_http::iter_content_encoding_tokens`, enforces `cfg.max_layers` (`400 INVALID_CONTENT_ENCODING`), and rejects unsupported encodings with `415 UNSUPPORTED_CONTENT_ENCODING` + `Accept-Encoding` response header listing supported encodings.
- `raw_stream` (`lines 77-97`) & `raw_body_bytes` (`lines 99-116`): Return raw (potentially compressed) body while enforcing `BodyLimit`. For `PayloadError`, yields any pre-buffered chunk before surfacing the error (or returns `413` immediately if pre-buffered chunk exceeds `lim`).
- `stream` (`lines 118-124`) & `body_bytes` (`lines 126-134`): Wrap `raw_stream` / `raw_body_bytes` with `cordis_http::codec::decompress_stream` / `decompress_bytes_layers` when `Content-Encoding` is active, enforcing both `effective_body_limit()` and `max_decompression_ratio` (zip-bomb protection).
- `map_decompress_err` (`lines 167-174`): Maps size/ratio violations to `413 PAYLOAD_TOO_LARGE` and malformed streams to `400 INVALID_CONTENT_ENCODING`.
- Typed parsers:
  - `bytes()` (`lines 136-138`), `text()` (`lines 140-142`, UTF-8 check -> 400).
  - `json::<T>()` (`lines 144-147`, `feature = "json"`, `400 INVALID_JSON`).
  - `form()` (`lines 149-152`) & `form_as::<T>()` (`lines 154-157`): Require `Content-Type` to be absent or `application/x-www-form-urlencoded` (`check_form_content_type`, `lines 32-42`, otherwise `415`).
  - `postcard::<T>()` (`lines 159-164`): Decodes with `decode_postcard_with_limits` enforcing both `effective_body_limit()` and `DEFAULT_MAX_POSTCARD_DEPTH` (`413` on size overflow, `400 INVALID_POSTCARD` on decode error).

---

## 3. `src/request/params.rs` (309 lines)

Zero-allocation route parameter representation and custom `serde::Deserializer`.

### Zero-Allocation Capture Storage (Lines 8-137)

- `ParamVal` (`lines 10-22`): `Slice(u32, u32)` (byte offsets into `RequestInner::url`) or `Owned(String)` (used only when percent-decoding altered the value).
- `ParamSchema` (`lines 23-34`): Immutable per-route parameter name table (`names: Box<[Box<str>]>`, `wildcard_name: Option<Box<str>>`, `has_dup_names: bool`) shared across all requests hitting that route via `Arc<ParamSchema>`.
- `ParamVals` (`lines 37-56`): `Inline([ParamVal; 4], u8)` for routes with <= 4 params (zero heap allocation!) or `Heap(Box<[ParamVal]>)`.
- `MatchedParams` (`lines 76-137`):
  - `sub_range(full_path, sub)` (`lines 89-93`): Safe pointer-offset arithmetic computing `(u32, u32)` offsets into `full_path` without `unsafe`.
  - `build` (`lines 95-113`): Only calls `decode_percent_lenient` when `'%'` is present (`line 102`); otherwise stores `ParamVal::Slice` directly.
  - `get(key, path)` (`lines 121-128`): Checks `wildcard_name` first, then scans `names` in reverse order (last duplicate wins, matching `BTreeMap` semantics).
  - `to_route_params(path)` (`lines 129-136`): Lazily materializes `Box<RouteParams>` on first call to `req.params()`.

### Public `RoutePath` & `RouteParams` (Lines 138-159)

- `RoutePath` (`lines 138-149`): Normalizes leading/trailing slashes into canonical `"/..."` (or `"/"`). Used by `cordis-template` and route builders.
- `RouteParams { named: BTreeMap<String, String>, wildcard: Option<String> }` (`lines 150-159`).

### Serde Deserializers (`ParamValueDeserializer` & `ParamsDeserializer`, Lines 161-308)

- `ParamValueDeserializer<'de>(&'de str)` (`lines 165-224`): Parses individual parameter strings into primitives (`bool`, `char`, `i8..i128`, `u8..u128`, `f32`, `f64`) via `impl_param_de!(parse: ...)`, borrows `&'de str` / `&'de [u8]`, and supports unit enums via `visit_enum(self.0.into_deserializer())`.
- `ParamsDeserializer<'de>` (`lines 225-308`):
  - **Structs/Maps (`deserialize_any`, `lines 253-267`)**: Fast path when no wildcard and no duplicate names; general path deduplicates keys so last occurrence / wildcard wins, feeding `de::value::MapDeserializer` directly from `MatchedParams` without allocating a `BTreeMap`.
  - **Tuples/Seqs (`lines 268-273`, `304-307`)**: Deserializes positional params (`Path<(u64, String)>`) validating exact tuple length.
  - **Single scalar / `Option<T>` / `()` (`lines 239-243`, `286-303`)**: Allows `Path<u64>`, `Path<Option<String>>`, or `Path<()>` directly when 0 or 1 param is present.
