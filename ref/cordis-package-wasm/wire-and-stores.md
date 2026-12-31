# `cordis-package-wasm` — Wire Protocol (`src/wire/`) & Persistent Stores (`src/stores/`)

This document covers the `no_std`-compatible postcard wire layer shared with `cordis-package-sdk` and the host-side durable KV/WAL and variables stores.

- **Files covered**:
  - `crates/cordis-package-wasm/src/wire/mod.rs` (51 lines)
  - `crates/cordis-package-wasm/src/wire/codec.rs` (168 lines)
  - `crates/cordis-package-wasm/src/wire/config.rs` (134 lines)
  - `crates/cordis-package-wasm/src/wire/fs.rs` (25 lines)
  - `crates/cordis-package-wasm/src/wire/services/mod.rs` (226 lines)
  - `crates/cordis-package-wasm/src/wire/services/http.rs` (615 lines)
  - `crates/cordis-package-wasm/src/wire/services/server.rs` (105 lines)
  - `crates/cordis-package-wasm/src/stores/mod.rs` (14 lines)
  - `crates/cordis-package-wasm/src/stores/variables.rs` (57 lines)
  - `crates/cordis-package-wasm/src/stores/wal/codec.rs` (251 lines)
  - `crates/cordis-package-wasm/src/stores/wal/mod.rs` (669 lines)
  - `crates/cordis-package-wasm/src/stores/kv/mod.rs` (779 lines)
  - `crates/cordis-package-wasm/src/stores/kv/engine.rs` (415 lines)
  - `crates/cordis-package-wasm/src/stores/kv/ops.rs` (538 lines)

---

## 1. Postcard Wire Layer (`src/wire/`)

Compiled on both `wasm32` (`no_std` + `alloc`) and native host targets so host bridges and guest SDKs share the exact same Rust types and binary framing with zero schema drift.

### `src/wire/mod.rs` (51 lines)

- Re-exports `codec::*`, `config::*`, `fs::*`, and `services::*`.
- Defines `GuestError(pub String)` (and `From<&str>` / `From<String>` / `Display`) used across wire helpers and guest-facing builders.

### `src/wire/codec.rs` (168 lines)

Bounded postcard encoding/decoding that protects both host and guest from allocation bombs:

- **`MAX_WIRE_PAYLOAD_BYTES`**: mirrors `abi::DEFAULT_MAX_PAYLOAD_BYTES` (1 MiB default ceiling for convenience helpers).
- **`encode_wire<T: Serialize>(value: &T) -> Result<Vec<u8>, GuestError>`** and **`encode_wire_bounded<T: Serialize>(value: &T, max_bytes: usize) -> Result<Vec<u8>, GuestError>`**:
  - Uses a custom `BoundedVecFlavor` implementing `postcard::ser_flavors::Flavor` that rejects writes *before* reallocating past `max_bytes` — preventing a malicious or buggy serializer from exhausting host heap before a post-hoc length check could run.
- **`decode_wire<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError>`** and **`decode_wire_bounded<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, GuestError>`**:
  - Checks `bytes.len() <= max_bytes`, runs `postcard::take_from_bytes`, and **rejects trailing garbage bytes** (`!rest.is_empty()`), ensuring canonical unambiguous framing.
- **`encode_wire_into` / `WireCodecError`**: zero-extra-copy helpers used by hot RPC paths.

### `src/wire/config.rs` (134 lines)

Typed, `no_std`-compatible configuration values and schema definitions:

- **`ConfigEncoding`**: `enum { Postcard, Json, Raw }` — specifies how `apply(config: list<u8>)` bytes are encoded and validated.
- **`WireConfigValue`**: `enum { Null, Bool(bool), Int(i64), Float(f64), String(String), Bytes(Vec<u8>), Array(Vec<WireConfigValue>), Object(Vec<(String, WireConfigValue)>) }` (note: `Object` uses `Vec` rather than `BTreeMap` for compact `no_std` postcard wire representation and deterministic order).
- **`WireConfigValueRef<'a>`** (lines 17–28): borrowed twin of `WireConfigValue` — **Audit note (Part 3)**: currently completely unused across the entire workspace.
- **`ConfigFieldType`**: `Null | Bool | Int | Float | String | Bytes | Array | Object | Any`.
- **`ConfigFieldSchema<V>`** & **`ConfigSchema<V>`**: declarative field constraints (`name`, `field_type`, `required`, `default: Option<V>`, `description`, `min_int`, `max_int`, `min_len`, `max_len`, `allowed_values: Vec<V>`).
  - **Audit note (Part 3)**: lines 90 and 116 implement `impl<V: PartialEq> Eq for ConfigFieldSchema<V>` and `ConfigSchema<V>`, weakening `Eq`'s reflexivity requirement when `V = WireConfigValue` contains `Float(f64::NAN)`.

### `src/wire/fs.rs` (25 lines)

Shared filesystem RPC wire structs (`FsReadRequest`, `FsWriteRequest`, `FsStatRequest`, `FsStatResponse`, `FsEntryType`, `FsReadDirEntry`, `FsWriteStreamOpenRequest`, `FsWriteStreamChunkRequest`, `FsWriteStreamFinishRequest`, etc.) matching `bridges/fs/`.

### `src/wire/services/mod.rs` (226 lines)

Defines request/response wire structs for all non-HTTP host bridges:

- **Core / Service discovery**: `CoreServiceListResponse`, `CorePluginInfo`.
- **Logger (`cordis.logger`)**: `LogWriteRequest { level, target, message, fields }`.
- **Variables (`cordis.variables`)**: `VarGetRequest`, `VarGetResponse`, `VarListResponse`.
- **KV (`cordis.kv`)**: `KvGetRequest`, `KvSetRequest`, `KvDeleteRequest`, `KvListRequest`, `KvListResponse`, `KvCasRequest`, `KvCasResponse`, `KvIncrementRequest`, `KvIncrementResponse`, `KvBatchRequest`, `KvBatchResponse`.
- **Timer (`cordis.timer`)**: `TimerScheduleRequest`, `TimerScheduleResponse`, `TimerCancelRequest`, `TimerCancelResponse`, `TimerTickEvent`.
- **Table (`cordis.table`)**: `TableGetRequest`, `TablePutRequest`, `TableDeleteRequest`, `TableQueryRequest`, `TableQueryResponse`, `TableRow`.
- **SSR & Template (`cordis.ssr`, `cordis.template`, gated by `#[cfg(feature = "ssr")]`)**: `SsrRegisterSlotRequest`, `SsrRegisterHeadRequest`, `SsrRenderSlotRequest`, `SsrRenderSlotResponse`, `SsrHeadElement` (re-exported alias of `cordis_ssr::HeadElement`), `TemplateRenderRequest`, `TemplateRenderResponse`.

### `src/wire/services/http.rs` (615 lines)

Complete wire types and header validation shared by `bridges/net/http.rs`, `bridges/net/server/`, and `cordis-package-sdk`:

- **Limits**: `MAX_HTTP_HEADERS` (128), `MAX_HTTP_HEADER_NAME_BYTES` (256), `MAX_HTTP_HEADER_VALUE_BYTES` (8,192), `MAX_HTTP_HEADER_SECTION_BYTES` (65,536).
- **`HttpHeaders`**: compact `SmallVec`-like / enum-backed multi-map preserving insertion order and case-insensitive lookup (`get`, `values`, `contains_key`, `append`, `set`, `remove`, `iter`, `into_iter`, `validate`), with custom `Serialize`/`Deserialize` framing as a sequence of `(String, String)` pairs that enforces header-count and total-byte caps during deserialization.
- **Security validators**:
  - `is_forbidden_http_header(name)`: blocks hop-by-hop and smuggling headers (`host`, `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `te`, `trailer`, `upgrade`, `content-length`, pseudo-headers starting with `:`).
  - `is_forbidden_http_trailer(name)`: additionally blocks routing/framing/auth headers in trailers.
  - `validate_http_status`, `validate_outbound_http_method`, `validate_http_header_name`, `validate_http_header_value_bytes`, `check_http_header_section_limits`, `validate_http_headers_bounded`: RFC 9110 token/field-value checks rejecting CR/LF/NUL injection.
- **Request / Response & Streaming types**:
  - `HttpRequest`, `HttpResponse`, `HttpStreamOpenRequest` (alias), `HttpStreamOpenResponse`, `HttpStreamReadRequest`, `HttpStreamReadResponse`, `HttpStreamCloseRequest`, `HttpStreamRequestOpenRequest`, `HttpStreamWriteRequest`, `HttpStreamFinishRequest`, `HttpStreamReadOutcome`.
  - Ergonomic builder macros (`http_verb_constructors!`, `http_request_builders!`) generating `.get()`, `.post()`, `.put()`, `.delete()`, `.patch()`, `.head()`, `.header()`, `.set_header()`, `.remove_header()`, `.timeout_ms()`, `.body()`, `.body_text()`, `.body_postcard()`, and response helpers (`.is_success()`, `.is_client_error()`, `.is_server_error()`, `.text()`, `.postcard()`).

### `src/wire/services/server.rs` (105 lines)

Inbound HTTP server bridge wire types (`cordis.server`):

- `ServerRegisterRouteRequest { method, path, handler_service, handler_method, streaming }`, `ServerUnregisterRouteRequest`, `ServerHttpRequest`, `ServerHttpResponse`, `HttpRequestBodyReadRequest`, `HttpRequestBodyReadResponse`, `HttpRequestBodyCloseRequest`, `HttpResponseStreamStartRequest`, `HttpResponseStreamWriteRequest`, `HttpResponseStreamFinishRequest`.

---

## 2. Host-Side Persistent Stores (`src/stores/`)

### `src/stores/mod.rs` (14 lines)

Exposes `pub mod kv;`, `pub mod variables;`, and `pub mod wal;`.

### `src/stores/variables.rs` (57 lines)

- **`WasmVariablesStore`**: thread-safe (`Arc<RwLock<BTreeMap<String, String>>>`) read-only-from-guest configuration variable store.
- Host populates via `new()`, `set(k, v)`, `remove(k)`, `extend(iter)`.
- Guests read via `cordis.variables` bridge or `wasi:config/store`, gated by per-plugin `allowed_variables` allowlist in `WasmRpcCallerContext`.

### `src/stores/wal/codec.rs` (251 lines)

Binary framing and integrity codec for the Write-Ahead Log:

- **Magic & Versioning**: `WAL_MAGIC` (`b"CWAL"`), `WAL_VERSION` (`1u8`), fixed record header (`magic[4] | version[1] | op[1] | len[4] | crc/blake3_tag[8]`).
- **`WalOp`**: `Set`, `Delete`, `ClearNamespace`, `SetWithExpiry` (or TTL metadata), `CheckpointMarker`.
- **`WalRecord`**: `(namespace, key, value, revision, expires_at_ms)`.
- **`encode_record` / `decode_record`**: length-prefixed postcard/binary encoding with a keyed/truncated BLAKE3 integrity tag per record so torn writes or bit-flips at the tail of a WAL file after a crash are cleanly detected and truncated during replay without corrupting committed prefix records.
- **`WalCodecError`**: distinguishes `TruncatedTail` (safe to truncate on crash recovery) from `CorruptFrame` (mid-log corruption).

### `src/stores/wal/mod.rs` (669 lines)

Durable, crash-safe, compaction-capable Write-Ahead Log (`KvWal`):

- **`KvWalConfig`**: `dir: PathBuf`, `fsync_mode: WalSyncMode` (`Always`, `Batch`, `None`), `max_wal_bytes: u64` (triggers background/inline snapshot + log compaction), `max_record_bytes: usize`.
- **Safe file handling**: opens WAL and snapshot files via `cordis_integrity::safe_open` (no symlink traversal), writes snapshots atomically to a `.tmp` file + `sync_all()` + atomic rename + parent directory fsync.
- **Replay & recovery (`KvWal::open_and_replay`)**:
  1. Loads the latest verified snapshot file if present.
  2. Replays all valid WAL records after the snapshot's sequence number.
  3. On `TruncatedTail` at EOF, truncates the WAL file back to the last valid record offset and logs a recovery warning; on mid-file corruption, returns an explicit error instead of silently losing data.
- **Compaction (`compact`)**: serializes the current live in-memory map to a new snapshot file, rotates/truncates the WAL, and releases disk space without losing concurrent durability guarantees.
- **Async / blocking safety**: performs blocking file I/O on dedicated blocking helpers / mutex-guarded writer so Tokio worker threads are not starved during `sync_all()`.

### `src/stores/kv/` (`mod.rs` 779 lines, `engine.rs` 415 lines, `ops.rs` 538 lines)

Full-featured, namespace-isolated, quota-enforced Key-Value store backing both the `cordis.kv` RPC bridge and WASI Cloud `wasi:keyvalue`:

- **Architecture split**:
  - **`kv/mod.rs`** (779 lines): public `WasmKvStore` facade, `KvLimits` (`max_key_bytes`, `max_value_bytes`, `max_entries_per_namespace`, `max_total_bytes_per_namespace`, `max_batch_ops`, `max_list_limit`), `KvEntry`, `KvError`, `KvBackend` trait (enabling custom or test-gated backends like `GatedKvBackend`), namespace isolation helpers, and async/sync entry points.
  - **`kv/engine.rs`** (415 lines): in-memory indexed state (`KvEngine`) maintaining per-namespace `BTreeMap<String, KvRecord>` (sorted keys for fast prefix `list` + cursor pagination), monotonic per-key `revision: u64` (for optimistic Compare-And-Swap `cas`), lazy + active TTL expiration (`expires_at_ms`), and exact byte-accounting trackers per namespace so memory quotas cannot be bypassed.
  - **`kv/ops.rs`** (538 lines): concrete atomic operations with WAL durability ordering:
    - `get` / `get_with_revision`: checks TTL expiry (lazily evicting expired entries) and returns value + revision.
    - `set` / `set_with_ttl`: validates key/value byte limits and namespace entry/byte quotas, appends to `KvWal` *before* committing in-memory state (WAL-first durability), and increments revision.
    - `delete` / `clear_namespace`: removes entry/namespace, updates byte accounting, appends WAL tombstone.
    - `cas` (Compare-And-Swap): checks expected revision (`None` = create-if-absent, `Some(rev)` = update-if-matching) under namespace lock for linearizable atomic updates.
    - `increment` (atomic `i64` counter): parses/initializes 8-byte little-endian or decimal integer, applies checked delta (rejecting overflow), persists via WAL, and returns the new value.
    - `list` (prefix + cursor + limit): lexicographic scan over `BTreeMap` range, skipping expired keys and returning `(keys, next_cursor)`.
    - `batch`: executes up to `max_batch_ops` mixed `Get`/`Set`/`Delete` operations with pre-flight quota validation.
