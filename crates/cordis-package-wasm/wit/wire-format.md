# `cordis:plugin@1.0.0` Binary Wire Format (`postcard`)

This document specifies the binary wire framing carried inside `list<u8>` payloads across the [`plugin.wit`](./plugin.wit) (`cordis:plugin@1.0.0`) WebAssembly Component Model ABI. It is intended for non-Rust WASM plugin authors (Go, TinyGo, Zig, C/C++, AssemblyScript, TypeScript/ComponentizeJS, Python, etc.) who cannot import `cordis-package-wasm` or `cordis-package-sdk` directly.

The canonical Rust DTO definitions live in [`crates/cordis-package-wasm/src/wire/`](../src/wire/) (`pub mod wire`).

## 1. Codec Overview

All structured payloads exchanged over `cordis:plugin@1.0.0` use raw **[postcard v1](https://postcard.jamesmunns.com/wire-format.html)** (without COBS framing, without length prefixes around the outer message, and without trailing bytes):

| Type                           | Postcard v1 Encoding                                                        |
| ------------------------------ | --------------------------------------------------------------------------- |
| `bool`                         | 1 byte: `0x00` (`false`) or `0x01` (`true`)                                 |
| `u8` / `i8`                    | 1 byte (raw / two's complement)                                             |
| `u16`, `u32`, `u64`, `u128`    | Unsigned LEB128 varint (7 data bits per byte, MSB = continuation)           |
| `i16`, `i32`, `i64`, `i128`    | ZigZag-encoded (`(n << 1) ^ (n >> (bits - 1))`) then unsigned LEB128 varint |
| `f32` / `f64`                  | IEEE 754 little-endian (4 / 8 bytes)                                        |
| `string` (`UTF-8`)             | `varint(byte_len)` followed by `byte_len` UTF-8 bytes                       |
| `list<u8>` / `Vec<u8>`         | `varint(len)` followed by `len` raw bytes                                   |
| `list<T>` / `Vec<T>`           | `varint(count)` followed by `count` encoded `T` elements                    |
| `map<K, V>` / `BTreeMap<K, V>` | `varint(count)` followed by `count` encoded `(K, V)` pairs                  |
| `Option<T>`                    | `0x00` (`None`) or `0x01` followed by encoded `T` (`Some(T)`)               |
| `struct` / `tuple`             | Fields concatenated in declaration order with no field names or tags        |
| `enum`                         | `varint(variant_index)` (0-based) followed by variant payload (if any)      |
| `()` (unit)                    | 0 bytes (empty `list<u8>`)                                                  |

> **Strict decoding & payload bounds:** The host rejects trailing bytes after a decoded value and enforces `max_payload_bytes` (default `1 MiB` = `1_048_576` bytes) on both inbound and outbound payloads.

## 2. ABI Entry Points (`plugin.wit`)

- **`guest.apply(config: list<u8>) -> result<_, string>`**
  - Empty `config` (`[]`) represents an empty configuration (decoding cleanly into `()`, `Option<T>`, and `#[serde(default)]` structs).
  - When `cordis.yml` supplies a `config:` block (or when the plugin manifest declares a `config_schema`), non-empty `config` bytes are encoded as `WireConfigValue` (wire-compatible with `cordis_spec::ConfigValue`).
  - Without `WireConfigValue` framing, `config` may carry a positional `postcard`-encoded configuration struct agreed upon by the host and plugin.
  - Because `guest.apply` carries untagged bytes with no magic prefix, Rust plugins using `cordis-package-sdk` select the decoding mode explicitly at compile time via `CordisPlugin::CONFIG_ENCODING` (`ConfigEncoding::Wire` by default for `WireConfigValue` / `cordis.yml`, or `ConfigEncoding::Raw` for positional `postcard` structs; function-style plugins can opt into raw mode with `plugin!(raw Config, apply)`). Host callers and plugin authors must match modes explicitly.
  - Exact `postcard` layout of `WireConfigValue` (enum, 0-based `varint` discriminant):
    - `0 = Null` (no payload)
    - `1 = Bool(bool)` (`0x00` or `0x01`)
    - `2 = Int(i64)` (ZigZag varint)
    - `3 = Float(f64)` (IEEE 754 little-endian 8 bytes)
    - `4 = String(String)` (`varint(len)` + UTF-8 bytes)
    - `5 = Array(Vec<WireConfigValue>)` (`varint(count)` followed by `count` `WireConfigValue` elements)
    - `6 = Object(Vec<(String, WireConfigValue)>)` (`varint(count)` followed by `count` `(key, value)` pairs)
  - Decoders must enforce bounded nesting depth (SDK limit: `MAX_CONFIG_DECODE_DEPTH = 32`).
- **`host.emit(topic: string, payload: list<u8>) -> result<u32, string>`** and **`guest.on-event(topic: string, payload: list<u8>) -> result<_, string>`**
  - `payload` is raw `postcard`-encoded bytes for the event topic (not wrapped in an extra envelope inside the guest ABI).
  - Events are subject to `allowed_events`, `max_payload_bytes`, and `max_event_hops` (default `8`); capability denials, payload overflows, hop-limit exhaustion, missing wire, and publish failures return `Err(string)`, while an authorized emit with zero subscribers returns `Ok(0)`.
- **`host.call(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>`** and **`guest.on-call(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>`**
  - `payload` and the `Ok(list<u8>)` return value are raw `postcard`-encoded request and response structs for `(service, method)`.
  - Calls are subject to `inject` capability checks, `max_payload_bytes`, re-entrancy cycle detection, and `max_call_duration` wall-clock timeouts (default `30s`).

## 3. Built-in Host Services (`host.call`)

Built-in host services use reserved service names (`env`, `kv`, `http`, `fs`, `logger`, `variables`, `timer`, `server`, `ssr`). Plugins cannot register these names (or any name prefixed with `__cordis_`) via `host.provide`.

Every struct below lists fields in **exact wire serialization order**.

### 3.1 `env` (`SERVICE_ENV = "env"`)

Allowlisted environment variable access (subject to per-plugin `allowed_env` capability and host allowlist).

| Method      | Request Struct                  | Response Struct                            |
| ----------- | ------------------------------- | ------------------------------------------ |
| `get`       | `EnvGetRequest { key: String }` | `EnvGetResponse { value: Option<String> }` |
| `list_keys` | `()` (0 bytes)                  | `EnvListResponse { keys: Vec<String> }`    |

### 3.2 `kv` (`SERVICE_KV = "kv"`)

Isolated per-store key-value storage (subject to per-plugin `allowed_kv_stores` capability). Values, `list_keys*`, and `get_many` responses are bounded by `max_payload_bytes` (default `1 MiB`); TTLs are capped at 100 years (`3_153_600_000_000` ms); batch operations are bounded by `max_batch_items` (default `1_024` items).

| Method             | Request Struct                                                                                                               | Response Struct                                                             |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `get`              | `KvGetRequest { store: String, key: String }`                                                                                | `KvGetResponse { value: Option<Vec<u8>> }`                                  |
| `set`              | `KvSetRequest { store: String, key: String, value: Vec<u8> }`                                                                | `()` (0 bytes)                                                              |
| `set_with_ttl`     | `KvSetWithTtlRequest { store: String, key: String, value: Vec<u8>, ttl_ms: u64 }`                                            | `()` (0 bytes)                                                              |
| `delete`           | `KvDeleteRequest { store: String, key: String }`                                                                             | `KvDeleteResponse { deleted: bool }`                                        |
| `exists`           | `KvExistsRequest { store: String, key: String }`                                                                             | `KvExistsResponse { exists: bool }`                                         |
| `list_keys`        | `KvListKeysRequest { store: String }`                                                                                        | `KvListKeysResponse { keys: Vec<String> }`                                  |
| `list_keys_prefix` | `KvListKeysPrefixRequest { store: String, prefix: String }`                                                                  | `KvListKeysResponse { keys: Vec<String> }`                                  |
| `list_keys_page`   | `KvListKeysPageRequest { store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32> }`                | `KvListKeysPageResponse { keys: Vec<String>, next_cursor: Option<String> }` |
| `increment`        | `KvIncrementRequest { store: String, key: String, delta: i64, ttl_ms: Option<u64> }`                                         | `KvIncrementResponse { value: i64 }`                                        |
| `get_versioned`    | `KvGetVersionedRequest { store: String, key: String }`                                                                       | `KvGetVersionedResponse { entry: Option<KvVersionedValue> }`                |
| `compare_and_swap` | `KvCompareAndSwapRequest { store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64> }` | `KvCompareAndSwapResponse { result: KvCasResult }`                          |
| `get_many`         | `KvGetManyRequest { store: String, keys: Vec<String> }`                                                                      | `KvGetManyResponse { values: Vec<Option<Vec<u8>>> }`                        |
| `set_many`         | `KvSetManyRequest { store: String, entries: Vec<KvSetEntry> }`                                                               | `()` (0 bytes)                                                              |
| `delete_many`      | `KvDeleteManyRequest { store: String, keys: Vec<String> }`                                                                   | `KvDeleteManyResponse { deleted: u32 }`                                     |

Supporting types:

- `KvVersionedValue`: `{ value: Vec<u8>, version: u64 }`
- `KvCasResult` (enum):
  - `0 = Swapped { version: u64 }`
  - `1 = Conflict { current_version: Option<u64> }`
- `KvSetEntry`: `{ key: String, value: Vec<u8>, ttl_ms: Option<u64> }`

### 3.3 `http` (`SERVICE_HTTP = "http"`)

Outbound HTTP client with SSRF protection, redirect validation, and bounded streaming for bodies exceeding `max_payload_bytes` (default `1 MiB`). Subject to `allowed_outbound_hosts`, `max_outbound_http_timeout_ms` (default `60_000` ms), and `max_open_http_streams` (default `16`).

| Method                | Request Struct                                                                                                                  | Response Struct                                                                           |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `request`             | `HttpRequest { method: String, url: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64> }`           | `HttpResponse { status: u16, headers: Vec<(String, String)>, body: Vec<u8> }`             |
| `stream_open`         | `HttpStreamOpenRequest { method: String, url: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64> }` | `HttpStreamOpenResponse { stream_id: u64, status: u16, headers: Vec<(String, String)> }`  |
| `stream_read`         | `HttpStreamReadRequest { stream_id: u64, max_bytes: Option<u32> }`                                                              | `HttpStreamReadOutcome` (`Chunk(HttpStreamReadResponse)` \| `Closed { message: String }`) |
| `stream_close`        | `HttpStreamCloseRequest { stream_id: u64 }`                                                                                     | `HttpStreamCloseResponse { closed: bool }`                                                |
| `stream_request_open` | `HttpStreamRequestOpenRequest { method: String, url: String, headers: Vec<(String, String)>, timeout_ms: Option<u64> }`         | `HttpStreamRequestOpenResponse { stream_id: u64 }`                                        |
| `stream_write`        | `HttpStreamWriteRequest { stream_id: u64, chunk: Vec<u8> }`                                                                     | `HttpStreamWriteResponse { written: u32 }`                                                |
| `stream_finish`       | `HttpStreamFinishRequest { stream_id: u64 }`                                                                                    | `HttpStreamOpenResponse { stream_id: u64, status: u16, headers: Vec<(String, String)> }`  |

Supporting types:

- `HttpStreamReadResponse`: `{ chunk: Vec<u8>, eof: bool }`
- `HttpStreamReadOutcome` (enum):
  - `0 = Chunk(HttpStreamReadResponse)`
  - `1 = Closed { message: String }`

### 3.4 `fs` (`SERVICE_FS = "fs"`)

Path-confined virtual filesystem (subject to per-plugin `fs_root` capability; single-call file reads and writes are bounded by `max_payload_bytes`, while `read_file_range` and `write_stream_*` support bounded chunked transfers above `max_payload_bytes`).

| Method                | Request Struct                                                    | Response Struct                                                                                                                                                                               |
| --------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `read_file`           | `ReadFileRequest { path: String }`                                | `ReadFileResponse { data: Vec<u8> }`                                                                                                                                                          |
| `read_file_range`     | `ReadFileRangeRequest { path: String, offset: u64, length: u32 }` | `ReadFileRangeResponse { data: Vec<u8>, eof: bool }`                                                                                                                                          |
| `write_file`          | `WriteFileRequest { path: String, data: Vec<u8> }`                | `()` (0 bytes)                                                                                                                                                                                |
| `write_stream_open`   | `WriteStreamOpenRequest { path: String }`                         | `WriteStreamOpenResponse { stream_id: u64 }`                                                                                                                                                  |
| `write_stream_chunk`  | `WriteStreamChunkRequest { stream_id: u64, chunk: Vec<u8> }`      | `WriteStreamChunkResponse { written: u32 }`                                                                                                                                                   |
| `write_stream_finish` | `WriteStreamFinishRequest { stream_id: u64 }`                     | `()` (0 bytes)                                                                                                                                                                                |
| `write_stream_abort`  | `WriteStreamAbortRequest { stream_id: u64 }`                      | `WriteStreamAbortResponse { aborted: bool }`                                                                                                                                                  |
| `stat`                | `StatRequest { path: String }`                                    | `Stats { entry_type: EntryType, size: u64, mtime_ms: i64, atime_ms: Option<i64>, birthtime_ms: Option<i64>, mode: Option<u32>, ino: Option<u64>, dev: Option<u64>, version: Option<String> }` |
| `read_dir`            | `ReadDirRequest { path: String }`                                 | `ReadDirResponse { entries: Vec<DirEntry> }`                                                                                                                                                  |
| `mkdir`               | `MkdirRequest { path: String, recursive: bool }`                  | `()` (0 bytes)                                                                                                                                                                                |
| `remove`              | `RemoveRequest { path: String, recursive: bool, force: bool }`    | `()` (0 bytes)                                                                                                                                                                                |
| `rename`              | `RenameRequest { from: String, to: String }`                      | `()` (0 bytes)                                                                                                                                                                                |

Supporting types and watch events (`guest.on-event`):

- `EntryType` (enum): `0 = File`, `1 = Directory`, `2 = Symlink`, `3 = Other`
- `DirEntry`: `{ name: String, entry_type: EntryType }`
- `WatchEventKind` (enum): `0 = Create`, `1 = Modify`, `2 = Remove`, `3 = Any`, `4 = CreateDir`, `5 = RemoveDir`
- `WatchEvent`: `{ path: String, kind: WatchEventKind }`

### 3.5 `logger` (`SERVICE_LOGGER = "logger"`)

Structured host logging bridge.

| Method | Request Struct                                                                                 | Response Struct |
| ------ | ---------------------------------------------------------------------------------------------- | --------------- |
| `log`  | `LogEntry { level: LogLevel, target: String, message: String, fields: Vec<(String, String)> }` | `()` (0 bytes)  |

Supporting enum:

- `LogLevel` (enum): `0 = Error`, `1 = Warn`, `2 = Info`, `3 = Debug`, `4 = Trace`

### 3.6 `variables` (`SERVICE_VARIABLES = "variables"`)

Per-plugin runtime variables (subject to per-plugin `allowed_variables` capability).

| Method      | Request Struct                       | Response Struct                                  |
| ----------- | ------------------------------------ | ------------------------------------------------ |
| `get`       | `VariableGetRequest { key: String }` | `VariableGetResponse { value: Option<String> }`  |
| `list_keys` | `()` (0 bytes)                       | `VariableListKeysResponse { keys: Vec<String> }` |

### 3.7 `timer` (`SERVICE_TIMER = "timer"`)

Fiber-scoped timeouts, intervals, cron schedules, and plugin-scoped named timers. Firing timers deliver `payload` via `guest.on-event(event_name, payload)`. Subject to `allowed_events`, `max_active_timers` (default `64`), `min_timer_interval_ms` (default `10` ms), max delay of 100 years (`3_153_600_000_000` ms), and `utc_offset_secs` in `-43200..=50400`.

| Method           | Request Struct                                                                                                                   | Response Struct                                           |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `schedule`       | `ScheduleTimerRequest { delay_ms: u64, event_name: String, payload: Vec<u8>, repeat: bool }`                                     | `ScheduleTimerResponse { timer_id: u64 }`                 |
| `cancel`         | `CancelTimerRequest { timer_id: u64 }`                                                                                           | `CancelTimerResponse { cancelled: bool }`                 |
| `pause`          | `TimerIdRequest { timer_id: u64 }`                                                                                               | `PauseTimerResponse { paused: bool }`                     |
| `resume`         | `TimerIdRequest { timer_id: u64 }`                                                                                               | `ResumeTimerResponse { resumed: bool }`                   |
| `trigger`        | `TimerIdRequest { timer_id: u64 }`                                                                                               | `TriggerTimerResponse { triggered: bool }`                |
| `get`            | `TimerIdRequest { timer_id: u64 }`                                                                                               | `GetTimerResponse { info: Option<TimerInfo> }`            |
| `list`           | `()` (0 bytes)                                                                                                                   | `ListTimersResponse { timers: Vec<TimerInfo> }`           |
| `active_count`   | `()` (0 bytes)                                                                                                                   | `ActiveTimerCountResponse { count: u64 }`                 |
| `next_runs`      | `NextRunsRequest { timer_id: u64, count: u32 }`                                                                                  | `NextRunsResponse { timestamps_utc_ms: Vec<i64> }`        |
| `schedule_cron`  | `ScheduleCronRequest { expression: String, utc_offset_secs: i32, event_name: String, payload: Vec<u8> }`                         | `ScheduleTimerResponse { timer_id: u64 }`                 |
| `schedule_named` | `ScheduleNamedTimerRequest { name: String, kind: NamedTimerKind, policy: ConflictPolicy, event_name: String, payload: Vec<u8> }` | `ScheduleTimerResponse { timer_id: u64 }`                 |
| `cancel_named`   | `NamedTimerRequest { name: String }`                                                                                             | `CancelTimerResponse { cancelled: bool }`                 |
| `pause_named`    | `NamedTimerRequest { name: String }`                                                                                             | `PauseNamedTimerResponse { paused: bool }`                |
| `resume_named`   | `NamedTimerRequest { name: String }`                                                                                             | `ResumeNamedTimerResponse { resumed: bool }`              |
| `trigger_named`  | `NamedTimerRequest { name: String }`                                                                                             | `TriggerTimerResponse { triggered: bool }`                |
| `get_named`      | `NamedTimerRequest { name: String }`                                                                                             | `GetNamedTimerResponse { info: Option<NamedTimerInfo> }`  |
| `list_named`     | `()` (0 bytes)                                                                                                                   | `ListNamedTimersResponse { timers: Vec<NamedTimerInfo> }` |

Supporting enums and structs:

- `ConflictPolicy` (enum): `0 = Reject`, `1 = Replace`
- `WireTimerKind` (enum): `0 = After`, `1 = Every`, `2 = Cron`
- `NamedTimerKind` (enum):
  - `0 = Timeout { delay_ms: u64 }`
  - `1 = Interval { delay_ms: u64 }`
  - `2 = Cron { expression: String, utc_offset_secs: i32 }`
- `NamedTimerInfo`: `{ name: String, timer_id: u64, kind: NamedTimerKind, next_run_utc_ms: Option<i64>, paused: bool, last_run_utc_ms: Option<i64>, run_count: u64, skipped_count: u64, running: bool }`
- `TimerInfo`: `{ timer_id: u64, name: Option<String>, kind: WireTimerKind, active: bool, paused: bool, running: bool, next_run_utc_ms: Option<i64>, previous_run_utc_ms: Option<i64>, runs: u64 }`

### 3.8 `server` (`SERVICE_SERVER = "server"`)

HTTP server route registration and inbound request-body streaming (subject to `max_routes_per_plugin`, default `64`, `max_open_http_streams`, default `16`, `max_inbound_stream_bytes`, default `64 MiB`, and `max_payload_bytes`).

| Method                             | Request Struct                                                              | Response Struct                                             |
| ---------------------------------- | --------------------------------------------------------------------------- | ----------------------------------------------------------- |
| `register_route`                   | `RegisterRouteRequest { method: String, path: String, event_name: String }` | `RegisterRouteResponse { route_id: u64 }`                   |
| `register_streaming_route`         | `RegisterRouteRequest { method: String, path: String, event_name: String }` | `RegisterRouteResponse { route_id: u64 }`                   |
| `register_inbound_streaming_route` | `RegisterRouteRequest { method: String, path: String, event_name: String }` | `RegisterRouteResponse { route_id: u64 }`                   |
| `register_duplex_streaming_route`  | `RegisterRouteRequest { method: String, path: String, event_name: String }` | `RegisterRouteResponse { route_id: u64 }`                   |
| `unregister_route`                 | `UnregisterRouteRequest { route_id: u64 }`                                  | `UnregisterRouteResponse { removed: bool }`                 |
| `request_body_read`                | `HttpRequestBodyReadRequest { stream_id: u64, max_bytes: Option<u32> }`     | `HttpRequestBodyReadResponse { chunk: Vec<u8>, eof: bool }` |
| `request_body_close`               | `HttpRequestBodyCloseRequest { stream_id: u64 }`                            | `HttpRequestBodyCloseResponse { closed: bool }`             |

Host-to-guest callbacks (`guest.on-call("server", method, payload)`):

- **Buffered route (`method = event_name`)**:
  - Request: `HttpRequestEnvelope { method: String, url: String, path: String, query: Vec<(String, String)>, headers: Vec<(String, String)>, params: BTreeMap<String, String>, body: Vec<u8> }`
  - Response: `HttpResponseEnvelope { status: u16, status_text: String, headers: Vec<(String, String)>, body: Vec<u8> }`
- **Outbound streaming route (`method = event_name`)**:
  - Request: `HttpRequestEnvelope`
  - Response: `HttpStreamRouteResponse { status: u16, status_text: String, headers: Vec<(String, String)>, stream_id: u64, initial_chunk: Vec<u8>, eof: bool }`
- **Inbound streaming route (`method = event_name`)**:
  - Request: `HttpStreamingRequestEnvelope { method: String, url: String, path: String, query: Vec<(String, String)>, headers: Vec<(String, String)>, params: BTreeMap<String, String>, body_stream_id: u64 }` (guest pulls body chunks via `host.call("server", "request_body_read", ...)` and closes early via `host.call("server", "request_body_close", ...)`)
  - Response: `HttpResponseEnvelope`
- **Duplex streaming route (`method = event_name`)**:
  - Request: `HttpStreamingRequestEnvelope`
  - Response: `HttpStreamRouteResponse`
- **Streaming chunk pull (`method = "stream_chunk"`)**:
  - Request: `HttpStreamChunkRequest { stream_id: u64, max_bytes: Option<u32> }`
  - Response: `HttpStreamChunkResponse { chunk: Vec<u8>, eof: bool }`
- **Streaming disconnect notice (`method = "stream_close"`)**:
  - Request: `HttpStreamRouteCloseRequest { stream_id: u64 }`
  - Response: `HttpStreamRouteCloseResponse { closed: bool }`

### 3.9 `ssr` (`SERVICE_SSR = "ssr"`)

Server-side rendering head hooks, layout slot providers, fragment rendering, and host template rendering (subject to `max_head_hooks_per_plugin`, default `64`, and `max_payload_bytes`). All guest slot output is HTML-escaped on the host.

| Method                       | Request Struct                                                                                 | Response Struct                                                         |
| ---------------------------- | ---------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `register_head_hook`         | `RegisterHeadHookRequest { event_name: String, priority: i32 }`                                | `RegisterHeadHookResponse { hook_id: u64 }`                             |
| `unregister_head_hook`       | `UnregisterHeadHookRequest { hook_id: u64 }`                                                   | `UnregisterHeadHookResponse { removed: bool }`                          |
| `register_slot_provider`     | `RegisterSlotProviderRequest { slot_name: String, source: SlotProviderSource, priority: i32 }` | `RegisterSlotProviderResponse { slot_id: u64 }`                         |
| `unregister_slot_provider`   | `UnregisterSlotProviderRequest { slot_id: u64 }`                                               | `UnregisterSlotProviderResponse { removed: bool }`                      |
| `register_template_helper`   | `RegisterTemplateHelperRequest { helper_name: String, event_name: String }`                    | `RegisterTemplateHelperResponse { helper_id: u64 }`                     |
| `unregister_template_helper` | `UnregisterTemplateHelperRequest { helper_id: u64 }`                                           | `UnregisterTemplateHelperResponse { removed: bool }`                    |
| `render_fragment`            | `RenderFragmentRequest { fragment: String, path: String, props: Vec<u8> }`                     | `RenderFragmentResponse { head: Vec<HeadElement>, body: FragmentBody }` |
| `render_template`            | `RenderTemplateRequest { template_id: String, props: Vec<u8> }`                                | `RenderTemplateResponse { html: String, nonce: Option<String> }`        |

Supporting enums and structs:

- `HeadElement` (enum):
  - `0 = Meta { name: String, content: String }`
  - `1 = Link { rel: String, href: String }`
  - `2 = Style(String)`
  - `3 = PropertyMeta { property: String, content: String }`
  - `4 = Charset(String)`
  - `5 = HttpEquiv { http_equiv: String, content: String }`
  - `6 = Preload { href: String, as_type: String, crossorigin: Option<String> }`
  - `7 = StyleBlock { css: String, precedence: Option<String>, key: Option<String> }`
  - `8 = Stylesheet { href: String, precedence: Option<String> }`
- `HtmlNode` (enum):
  - `0 = Text(String)`
  - `1 = Element { tag: String, attrs: Vec<(String, String)>, children: Vec<HtmlNode> }`
- `FragmentBody` (enum): `0 = Text(String)`, `1 = Nodes(Vec<HtmlNode>)`, `2 = Error(String)`
- `SlotProviderSource` (enum): `0 = Text(String)`, `1 = Event(String)`, `2 = FragmentEvent(String)`
- `TemplateValue` (enum, for `render_template` `props` decoded as `BTreeMap<String, TemplateValue>`):
  - `0 = Null`, `1 = Bool(bool)`, `2 = Int(i64)`, `3 = Float(f64)`, `4 = String(String)`, `5 = List(Vec<TemplateValue>)`, `6 = Map(BTreeMap<String, TemplateValue>)`
- `FragmentRequest`: `{ slot_id: u64, plugin: String, fragment: String, path: String, props: Vec<u8> }`
- `FragmentResponse`: `{ slot_id: u64, head: Vec<HeadElement>, body: FragmentBody }`

Host-to-guest callbacks (`guest.on-call("ssr", method, payload)`):

- **Head hook (`method = event_name`)**: `(path: String, title: String)` -> `Vec<HeadElement>`
- **Dynamic slot provider (`SlotProviderSource::Event(event_name)`)**: `(slot_name: String, props: Vec<u8>)` -> `String` (or `FragmentBody`)
- **Fragment slot provider (`SlotProviderSource::FragmentEvent(event_name)`)**: `(slot_name: String, props: Vec<u8>)` -> `FragmentBody`
- **Template helper (`method = event_name`)**: `Vec<TemplateValue>` -> `TemplateValue` (postcard-encoded arguments and return value, bounded by `max_payload_bytes`)

## 4. Concrete Byte-Level Example

Encoding `EnvGetRequest { key: "APP_ENV" }` for `host.call("env", "get", payload)`:

```text
0x07                                 # varint(7) — byte length of "APP_ENV"
0x41 0x50 0x50 0x5F 0x45 0x4E 0x56   # UTF-8 bytes of "APP_ENV"
```

Decoding `EnvGetResponse { value: Some("prod") }`:

```text
0x01                                 # Option::Some discriminant
0x04                                 # varint(4) — byte length of "prod"
0x70 0x72 0x6F 0x64                  # UTF-8 bytes of "prod"
```

Decoding `EnvGetResponse { value: None }`:

```text
0x00                                 # Option::None discriminant
```
