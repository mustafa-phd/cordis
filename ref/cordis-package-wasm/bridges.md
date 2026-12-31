# `cordis-package-wasm` — Built-in Host Service Bridges

Detailed line-by-line reference for `crates/cordis-package-wasm/src/bridges/` (13 files), which adapt host Cordis services (`logger`, `env`, `variables`, `kv`, `timer`, `fs`, `http`, `server`, `ssr`/`template`) to `postcard` RPCs over `cordis:plugin/host@1.0.0.call`.

---

## 1. `src/bridges/mod.rs` (87 lines)

- `rpc_dispatch!` macro (lines 2–27): dispatches method names, decodes request payloads with `decode_rpc_bounded`, and optionally encodes return values with `encode_rpc_bounded` (`->` encodes result; `=>` returns `Result<Vec<u8>, String>` directly).
- Submodules & feature gates (lines 28–66):
  - Always enabled: `core_services`, `fs`, `kv`, `table`.
  - `bridge-http` / `bridge-server`: `net` (fallback stub `ServerRouteRegistry` when `bridge-server` is disabled, lines 47–55).
  - `bridge-ssr`: `ssr`.
  - `bridge-timer`: `timer`.
- Codec helpers (lines 67–86):
  - `encode_rpc_bounded`, `decode_rpc_bounded`, `decode_rpc_borrowed`.
  - `check_canonical_str_frame(raw_len, parts)` (lines 80–86): rejects non-canonical overlong varints on borrowed string-only RPC requests by comparing `raw_len` against `sum(postcard_varint_len(s.len()) + s.len())`.

---

## 2. `src/bridges/table.rs` (446 lines)

Shared ownership, quota, fiber-cleanup, deadline-reaping, and task-abort primitives used across `fs`, `http`, `server`, `ssr`, and `timer`.

- `BridgeLock` trait (lines 8–23): abstracts `Mutex<S>` and `RwLock<S>` write-locking (`with_write`).
- `OwnerCounts` (lines 24–42): tracks per-`Option<u64>` plugin handle counts.
- `OwnedBridgeEntry<T>` & `OwnedBridgeTable<T>` (lines 48–146): maps `u64` IDs to owner-tagged entries with optional `cordis_core::Disposable` cleanup hooks; provides `get_owned` (lines 134–145, enforces `caller.is_host() || entry.owner == caller.owner_id()`), `into_value_and_detach`, `into_value_without_detach`, `reserve`/`release_reservation`/`insert_reserved`.
- `register_bridge_cleanup` (lines 160–200): registers a `ctx.effect` cleanup on the calling plugin's `Context` fiber so all handles/routes/timers/streams are automatically torn down when the plugin unloads; rolls back the table entry if `ctx.effect` fails.
- `remove_owned_entry` (lines 201–213): checks ownership, removes the entry, detaches its fiber disposer, and invokes `cleanup`.
- `DeadlineBridgeTable<T>` (lines 214–305): pairs `OwnedBridgeTable<T>` with a min-heap `BinaryHeap<Reverse<(Instant, u64)>>` and `tokio::sync::Notify` for lazy-compacted expiration reaping (`reap_expired`, `maybe_compact_deadlines`, `peek_live_deadline`, `push_deadline`).
- `BridgeQuotaReservation` (lines 308–416): RAII quota guard that reaps expired entries if at quota, reserves a slot before async I/O, releases on `Drop` if uncommitted, and on `commit_with_deadline` (lines 346–408) lazily spawns a single weak-referenced background reaper task per table that exits when empty.
- `TaskAbortGuard<F>` (lines 417–445): aborts a spawned `JoinHandle` and runs `on_drop` if the caller future is cancelled before `disarm()`.

---

## 3. `src/bridges/core_services.rs` (76 lines)

- `logger_rpc_service_with_sink` (lines 11–26): `SERVICE_LOGGER`, method `"log"`, decodes `LogEntry` and forwards to host sink.
- `env_rpc_service_with_keys` (lines 27–56): `SERVICE_ENV`, methods `"get"` (borrowed + `check_canonical_str_frame` + `caller.check_env_key` + host `allow` check) and `"list_keys"` (filters pre-sorted host allowlist by `caller.is_env_key_allowed`).
- `variables_rpc_service` (lines 57–75): `SERVICE_VARIABLES`, methods `"get"` (borrowed + `check_canonical_str_frame` + `caller.check_variable` + `VariablesStore::get`) and `"list_keys"`.

---

## 4. `src/bridges/kv.rs` (118 lines)

Re-exports `KvStore`, `PostcardWalBackend`, `KvBackend`, and quota defaults (lines 1–4).

- `dispatch_kv_write` (lines 18–24): returns `WasmRpcOutput::Ready` inline for in-memory stores, or `WasmRpcOutput::Future` offloaded via `kv.run_blocking_write` when a persistence backend is attached.
- `kv_rpc_service(store: KvStore)` (lines 48–117): uses `WasmRpcService::new_dynamic_with_context` for zero-async-overhead reads (`get`, `exists`, `get_versioned`, `list_keys`, `list_keys_prefix`, `list_keys_page`, `get_many`) with borrowed zero-copy request/response encoding (`BorrowedOptBytes`, `BorrowedBytes`, `BorrowedOptBytesSlice`), and `kv_write_arm!` for writes (`set`, `set_with_ttl`, `delete`, `increment`, `compare_and_swap`, `set_many`, `delete_many`).

---

## 5. `src/bridges/timer.rs` (561 lines)

Adapts `cordis_timer::TimerService` (`after_in`, `every_in`, `cron_in`) to plugin RPCs with per-plugin quotas, minimum interval throttling, reapply deduplication, named timer conflict policies, and event-hop propagation.

- **Constants**: `ANON_CRON_PREFIX = "__anon_cron_"` (line 21), `MAX_NEXT_RUNS_COUNT = 256` (line 22), `CRON_MIN_INTERVAL_SAMPLES = 64` (line 23), `MAX_NAMED_TIMER_NAME_BYTES = 256` (line 355), `PHASE_REGISTERING`/`PHASE_REGISTERED`/`PHASE_DROPPED_EARLY`/`PHASE_SUPPRESSED` (lines 351–354).
- **Safety & Validation**:
  - `validate_delay_ms` (lines 50–59): enforces `caller.min_timer_interval_ms()` and `MAX_DURATION_MS`.
  - `parse_and_validate_cron` (lines 168–187): parses `CronSchedule::parse_with_offset` and samples up to 64 consecutive fire intervals to ensure none are below `min_ms`.
  - `OneshotPauseGate` (lines 85–89) & `TimerControl` (lines 90–96, 188–224): allows pausing/resuming/triggering named one-shot `Timeout` timers without leaking their handle past deadline.
  - `TimeoutCleanupGuard` (lines 128–132, 356–365): atomic 4-phase state machine preventing race conditions if a short one-shot timer fires before `commit_timer_handle` finishes inserting it.
  - `TimerEntry::trigger_checked` (lines 266–279): enforces `next_event_hops` and `min_timer_interval_ms` throttling on manual `trigger`/`trigger_named`.
- **Reapply Deduplication**: `AnonTimerDedupKey` (lines 104–110) and `TimerBridgeState::named` return the existing `timer_id` when `caller.is_reapply()` is true (lines 392–397, 495).
- **`timer_rpc_service`** (lines 419–560): dispatches 14 methods: `schedule`, `cancel`, `pause`, `resume`, `trigger`, `get`, `list`, `active_count`, `next_runs`, `schedule_cron`, `schedule_named`, `cancel_named`, `pause_named`, `resume_named`, `trigger_named`, `get_named`, `list_named`. All timers emit `WasmEvent` envelopes onto `root_ctx` and auto-dispose via `register_timer_cleanup`.

---

## 6. `src/bridges/fs/` (`mod.rs`: 578 lines, `write_stream.rs`: 279 lines)

### 6.1 `mod.rs` — Sandboxed `WasmFsScope` & FS RPC Service

- **Constants** (lines 23–29): `MAX_CACHED_SUB_SCOPES = 1_024`, `DEFAULT_MAX_READ_DIR_ENTRIES = 10_000`, `DEFAULT_MAX_OPEN_FS_WRITE_STREAMS = 16`, `FS_WRITE_CHANNEL_CAPACITY = 4`, `MAX_FS_WRITE_STREAM_MULTIPLIER = 64`, `DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS = 30_000`, `MAX_EXPIRED_FS_TOMBSTONES = 256`.
- **Range & Stream Helpers** (lines 31–108): `max_range_data_bytes` (accounts for postcard varint + `eof` bool framing), `validate_read_range`, `collect_bounded_stream`, `collect_range_stream` (reads `effective_len + 1` bytes via `.slice(Some(start), probe_end)` to determine exact `eof`), `push_dir_entry_bounded`.
- **`WasmFsScope`** (lines 188–437):
  - Confines a `cordis_fs::Fs` using `FsIntercept::allow(root_url, FsPermissionSet::ALL)` plus optional `parent_boundary`.
  - Lazily caches canonicalized root URL in `OnceCell<Url>` (`canonical_root_url`, lines 270–292), rejecting symlink roots.
  - `resolve_sandboxed` (lines 241–248), `resolve_canonical` / `resolve_canonical_with_stat` (lines 293–307): verifies lexical containment, `lstat` non-symlink, and `realpath` containment.
  - `resolve_parent_canonical_checked` (lines 308–336): used by `remove`/`rename` to forbid operating on sandbox root and validate canonical parent.
  - `resolve_canonical_for_write` (lines 350–410): walks upward to the nearest existing ancestor, verifies non-symlink and `realpath` within bounds, then re-appends non-existent tail segments.
  - `sub_scope_async` (lines 411–436): derives a per-plugin sub-scope for `caller.fs_root()` confined within the base workspace root.
- **`fs_rpc_service` / `fs_rpc_service_with_max_dir_entries`** (lines 439–577): caches canonicalized per-plugin sub-scopes (up to `MAX_CACHED_SUB_SCOPES`), enforces `fs_root` capability for non-host callers, and dispatches 11 methods: `read_file`, `read_file_range`, `write_file` (atomic), `write_stream_open`, `write_stream_chunk`, `write_stream_finish`, `write_stream_abort`, `stat`, `read_dir`, `mkdir`, `remove`, `rename`.

### 6.2 `write_stream.rs` — Streaming Atomic File Writes

- `FsWriteStreamRegistry` (lines 35–64): `DeadlineBridgeTable<Arc<FsWriteStreamHandle>>` plus bounded FIFO tombstone map (`expired_errors`, cap 256) so subsequent chunk/finish calls report `"timed out"` instead of `"not found"`.
- `handle_write_stream_open` (lines 132–203): acquires `BridgeQuotaReservation` (capped by `min(caller.max_open_http_streams(), 16)`), creates an `mpsc::channel(4)` fed into `futures_util::stream::unfold` with deadline timeout and abort-on-drop detection, spawns atomic `fs.write_file_with(..., WriteSource::Stream(byte_stream), WriteOptions { atomic: true })`, and registers fiber cleanup.
- `handle_write_stream_chunk` (lines 205–251): enforces per-chunk `max_bytes` and cumulative `max_bytes * 64` via `send_bounded_mpsc_chunk`.
- `handle_write_stream_finish` / `handle_write_stream_abort` (lines 253–278): closes channel, awaits writer task under `TaskAbortGuard` and `deadline`.

---

## 7. `src/bridges/net/` (`mod.rs`: 81 lines, `http.rs`: 344 lines, `server/mod.rs`: 624 lines, `server/routing.rs`: 340 lines)

### 7.1 `net/mod.rs` (81 lines)

Shared streaming read helper for both outbound HTTP downloads (`net/http.rs`) and inbound HTTP server request bodies (`net/server/mod.rs`):

- `compute_stream_chunk_limit` (lines 4–7): reserves `STREAM_CHUNK_ENVELOPE_OVERHEAD = 16` bytes for postcard framing.
- `read_bounded_stream_chunk` (lines 31–76): drains leftover `pending` buffer or awaits next non-empty chunk from `Stream` under `deadline`, advancing `ByteCapTracker` and encoding via `encode_chunk`.

### 7.2 `net/http.rs` (344 lines)

- **Constants** (lines 26–30): `UPLOAD_CHANNEL_CAPACITY = 4`, `DEFAULT_MAX_UPLOAD_BYTES = 64 MiB`, `DEFAULT_MAX_DOWNLOAD_BYTES = 64 MiB`, `MAX_UPLOAD_PAYLOAD_MULTIPLIER = 64`, `MAX_DOWNLOAD_PAYLOAD_MULTIPLIER = 64`.
- `HttpStreamHandle` & `HttpStreamRegistry` (lines 31–127): manages `StreamState::{Download, Upload, Closed}` and `CancelHandle::{Download(ResponseBody), Upload(AbortHandle)}` inside a `DeadlineBridgeTable` with `BridgeQuotaReservation` and fiber cleanup.
- `http_client_rpc_service_with_policy` / `_with_upload_limit` / `_with_limits` (lines 151–156, 176–343): dispatches 7 methods on `SERVICE_HTTP`:
  - `request`: buffered request/response with SSRF/redirect validation (`build_validated_request_config`), quota reservation, `Content-Length` check, and timeout.
  - `stream_open`, `stream_read` (returns `BorrowedHttpStreamReadOutcome::Chunk | Closed`), `stream_close`: streaming download up to `min(max_payload * 64, max_download_bytes_cap)`.
  - `stream_request_open`, `stream_write` (backed by `SharedChunkQueue`), `stream_finish` (transitions the same `stream_id` from `Upload` to `Download` state once response headers arrive, lines 299–339).

### 7.3 `net/server/mod.rs` (624 lines) & `net/server/routing.rs` (340 lines)

- **`routing.rs`**:
  - `validate_plugin_route_path` (lines 169–207): enforces `MAX_ROUTE_PATH_BYTES` (4096), `MAX_ROUTE_SEGMENTS` (128), rejects whitespace/control/`\`/`?`/`#`, percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`), `.`/`..`, and uses DP reachability (`route_can_shadow_reserved_prefix`, lines 103–156, supporting `:param`, `:param?`, `{param}`, `{param?}`, `*`, and inline dynamics via `inline_dynamic_matches_ascii_ci`) to block any route that could shadow `reserved_prefixes` (default `["/hmr"]`) or fall outside `allowed_prefixes`.
  - `WasmHttpBridge` (lines 208–242): wraps `cordis_server::Server` with optional `trust_forwarded_proto` and `mount_wasi_http_route`.
  - `handle_wasi_http_server_request` / `handle_wasi_http_server_request_inner` (lines 259–339, `wasi-http`): bridges `cordis_server::Request`/`Response` directly to `WasmPluginHandle::handle_wasi_http_request_streaming`, propagating 413 payload-too-large, mapping guest errors to `502 Bad Gateway`, validating response headers/trailers (`build_wasi_trailers`), and streaming trailers via `cordis_server::ResponseTrailers`.
- **`server/mod.rs`**:
  - `ServerRouteRegistry` (lines 114–503): tracks plugin routes (`OwnedBridgeTable<RouteRecord>`) with reapply deduplication (`RouteDedupKey`), global and per-plugin quotas, dynamic `attach_http_bridge` / `detach_http_bridge` / `detach_http_bridge_if` (auto-pruning stale/disposed plugin fibers), and inbound request body streams (`OwnedBridgeTable<Arc<InboundRequestStreamHandle>>`).
  - Supports 4 `RouteMode`s (lines 32–46): `Buffered`, `ResponseStreaming`, `InboundStreaming`, `DuplexStreaming`.
  - `mount_route` (lines 349–427): serializes `cordis_server::Request` via zero-copy `BorrowedHttpRequestEnvelope` (avoiding header Vec copies), manages `InboundRequestGuard` for inbound streams, and dispatches via `dispatch_route_envelope` (lines 282–306) and `build_streaming_body` (lines 195–252, pulling `stream_chunk` with `MAX_CONSECUTIVE_EMPTY_CHUNKS = 8` guard and best-effort `stream_close` on `Drop`).
  - `server_rpc_service` (lines 504–623): dispatches `register_route`, `register_streaming_route`, `register_inbound_streaming_route`, `register_duplex_streaming_route`, `unregister_route`, `request_body_read`, `request_body_close`.

---

## 8. `src/bridges/ssr/` (`mod.rs`: 553 lines, `rpc.rs`: 325 lines)

### 8.1 `ssr/mod.rs` (553 lines)

- **Constants** (lines 19–30, 161): `MAX_GLOBAL_HEAD_HOOKS = 512`, `MAX_GLOBAL_SLOT_PROVIDERS = 512`, `MAX_GLOBAL_TEMPLATE_HELPERS = 512`, `MAX_COLLECTED_HEAD_ELEMENTS = 256`, `MAX_COLLECTED_HEAD_BYTES = 256 KiB`, `MAX_RENDERED_SLOT_BYTES = 256 KiB`, `MAX_SLOT_HTML_DEPTH = 32`, `MAX_SLOT_HTML_NODES = 1024`, `MAX_HELPER_NAME_LEN = 128`, `HELPER_CALL_TIMEOUT = 5s`, `DEFAULT_HEAD_HOOK_CONCURRENCY = 16`.
- **Reentrancy & Blocking-Render Guards** (lines 32–84): `IN_SSR_RENDER` task-local prevents recursive SSR calls; `IN_TEMPLATE_HELPER` and `BLOCKING_RENDER_CTX` thread-locals + `BlockingRenderGuard` / `HelperReentryGuard` protect synchronous `cordis-template` host function callbacks.
- **HTML Validation & Escaping** (lines 86–142): iterative `validate_slot_nodes`, `render_validated_slot_nodes`, `escape_text_bounded`.
- **`SsrBridge`** (lines 238–552):
  - Maintains lock-free-read snapshots (`head_snapshot` lazily rebuilt when `head_dirty`, `slots_snapshot` updated per slot name) and atomic counts.
  - `collect_head_elements(path, title)` (lines 423–474): runs registered head hooks concurrently up to `head_hook_concurrency` via `futures_util::stream::iter(...).buffered(concurrency)`, filtering untrusted plugins through `cordis_ssr::is_safe_head_element` and capping total elements/bytes.
  - `render_slot_raw` / `try_render_slot` / `render_slot` (lines 501–551): resolves highest-priority provider (`Text`, `Event`, or `FragmentEvent`), returning `Result<Option<String>, SlotRenderError>` with strict XSS escaping for text and validated HTML rendering for `HtmlNode` trees.

### 8.2 `ssr/rpc.rs` (325 lines)

- `register_ssr_entry` (lines 50–74): generic helper shared by head hooks, slot providers, and template helpers for reapply dedup, global/per-plugin quota checks, ID allocation, and fiber cleanup registration.
- Template helper integration (`bridge-template`, lines 76–174): validates identifier syntax (`validate_helper_name`, `validate_helper_event_name`), checks `TEMPLATE_SERVICE_NAME` inject capability and namespace isolation (`require_template_helper_access`), and registers a postcard host function on `cordis_template::TemplateService` that bridges sync template evaluation back into async `handle.call_service_bytes` using `rt_handle.block_on` (catching panics if accidentally called from a Tokio async worker thread, lines 153–160).
- `ssr_rpc_service` (lines 186–324): dispatches 8 methods on `SERVICE_SSR`: `register_head_hook`, `unregister_head_hook`, `register_slot_provider`, `unregister_slot_provider`, `register_template_helper`, `unregister_template_helper`, `render_fragment`, `render_template` (with permit acquisition, `CancelOnDrop`, `BlockingRenderGuard`, `render_timeout`, and redacted error messages).
