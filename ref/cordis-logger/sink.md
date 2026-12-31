# `cordis-logger::sink` — Line-by-Line Reference Documentation

> Files covered:
> - `crates/cordis-logger/src/sink/mod.rs` (388 lines)
> - `crates/cordis-logger/src/sink/file.rs` (287 lines, `#[cfg(not(target_arch = "wasm32"))]`)
> - `crates/cordis-logger/src/sink/native.rs` (658 lines, `#[cfg(not(target_arch = "wasm32"))]`)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/sink/
├── mod.rs       # `Exporter` trait, `ExporterConfig`, `BackpressureMode`, `ConsoleStream`,
│                # `RotationPolicy`, `ErrorSlot`, `ConsoleExporter`, `WriterExporter`
├── native.rs    # `#[cfg(not(target_arch = "wasm32"))]` sharded `SharedQueue`, packed 64-bit
│                # token budget, `ConsoleBackend` (`Shared` STDIO_WORKER vs `Lazy`),
│                # background worker thread with adjacent-record write coalescing
└── file.rs      # `#[cfg(not(target_arch = "wasm32"))]` `FileExporter`, `FileExporterConfig`,
                 # `FileState` using `cordis-fs` symlink-safe open & atomic hard-link rotation
```

### Communication & Data Flow

- `service::dispatch` calls `Exporter::export(&self, msg: &Arc<Message>) -> Result<(), String>` for each registered exporter whose `ExporterConfig::effective_level` accepts the record.
- **`WriterExporter`** (all targets): encodes synchronously via `format::encode_record_into` (or TLS `with_encoded_record`) and writes under a `Mutex<Box<dyn Write + Send>>`.
- **`ConsoleExporter`**:
  - On `wasm32`: encodes and writes synchronously to `stdout`/`stderr`.
  - On native: enqueues into `native::SharedQueue` (either the process-wide `STDIO_WORKER` or a lazy per-exporter worker) with inline pre-encoding for records `<= 4 KiB` (`INLINE_ENCODE_THRESHOLD`), returning immediately without blocking on I/O (unless `BackpressureMode::Block`).
- **`FileExporter`** (native only):
  - Enqueues into a dedicated `native::SharedQueue` drained by a lazy background worker owning `FileState`.
  - Supports external logrotate via `reopen()` (signals worker to reopen the file path safely).
  - Errors discovered asynchronously on the worker thread are published into a lock-free `ErrorSlot`, surfaced on the next producer call or `flush()`/`shutdown()`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/sink/mod.rs` (Lines 1–388)

- **`Exporter` Trait** (lines 14–27):
  - `fn export(&self, msg: &Arc<Message>) -> Result<(), String>`
  - `fn config(&self) -> &ExporterConfig`
  - `fn flush(&self) -> Result<(), String>` (default `Ok(())`)
  - `fn shutdown(&self) -> Result<(), String>` (default delegates to `flush()`)
  - `fn dropped_count(&self) -> u64` (default `0`)
- **Configuration Types** (lines 29–155):
  - `BackpressureMode`: `Lossy` (drop newest when queue full, increment `dropped_count`) vs `Block` (wait on condvar until capacity frees or shutdown).
  - `ConsoleStream`: `Split` (`Error`/`Warn` -> stderr, `Info`/`Debug`/`Trace` -> stdout) vs `Stderr` (all records -> stderr).
  - `RotationPolicy` (8 variants): `Never`, `Hourly`, `Daily`, `Weekly`, `Size(u64)`, `SizeOrHourly(u64)`, `SizeOrDaily(u64)`, `SizeOrWeekly(u64)`. Includes `Display` and string parser (supporting suffixes like `KB`/`MB`/`GB`/`KiB`/`MiB`/`GiB`).
  - `ExporterConfig`: `id: String`, `level: Option<u8>`, `targets: HashMap<String, u8>`, `format: FormatOptions`.
    - `effective_level(&self, target: &str, global: u8) -> u8`: delegates to `level::lookup_prefix_with_default(&self.targets, target, self.level.unwrap_or(global))`.
- **`ErrorSlot`** (lines 157–235):
  - Lock-free error channel between async worker and synchronous producer threads.
  - `state: CachePadded<AtomicU64>`:
    - Upper 32 bits = monotonic epoch (`odd` = error active, `even` = clear).
    - Lower 8 bits = index `1..=6` into `STATIC_ERRS` (common I/O error strings avoiding heap allocation) or `0` for a dynamic message stored in `dynamic: Mutex<Option<String>>`.
  - Fast path (`check()`): single `AtomicU64::load(Acquire)` — zero locks when no error is active.
- **`ConsoleExporter`** (lines 237–325):
  - Wraps `ExporterConfig`, `ConsoleStream`, `BackpressureMode`, and (on native) `ConsoleBackend`.
  - `new`, `stderr`, `with_format`, `with_backpressure`, `with_queue_capacity`.
- **`WriterExporter`** (lines 327–388):
  - Generic sink wrapping `Mutex<WriterInner>` (`Box<dyn Write + Send>`, `EncodeScratch`, `ErrorSlot`).
  - Used for testing, in-memory capture, and custom `std::io::Write` streams.

### 2.2 `src/sink/native.rs` (Lines 1–658, `#[cfg(not(target_arch = "wasm32"))]`)

- **Constants**:
  - `QUEUE_SHARDS: usize = 16` — reduces producer-side mutex contention across threads.
  - `INLINE_ENCODE_THRESHOLD: usize = 4 * 1024` (4 KiB) — records whose formatted bytes fit in `<= 4 KiB` are encoded directly into a shard's contiguous byte arena on the producer thread (or queued as `Arc<Message>` when larger).
  - `WORKER_FLUSH_INTERVAL: Duration = Duration::from_millis(50)` — periodic flush cadence for buffered stdio/file writers.
  - Packed 64-bit token budget: `ITEM_SHIFT = 40`, `BYTE_MASK = (1 << 40) - 1` — packs `(items << 40) | bytes` into a single `AtomicU64` so both item-count and byte-size limits are checked atomically in one CAS.
- **Producer Sharding** (lines 24–36):
  - `PRODUCER_SHARD` TLS + `producer_shard_idx()` assigns each thread a sticky shard in `0..QUEUE_SHARDS`.
  - Per-shard local budget batching (`ShardBudget`) reserves chunks from the global packed `AtomicU64` and returns excess via `reclaim_to_global` when another shard hits the limit, eliminating global atomic ping-pong on the hot path.
- **`SharedQueue` & Worker Loop** (lines 38–540):
  - Producer calls `enqueue_inline` or `enqueue_msg`: checks shutdown flag, reserves `(1 item, byte_len)` from shard/global budget (respecting `BackpressureMode::Lossy` vs `Block`), appends to shard arena/vec, and wakes worker via `Condvar` only when transitioning from idle.
  - Worker drains all 16 shards into local scratch buffers, coalescing adjacent inline records into a single `write_all` syscall while respecting:
    1. Stream switches (`stdout` vs `stderr` in `ConsoleStream::Split`),
    2. Distinct `ErrorSlot` ownership (on shared `STDIO_WORKER`),
    3. File rotation `coalesce_budget` (so size-based rotation triggers accurately without overshooting a batch).
  - Explicit control commands: `Flush(oneshot)`, `Reopen(oneshot)`, `Shutdown(oneshot)` — wait until all previously enqueued items are drained and flushed.
- **`ConsoleBackend`** (lines 542–658):
  - `Shared`: shares a process-global `LazyLock<StdioWorker>` (`STDIO_WORKER`) so multiple `ConsoleExporter` instances do not spawn redundant background threads.
  - `Lazy`: spawns a dedicated worker thread only on the **first write**; dropping, shutting down, or calling `reopen()` before any write never spawns a thread.

### 2.3 `src/sink/file.rs` (Lines 1–287, `#[cfg(not(target_arch = "wasm32"))]`)

- **`FileExporterConfig`** (lines 14–68):
  - `path: PathBuf`, `rotation: RotationPolicy`, `max_files: Option<usize>`, `backpressure: BackpressureMode`, `queue_capacity: usize`, `queue_max_bytes: usize`, `config: ExporterConfig`.
- **`FileState` & Safe I/O** (lines 70–235):
  - Uses `cordis_fs::local::safe_open::{CapDir, create_dir_all_nofollow_temp, open_regular_file_in_dir}` to open parent directories and log files without following symlinks and rejecting FIFOs/device nodes (mitigating symlink-overwrite privilege escalation).
  - Tracks `current_size: u64`, `period_key: i64` (UTC hour/day/week bucket), and `archives: VecDeque<CachedArchive>` (cached sorted archive list to avoid rescanning the directory on every rotation).
  - **`rotate()`**:
    - Computes timestamped archive name (`<stem>.YYYYMMDD-HHMMSS[.N].<ext>`).
    - Uses atomic `hard_link` + `remove_file` (falling back to `rename` only on `ErrorKind::Unsupported`) with up to **64 collision retries** so concurrent rotators never clobber an existing archive.
    - Prunes oldest archives beyond `max_files` using `archives` cache; initial `scan_archives` is bounded to `16_384` directory entries to prevent DoS on huge directories.
  - **`reopen()`**: closes current handle and re-opens the configured path safely (for external `logrotate` / `SIGHUP`).
- **`FileExporter`** (lines 237–287):
  - Implements `Exporter` over `Lazy` worker backend owning `FileState`; exposes `reopen(&self) -> Result<(), String>`.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Duplicate TLS shard-index allocator (`src/sink/native.rs:24-36`)**
   - `PRODUCER_SHARD` / `producer_shard_idx()` duplicates `LOCAL_SHARD` / `local_shard_idx()` in `src/service/mod.rs:164-181`.
   - **Recommendation**: Share a single `pub(crate)` thread-index allocator across `service` and `sink::native`.

2. **Separate `HashMap<String, u8>` target map in `ExporterConfig` (`src/sink/mod.rs:125-155`)**
   - `ExporterConfig::effective_level` calls `level::lookup_prefix_with_default` over a raw `HashMap<String, u8>`, bypassing `PrefixMap`'s bitmask fast-reject optimization and duplicating prefix-matching code.
   - **Recommendation**: Store `PrefixMap` inside `ExporterConfig` (keeping the public setter/getter API unchanged).
