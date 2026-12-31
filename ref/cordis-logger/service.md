# `cordis-logger::service` — Line-by-Line Reference Documentation

> Files covered:
> - `crates/cordis-logger/src/service/mod.rs` (515 lines)
> - `crates/cordis-logger/src/service/logger.rs` (152 lines)
> - `crates/cordis-logger/src/service/dispatch.rs` (256 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/service/
├── mod.rs       # `LoggerService` (Service + CallableService), `LoggerIntercept`, `RingBuffer`,
│                # `ExporterStatus` (sharded failure tracking), `attach(&Context)` error hook,
│                # `logger_component` / `logger_component_with_buffer_capacity`
├── logger.rs    # `Logger` handle: `#[track_caller]` log/error/warn/info/debug/trace (+ `_fields`),
│                # `child`, `span`, `span_with_fields`, `emit_span_event`
└── dispatch.rs  # Lock-free `DispatchSnapshot`, packed `AtomicU64` fast gate (`compute_gate`),
                 # TLS `SeqBatch` (64-item sequence batching) & 1-slot `Arc<Message>` recycler
```

### Communication & Data Flow

- **Control Plane (`LoggerService`)**:
  - Registers as Cordis service `"std:logger"` (`cordis_core::Service` + `CallableService<Input = Option<String>, Output = Logger>`).
  - Mutating methods (`set_level`, `set_filter`, `add_exporter`, `remove_exporter`, `set_sampler`, `set_span_events`, `set_capture_source`) acquire a control-plane `Mutex<ControlState>`, rebuild an immutable `Arc<DispatchSnapshot>`, store it into `ArcSwap<DispatchSnapshot>`, and atomically publish the new packed gate value (`AtomicU64`).
- **Data Plane (`Logger` -> `dispatch.rs`)**:
  - Completely lock-free on the hot path:
    1. Reads `gate: AtomicU64` (1 atomic load) to reject disabled levels in nanoseconds before touching `ArcSwap`, TLS spans, or allocations.
    2. Loads `DispatchSnapshot` via `ArcSwap::load()`.
    3. Checks `LogLevelFilter` (target prefix match) and `LogSampler`.
    4. Allocates `sn` from TLS `SeqBatch` (fetching 64 sequence numbers at once via `AtomicU64::fetch_add(64)`).
    5. Recycles a 1-slot TLS `Arc<Message>` via `Arc::get_mut` when no exporter/buffer retained the previous message.
    6. Pushes to optional `RingBuffer` and dispatches to each matching `ExporterEntry`, recording per-exporter errors in sharded `ExporterStatus`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/service/mod.rs` (Lines 1–515)

- **Constants**:
  - `DEFAULT_BUFFER_CAPACITY: usize = 0` — ring buffer disabled by default to avoid memory overhead unless opted in.
  - `DEFAULT_BUFFER_MAX_BYTES: usize = 4 * 1024 * 1024` (4 MiB) — memory cap for retained ring-buffer messages.
  - `MAX_INITIAL_BUFFER_PREALLOC: usize = 1_000` — prevents huge initial `VecDeque::with_capacity` allocations when a large capacity is configured.
  - `OK_SHARDS: usize = 32` (non-wasm32) / `1` (wasm32) — shard count for `ExporterStatus` lock-free success counters.
- **`LoggerIntercept`** (lines 38–46):
  - Metadata struct for `cordis_core::Service::Metadata`: `{ level: Option<u8>, target: Option<String> }` allowing realm/fiber interceptors to override logger level or target.
- **`RingBuffer`** (lines 48–125):
  - Bounded `VecDeque<Arc<Message>>` with both item-count (`capacity`) and byte-size (`max_bytes`, tracked via `Message::estimated_bytes`) eviction.
  - Single-message larger than `max_bytes` is skipped rather than evicting everything and retaining an oversized entry.
- **`ExporterStatus`** (lines 127–195):
  - Tracks exporter failure state without central mutex contention on the happy path.
  - Uses `OK_SHARDS` cache-padded `AtomicU64` counters (`ok_shards`) keyed by `local_shard_idx()` + a cold `Mutex<FailureState>` for error messages and recovery logging.
  - Suppresses repeated identical exporter failure diagnostics to stderr/fallback while emitting a recovery notice once writes succeed again.
- **`LoggerService`** (lines 197–465):
  - Core state:
    - `gate: CachePadded<(AtomicU8, AtomicU64)>` — `(has_buffer_or_hooks_hint, packed_gate)`.
    - `snapshot: CachePadded<ArcSwap<DispatchSnapshot>>`.
    - `seq: CachePadded<AtomicU64>` — global monotonic sequence generator.
    - `err_epoch: CachePadded<AtomicU64>` — bumped when exporter/error state invalidates TLS sequence batches.
    - `control: Mutex<ControlState>` — serializes exporter/filter/sampler mutations.
    - `buffer: Mutex<RingBuffer>`.
  - `attach(&self, ctx: &Context)` (lines 290–355):
    - Subscribes to `ctx.on_error(...)`.
    - Filters events by `realm_id` to avoid cross-realm leakage.
    - Guards against infinite recursion via TLS `IN_ERROR_LOG: Cell<bool>` with a local `struct Guard` Drop resetter.
    - Formats fiber name by hyphenating segments and emits an `Error` log record.
  - `flush(&self)` / `shutdown(&self)`: flushes or shuts down all registered exporters and aggregates any errors.
  - `impl Service for LoggerService` (`NAME = "std:logger"`) and `impl CallableService for LoggerService` (creates a `Logger` with optional name).
- **Component Constructors** (lines 467–515):
  - `logger_component() -> Component`
  - `logger_component_with_buffer_capacity(capacity: usize) -> Component`

### 2.2 `src/service/logger.rs` (Lines 1–152)

- **`Logger` Struct** (lines 10–22):
  - `service: Arc<LoggerService>`
  - `name: String`
  - `bindings: Arc<BTreeMap<String, LogValue>>`
  - `flat_bindings: Option<Arc<FlatBindings>>`
- **Core Emission Methods** (lines 24–93):
  - All logging methods are annotated `#[track_caller]` so `std::panic::Location::caller()` captures the exact user call-site `file` and `line` only when `capture_source` is enabled in the snapshot.
  - `log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>)`
  - `log_with_fields(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: Vec<(String, LogValue)>)`
  - Convenience methods: `error`, `warn`, `info`, `debug`, `trace` and `error_fields`, `warn_fields`, `info_fields`, `debug_fields`, `trace_fields` (each taking `Into<LogValue>` / slice/vec args).
- **Scoping & Spans** (lines 95–152):
  - `child(&self, name: impl Into<String>, extra: BTreeMap<String, LogValue>) -> Logger`: merges parent `bindings` with `extra` into a new `BTreeMap` and rebuilds `FlatBindings`.
  - `with_fields(&self, extra: BTreeMap<String, LogValue>) -> Logger`: same target name, extended bindings.
  - `span(&self, name: impl Into<String>) -> Span` & `span_with_fields(...) -> Span`: creates a `trace::Span` bound to this `Logger`'s service and logger name.
  - `pub(crate) fn emit_span_event(...)`: emits lifecycle records (`NEW`/`ENTER`/`EXIT`/`CLOSE`) with `busy_ns`/`idle_ns` fields when enabled by `SpanEvents`.

### 2.3 `src/service/dispatch.rs` (Lines 1–256)

- **Gate Bit Layout** (lines 10–42):
  - Packed 64-bit `gate`:
    - Bits 16..63: `epoch` (monotonic config version, distinguishes stale TLS caches).
    - Bit 10: `GATE_HAS_TARGETS` — set if any target-specific prefix rule exists in global or per-exporter filters.
    - Bit 9: `GATE_SINGLE_STATIC` — fast-path flag when exactly one exporter is active with no custom target overrides and no ring buffer.
    - Bit 8: `GATE_SINGLE_FALLBACK` — single exporter without target rules, allowing direct dispatch without scanning a slice.
    - Bits 0..7: `max_p1` — `max_enabled_level + 1` (`0` means everything disabled / `Off`; `255` means up to level `254` enabled, which is why `LogLevelFilter::parse_strict` rejects `254` and `255`).
  - `compute_gate(...) -> u64`: computes the packed gate from `ControlState` on every configuration update.
- **TLS Batching & Message Recycling** (lines 44–115):
  - `SEQ_BATCH: u64 = 64`.
  - `thread_local! static LOCAL: RefCell<LocalDispatchState>`:
    - `seq_next: u64`, `seq_end: u64`, `seq_service_id: u64`, `seq_err_epoch: u64` — hands out 64 sequence numbers locally with zero atomics; refetches on exhaustion, service switch, or `err_epoch` bump.
    - `recycled_msg: Option<Arc<Message>>` — 1-slot `Arc<Message>` pool. If `Arc::get_mut` succeeds on return (meaning exporters encoded synchronously and dropped their `Arc` clone), clears buffers while keeping capacities capped by `MAX_TLS_POOL_BINDING_ENTRIES` / `MAX_TLS_POOL_BINDING_BYTES`.
- **`DispatchSnapshot` & `dispatch_record`** (lines 117–256):
  - Fast reject: compares `level < max_p1` (and `!has_targets`) using a single `Relaxed`/`Acquire` load of `gate`.
  - Evaluates global `LogLevelFilter`, then `LogSampler::should_sample`, then captures `SpanContext` & `SpanFieldsArc` from TLS (`trace::current_span_snapshot`).
  - Builds `Arc<Message>` (reusing TLS slot if available) and fans out to:
    1. `RingBuffer` (if capacity > 0).
    2. Each `ExporterEntry` whose per-exporter `effective_level` passes, updating `ExporterStatus` on `Ok`/`Err`.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Duplicate bindings stored in `Logger` (`src/service/logger.rs:14-15, 95-106`)**
   - `Logger` keeps both `bindings: Arc<BTreeMap<String, LogValue>>` and `flat_bindings: Option<Arc<FlatBindings>>` with identical key-value contents. Every `child()` / `with_fields()` allocates and clones both structures.
   - **Recommendation**: Store only `Option<Arc<FlatBindings>>` (already sorted by key) and return an iterator or slice from `Logger::bindings()`, or build the `BTreeMap` on demand if strictly needed.

2. **Duplicate TLS shard-index allocator (`src/service/mod.rs:164-181`)**
   - `LOCAL_SHARD` / `local_shard_idx()` duplicates the exact pattern in `src/sink/native.rs:24-36` (`PRODUCER_SHARD` / `producer_shard_idx()`).
   - **Recommendation**: Consolidate into one shared `pub(crate)` thread-index helper.

3. **Duplicate RAII TLS boolean guard (`src/service/mod.rs:314-319`)**
   - `struct Guard` for `IN_ERROR_LOG` is identical to `struct Reset` for `IN_SPAN_EVENT` in `src/trace/lifecycle.rs:100-105`.
   - **Recommendation**: Extract a single `pub(crate) struct BoolTlsGuard`.
