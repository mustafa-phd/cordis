# `cordis-logger` — Line-by-Line Reference Documentation

> Crate root: `crates/cordis-logger/`  
> Safety posture: `#![forbid(unsafe_code)]` enforced in `src/lib.rs`, `tests/perf_bench.rs`, and `tests/suite/main.rs`.  
> Submodule references:
>
> - [`ref/cordis-logger/format.md`](./cordis-logger/format.md) — `src/format/{mod,json,pretty}.rs`
> - [`ref/cordis-logger/message.md`](./cordis-logger/message.md) — `src/message/{mod,decode}.rs`
> - [`ref/cordis-logger/service.md`](./cordis-logger/service.md) — `src/service/{mod,logger,dispatch}.rs`
> - [`ref/cordis-logger/sink.md`](./cordis-logger/sink.md) — `src/sink/{mod,file,native}.rs`
> - [`ref/cordis-logger/trace.md`](./cordis-logger/trace.md) — `src/trace/{mod,context,fields,lifecycle,tracestate}.rs`
> - [`ref/cordis-logger/tests.md`](./cordis-logger/tests.md) — `tests/perf_bench.rs` and `tests/suite/*.rs`

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Directory & File Tree

```text
crates/cordis-logger/
├── Cargo.toml                     # Crate manifest, feature `json`, native-only `cordis-fs`
├── README.md                      # Brief crate overview & feature summary
├── src/
│   ├── lib.rs                     # `#![forbid(unsafe_code)]`, module declarations & public re-exports
│   ├── level.rs                   # `LoggerType`, `LoggerLevel`, `PrefixMap`, `LogLevelFilter`
│   ├── sampler.rs                 # Lock-free 2-way set-associative rate-limiting `LogSampler`
│   ├── format/
│   │   ├── mod.rs                 # `OutputFormat`, `TimestampFormat`, `FormatOptions`, `EncodeScratch`, `encode_record`
│   │   ├── json.rs                # `#[cfg(feature = "json")]` RFC 8259 safe JSON serializer + OTel source keys
│   │   └── pretty.rs              # Terminal/plain pretty formatter with ANSI & control-char escaping
│   ├── message/
│   │   ├── mod.rs                 # `LogValue`, `Bindings`, `MergedLayersIter`, `Message`, `MessageWire`
│   │   └── decode.rs              # Bounded deserialization (`LoggerDecodeState`, depth & byte budgets)
│   ├── service/
│   │   ├── mod.rs                 # `LoggerService`, `LoggerIntercept`, `RingBuffer`, `ExporterStatus`, `attach`
│   │   ├── logger.rs              # `Logger` handle (`#[track_caller]` log/child/span methods)
│   │   └── dispatch.rs            # Lock-free `DispatchSnapshot`, fast gate (`compute_gate`), TLS `SeqBatch`
│   ├── sink/
│   │   ├── mod.rs                 # `Exporter` trait, `ExporterConfig`, `RotationPolicy`, `ConsoleExporter`, `WriterExporter`, `ErrorSlot`
│   │   ├── file.rs                # `#[cfg(not(target_arch = "wasm32"))]` `FileExporter`, `FileExporterConfig`, safe-open rotation
│   │   └── native.rs              # `#[cfg(not(target_arch = "wasm32"))]` sharded `SharedQueue`, background worker, coalesced writes
│   └── trace/
│       ├── mod.rs                 # `Span`, `SpanGuard`, `SpanMeta`, `Instrumented<F>`, `Instrument`
│       ├── context.rs             # `SpanContext` (W3C trace/span IDs, `traceparent` parse/format)
│       ├── fields.rs              # `SpanFieldNode` immutable chain + lazy `DynamicSpanFields`
│       ├── lifecycle.rs           # `SpanEvents` bitflags, `SpanLifecycle`, `MonotonicTime`, `IN_SPAN_EVENT`
│       └── tracestate.rs          # W3C `TraceState` parser/validator/editor
└── tests/
    ├── perf_bench.rs              # Throughput/latency/memory micro-benchmarks (run as test binary)
    └── suite/
        ├── main.rs                # Unified integration test harness (`#![forbid(unsafe_code)]`)
        ├── common.rs              # Shared `TestExporter`, `CapturingExporter`, helpers
        ├── decode_budgets.rs      # Postcard/JSON decode depth, byte, length, and key-budget tests
        ├── file_reopen.rs         # `FileExporter` rotation, SIGHUP/reopen, symlink rejection, pruning
        ├── instrument.rs          # Async `Instrument` / `Instrumented` future span propagation tests
        ├── logger.rs              # Monolithic core test suite (6,017 lines)
        ├── queue_races.rs         # `SharedQueue` concurrency, backpressure, shutdown, drop-accounting tests
        ├── sampling.rs            # `LogSampler` hashing, periodicity, saturation, and clock-skew tests
        ├── service_runtime.rs     # `LoggerService` lifecycle, `cordis-core` integration, error hook tests
        ├── source_locations.rs    # `#[track_caller]` `file`/`line` capture & serialization tests
        ├── trace_context.rs       # `SpanContext`, `TraceState`, span nesting, and field precedence tests
        └── writer_exporter.rs     # `WriterExporter` formatting, error-slot, and flush tests
```

### 1.2 Internal Module Communication

```text
               ┌────────────────────────┐
               │   Logger (service/     │◄──── Thread-local CURRENT_SPAN / CURRENT_SPAN_META
               │   logger.rs)           │      (trace/{mod,context,fields,lifecycle}.rs)
               └───────────┬────────────┘
                           │ emit(kind, level, args, overlay_fields, location)
                           ▼
               ┌────────────────────────┐
               │  Dispatch hot path     │◄──── LogLevelFilter / PrefixMap (level.rs)
               │  (service/dispatch.rs) │◄──── LogSampler (sampler.rs)
               │  • AtomicU64 gate      │
               │  • ArcSwap snapshot    │
               │  • TLS SeqBatch + Arc  │
               └───────────┬────────────┘
                           │ Arc<Message> (message/mod.rs)
              ┌────────────┴─────────────┐
              ▼                          ▼
   ┌────────────────────┐     ┌────────────────────┐
   │ RingBuffer         │     │ Registered         │
   │ (service/mod.rs)   │     │ Exporters          │
   │ optional in-memory │     │ (sink/mod.rs)      │
   └────────────────────┘     └─────────┬──────────┘
                                        │
              ┌─────────────────────────┼─────────────────────────┐
              ▼                         ▼                         ▼
   ┌────────────────────┐    ┌────────────────────┐    ┌────────────────────┐
   │ ConsoleExporter    │    │ WriterExporter     │    │ FileExporter       │
   │ (sink/mod.rs +     │    │ (sink/mod.rs)      │    │ (sink/file.rs +    │
   │  sink/native.rs)   │    │ sync Write + Mutex │    │  sink/native.rs)   │
   └─────────┬──────────┘    └─────────┬──────────┘    └─────────┬──────────┘
             └─────────────────────────┼─────────────────────────┘
                                       ▼
                        ┌─────────────────────────────┐
                        │ format::{pretty,json,mod}   │
                        │ • EncodeScratch (TLS)       │
                        │ • Postcard / Pretty / JSON  │
                        └─────────────────────────────┘
```

### 1.3 Target & Feature Branching

- **Feature `json`**: enables `dep:serde_json` and compiles `src/format/json.rs` + `OutputFormat::Json` encoding. Without `json`, `OutputFormat::Json` still exists in the enum (for config/wire compatibility) and returns an error when encoded.
- **`#[cfg(not(target_arch = "wasm32"))]`**:
  - Adds `cordis-fs` (`features = ["local"]`) dependency for safe file/directory opening (`CapDir`, no-symlink rotation).
  - Compiles `src/sink/file.rs` (`FileExporter`, `FileExporterConfig`) and `src/sink/native.rs` (`SharedQueue`, background worker thread, `STDIO_WORKER`).
  - Enables `with_encoded_record` TLS scratch reuse in `src/format/mod.rs`.
  - Sets `ExporterStatus` shard count `OK_SHARDS = 32` (vs `1` on `wasm32`).
- **`#[cfg(target_arch = "wasm32")]`**:
  - `ConsoleExporter` writes synchronously directly to `stdout`/`stderr` without background threads.
  - `FileExporter` is omitted from public exports.

### 1.4 Cross-Crate Consumers

Across the entire workspace (`crates/*`), **only `crates/cordis-cli`** depends on `cordis-logger`:

| Consumer File (`crates/cordis-cli/`) | Symbols Used / Purpose |
| :--- | :--- |
| `Cargo.toml` | Depends on `cordis-logger` (with `json` feature enabled for CLI JSON logging). |
| `src/cli/mod.rs` | Wires `LoggerService`, `ConsoleExporter`, `FileExporter`, `LogLevelFilter`, `OutputFormat`, `RotationPolicy`, `TimestampFormat`, and `SamplingPolicy` from CLI flags/config. |
| `src/cli/rt/helpers.rs` | Obtains `Logger` from `Context` via `LoggerService` to log runtime lifecycle messages. |
| `src/config/mod.rs` | Parses and validates CLI log level, format, rotation, and sampling configuration against `cordis-logger` types. |
| `src/include/mod.rs` & `src/include/spawn.rs` | Attaches `logger_component()` to the Cordis `Context` and forwards structured logs from spawned/included modules. |
| `src/runtime/mod.rs` | Registers `LoggerService`, flushes/shuts down exporters on runtime exit, and configures error interception. |
| `src/wasm_host/manifest.rs` | Logs WASM host manifest loading/validation diagnostics via `Logger`. |
| `tests/suite/*.rs` (6 test files) | End-to-end CLI logging, format, and level-filter integration tests. |

Upstream dependencies within the workspace:
- `cordis-core`: `Context`, `Service`, `CallableService`, `Component`, `Error`, `Fiber` error hooks (`on_error`), `RealmId`.
- `cordis-integrity` (`default-features = false`): `codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, DepthGuard, DepthState, DepthWrap, PostcardDecodeError, WrapState}` and `fxhash::FxBuildHasher`.
- `cordis-fs` (non-wasm32, `default-features = false, features = ["local"]`): `local::safe_open::{CapDir, create_dir_all_nofollow_temp, open_regular_file_in_dir}`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `Cargo.toml` (Lines 1–33) & `README.md` (Lines 1–17)

- **Package**: `cordis-logger`, workspace version/edition/license.
- **Features**:
  - `default = []`
  - `json = ["dep:serde_json"]`
- **Dependencies**:
  - `arc-swap` — lock-free atomic `Arc` swaps for `DispatchSnapshot` and dynamic span field snapshots.
  - `cordis-core` — `Service` / `CallableService` / `Context` lifecycle integration.
  - `cordis-integrity` (`default-features = false`) — bounded postcard/serde depth guards (`codec`) and fast `FxBuildHasher` (`fxhash`).
  - `postcard` — compact binary serialization for `OutputFormat::Postcard` and wire-level message transport.
  - `serde` (`features = ["rc"]`) — serialization/deserialization with `Arc` support.
  - `serde_json` (`optional = true`, `features = ["std"]`) — JSON log formatting.
  - `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`: `cordis-fs` (`default-features = false, features = ["local"]`) — symlink-safe file creation and rotation.
- **Dev-dependencies**: `serde_json`, and on non-wasm32 `tokio` (`rt`, `rt-multi-thread`, `macros`, `time`) for async `Instrument` and concurrency tests.
- **`README.md`**: Documents structured logging, `LoggerService` (`std:logger`), W3C trace context, output formats (Pretty/JSON/Postcard), lock-free sampling, and async file/console exporters.

### 2.2 `src/lib.rs` (Lines 1–28)

- Line 1: `#![forbid(unsafe_code)]` — guarantees memory safety across the entire crate.
- Lines 3–9: Declares `pub mod format, level, message, sampler, service, sink, trace`.
- Lines 11–13: Re-exports `DEFAULT_MAX_POSTCARD_BYTES`, `DEFAULT_MAX_POSTCARD_DEPTH`, `PostcardDecodeError` from `cordis_integrity::codec`.
- Lines 14–28: Flat crate-root re-exports of the primary API (`FormatOptions`, `OutputFormat`, `TimestampFormat`, `encode_record`, `LogLevelFilter`, `LoggerLevel`, `LoggerType`, `Bindings`, `LogValue`, `Message`, `LogSampler`, `SamplingPolicy`, `Logger`, `LoggerIntercept`, `LoggerService`, `logger_component`, `logger_component_with_buffer_capacity`, `BackpressureMode`, `ConsoleExporter`, `ConsoleStream`, `Exporter`, `ExporterConfig`, `RotationPolicy`, `WriterExporter`, `#[cfg(not(target_arch = "wasm32"))] FileExporter`, `FileExporterConfig`, `Instrument`, `Instrumented`, `Span`, `SpanContext`, `SpanEvents`, `SpanGuard`, `TraceState`).

### 2.3 `src/level.rs` (Lines 1–156)

Defines log severity types, numeric/string level parsing, and fast hierarchical target prefix matching (`a:b:c` or `a::b::c`).

- **`LoggerType`** (lines 5–13): `#[repr(u8)]`, `#[serde(rename_all = "lowercase")]` enum: `Error`, `Warn`, `Info`, `Debug`, `Trace`. Represents the semantic kind of a log record.
- **`LoggerLevel`** (lines 16–47): `#[repr(u8)]` enum:
  - `Off = u8::MAX` (`255`)
  - `Error = 0`, `Warn = 1`, `Info = 2`, `Debug = 3`, `Trace = 4`
  - `as_u8(self) -> u8`: returns raw discriminant.
  - `parse(s: &str) -> Option<Self>`: case-insensitive match supporting `"off"` and `"silent"` -> `Off`, plus the 5 standard levels.
- **`rfind_colon_prefix(s: &str) -> Option<&str>`** (lines 49–58):
  - Walks backward through `s.as_bytes()` to find the rightmost `b':'`, then skips any adjacent preceding `b':'` (handling both single `:` and Rust `::` module separators) and returns `&s[..i]`. Returns `None` if no colon exists.
- **`PrefixMap`** (lines 61–106, `pub(crate)`):
  - Optimized prefix table backing `LogLevelFilter::targets`.
  - Fields: `map: HashMap<Box<str>, u8, FxBuildHasher>`, `min_len: usize`, `max_len: usize`, `len_mask: u64`, `first_mask: u128`, `has_non_ascii: bool`.
  - `rebuild_meta()` (lines 72–87): Recomputes `min_len`, `max_len`, `len_mask` (bit `len` set for lengths `< 64`), `first_mask` (128-bit ASCII bitset of first byte of each key; for empty key `""`, sets bit for `b':'` so `":foo"` passes the fast-reject check while `"foo"` rejects), and `has_non_ascii` (if any key starts with byte `>= 128`).
  - `lookup_prefix(&self, name: &str) -> Option<u8>` (lines 89–106):
    1. O(1) fast-reject if `map.is_empty()` or `name.len() < min_len`.
    2. O(1) first-byte check: if `!has_non_ascii`, verifies first byte of `name` is in `first_mask` (rejecting non-matching namespaces before any hashing).
    3. Iterates `cur` from `name` downward via `rfind_colon_prefix`: skips hash lookups when `cur.len() > max_len`, `cur.len() < min_len`, or `(cur.len() < 64 && (len_mask & (1u64 << cur.len())) == 0)`. Stops early once `cur.len() < min_len`.
- **`lookup_prefix_with_default`** (lines 108–110, `pub(crate)`):
  - Standalone helper over `HashMap<String, u8>` using `std::iter::successors(Some(name), |s| s.rsplit_once(':').map(|(p, _)| p).filter(|p| !p.is_empty()))`. Used only by `ExporterConfig::effective_level` in `src/sink/mod.rs`.
- **`LogLevelFilter`** (lines 112–156):
  - Fields: `default_level: Option<u8>`, `targets: PrefixMap`.
  - `parse_strict(spec: &str) -> Result<Self, String>` (lines 120–145): Parses comma-separated directives like `"warn,my_app::net=debug,off"`. Accepts named levels via `LoggerLevel::parse` or numeric `u8` levels `0..=253` (`<= u8::MAX - 2`). Rejects `254` and `255` because `255` is reserved for `LoggerLevel::Off` and `254` would collide with `max_p1 = level.wrapping_add(1)` in the dispatch gate (`src/service/dispatch.rs`). Rejects empty directives or unknown tokens.
  - `parse(spec: &str) -> Self`: Lenient wrapper returning `Self::default()` on invalid specs (or skipping invalid directives depending on branch — delegates to `parse_strict` / per-entry parsing).
  - `effective_level(&self, name: &str, base: u8) -> u8`: Looks up `targets.lookup_prefix(name)`, falling back to `default_level`, then `base`.
  - `set_default_level`, `set_target`, `remove_target`, `has_targets`: Mutators that maintain `PrefixMap` metadata via `rebuild_meta()`.

### 2.4 `src/sampler.rs` (Lines 1–337)

Lock-free, fixed-memory, per-key rate limiter inspired by Zap's `Sampler`, preventing log floods while preserving exact sampling periodicity.

- **Constants** (lines 7–21):
  - `SAMPLER_SETS: usize = 4_096`, `SAMPLER_WAYS: usize = 2` (8,192 total slots, ~128 KiB fixed allocation).
  - `HASH_P0: u64 = 0xa076_1d64_78bd_642f`, `HASH_P1: u64 = 0xe703_7ed1_a0b4_28db` (wyhash primes).
  - `MAX_HASH_DEPTH: usize = 4`, `MAX_HASH_NODES: usize = 16` (bounds hashing work on deeply nested `LogValue` arguments).
  - Packed `Slot::state` bit layout (64 bits):
    - Bit 63: `UPDATING_BIT = 1 << 63` — transient lock bit during window rollover/slot replacement.
    - Bits 39..62 (24 bits): `TAG_SHIFT = 39`, `TAG_MASK = (1 << 24) - 1` — 24-bit hash tag (`0` remapped to `1` so `0` unambiguously means empty slot).
    - Bits 20..38 (19 bits): `GEN_SHIFT = 20`, `GEN_MASK = (1 << 19) - 1` — monotonic generation counter preventing ABA races across window resets.
    - Bits 0..19 (20 bits): `COUNT_MASK = (1 << 20) - 1` (`1,048,575`) — per-window hit counter.
- **`SamplingPolicy`** (lines 23–55):
  - Fields: `tick_ms: u64`, `initial: u32`, `thereafter: u32`, `min_level: u8`.
  - `Default`: `tick_ms = 1_000`, `initial = 100`, `thereafter = 100`, `min_level = LoggerLevel::Info.as_u8()` (`2`), meaning `Error (0)` and `Warn (1)` are exempt from sampling by default.
  - Builder methods: `new(tick_ms, initial, thereafter)`, `with_min_level(level)`.
- **`Slot` & `Set`** (lines 57–70):
  - `Slot { state: AtomicU64, window: AtomicU64 }`.
  - `#[repr(align(64))] struct Set { slots: [Slot; SAMPLER_WAYS] }` — cache-line aligned to prevent false sharing between neighboring sets.
- **`SamplerHasher` & `wymix`** (lines 72–145):
  - Keyed with per-instance random seeds (`k0`, `k1 = (hash_one(1) ^ HASH_P0) | 1` from `RandomState::new()`) to prevent hash-flooding DoS across restarts.
  - `hash_key(level, name, first_arg)`: hashes `level`, `name`, and the first argument (`Option<&LogValue>`). `hash_value` recursively hashes `LogValue` variants bounded by `MAX_HASH_DEPTH` and `MAX_HASH_NODES`; normalizes `-0.0` / `NaN` floats via `to_bits` handling so identical log templates hash consistently.
- **`LogSampler`** (lines 147–337):
  - Fields: `policy: SamplingPolicy`, `sets: Box<[Set]>`, `k0: u64`, `k1: u64`.
  - `should_sample(&self, level: u8, name: &str, first_arg: Option<&LogValue>, ts_ms: u64) -> bool`:
    1. Immediately returns `true` if `level < policy.min_level` or `policy.tick_ms == 0`.
    2. Computes `window = ts_ms / policy.tick_ms`, `set_idx = (hash as usize) & (SAMPLER_SETS - 1)`, and non-zero 24-bit `tag`.
    3. Scans both ways in `sets[set_idx]`:
       - **Hit (matching tag, current window, not updating)**: CAS-increments count via `next_counter(count, initial, thereafter)` which folds counts exceeding `COUNT_MASK` modulo `thereafter` so exact `1-in-N` periodicity never drifts after 1M hits in a single tick.
       - **Expired or empty slot**: acquires `UPDATING_BIT` via CAS, checks `cur_window` (if backward clock skew `window <= cur_window` on a matching tag, does NOT reset the window), writes `window`, clears `UPDATING_BIT` with `generation + 1` and `count = 1`.
       - **Contention / saturated set**: if both ways are occupied by active different tags in the same window or CAS retries exhaust, **fails open** (`return true`) rather than dropping logs or spinning indefinitely.
  - `should_emit(count: u32, initial: u32, thereafter: u32) -> bool`: emits if `count <= initial`, else if `thereafter > 0 && (count - initial) % thereafter == 0`.

### 2.5 Submodule Summaries

- **`format/`** -> [`ref/cordis-logger/format.md`](./cordis-logger/format.md): `OutputFormat` (`Pretty`/`Json`/`Postcard`), `TimestampFormat` (`Iso8601`/`TimeOnly`/`EpochMs`), `EncodeScratch` with cached formatted-second timestamps and ANSI prefix (`[u8; 33]`), `CHAR_CLASS` fast-path escaping in `pretty.rs`, and `SafeJsonFormatter` (RFC 8259 `\uXXXX` escaping for control/Bidi chars) in `json.rs`.
- **`message/`** -> [`ref/cordis-logger/message.md`](./cordis-logger/message.md): 32-byte-bounded `LogValue`, 3-layer zero-copy `Bindings` with sorted k-way `MergedLayersIter`, `Message`/`MessageWire`, and budget-enforced `decode.rs` built on `cordis_integrity::codec::DepthWrap`.
- **`service/`** -> [`ref/cordis-logger/service.md`](./cordis-logger/service.md): `LoggerService` (`std:logger`), lock-free `AtomicU64` dispatch gate + `ArcSwap<DispatchSnapshot>`, TLS `SeqBatch` + 1-slot `Arc<Message>` recycler, sharded `ExporterStatus`, bounded `RingBuffer`, `Context::on_error` hook, and `#[track_caller]` `Logger` API.
- **`sink/`** -> [`ref/cordis-logger/sink.md`](./cordis-logger/sink.md): `Exporter` trait, lock-free `ErrorSlot`, `ConsoleExporter`, `WriterExporter`, non-wasm32 sharded `SharedQueue` with 64-bit packed `(items << 40) | bytes` backpressure budget and coalesced background worker (`native.rs`), and symlink-safe `FileExporter` with atomic hard-link archiving and chronological pruning (`file.rs`).
- **`trace/`** -> [`ref/cordis-logger/trace.md`](./cordis-logger/trace.md): W3C `SpanContext` + `TraceState`, split `Drop`-free TLS `CURRENT_SPAN` + `CURRENT_SPAN_META`, immutable `SpanFieldNode` chains + lazy `DynamicSpanFields`, `SpanEvents`/`SpanLifecycle` busy/idle timing, and `Unpin` `Instrumented<F>` future wrapper.
- **`tests/`** -> [`ref/cordis-logger/tests.md`](./cordis-logger/tests.md): `perf_bench.rs` and 11 integration suites under `tests/suite/`.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Duplicate prefix-lookup implementation (`src/level.rs:108-110` vs `src/level.rs:49-106`)**
   - `lookup_prefix_with_default` re-implements colon-delimited prefix walking using `std::iter::successors` + `rsplit_once(':')` over `HashMap<String, u8>`, separately from `rfind_colon_prefix` and `PrefixMap::lookup_prefix`. Furthermore, `.filter(|p| !p.is_empty())` gives it subtly different empty-key behavior than `PrefixMap` (which explicitly supports empty key `""` via `b':'` in `first_mask`).
   - **Recommendation**: Reuse `rfind_colon_prefix` inside `lookup_prefix_with_default`, or store a `PrefixMap` directly inside `ExporterConfig` so both global and per-exporter filtering share one exact algorithm and benefit from the fast-reject bitmasks.

2. **Duplicate bindings storage on `Logger` (`src/service/logger.rs:14-15, 95-106`)**
   - `Logger` retains both `bindings: Arc<BTreeMap<String, LogValue>>` and `flat_bindings: Option<Arc<FlatBindings>>`, holding two full copies of every bound key-value pair on every `Logger::child` call. The `BTreeMap` is only exposed by `Logger::bindings(&self)`.
   - **Recommendation**: Either derive `FlatBindings` lazily or expose a slice/iterator accessor backed by `FlatBindings` (which is already sorted by key), eliminating the duplicate `BTreeMap` allocation and cloning.

3. **`span_names` stored inside `Bindings` instead of `Message` (`src/message/mod.rs:302, 477`)**
   - `Bindings` carries a `pub(crate) span_names: Option<Arc<[Arc<str>]>>` field that is logically span metadata rather than key-value bindings. This forces `Bindings::PartialEq` to ignore `span_names` while `Message::PartialEq` manually compares `self.bindings.span_names == other.bindings.span_names`, and `MessageWire` reaches through `self.bindings.span_names`.
   - **Recommendation**: Move `span_names` to a direct field on `Message` (or a small `SpanTraceMeta` sub-struct on `Message`) so `Bindings` has a single responsibility and `PartialEq` can be derived cleanly.

4. **Duplicated TLS shard-index allocator (`src/sink/native.rs:24-36` vs `src/service/mod.rs:164-181`)**
   - Both `sink/native.rs` (`PRODUCER_SHARD` / `producer_shard_idx`) and `service/mod.rs` (`LOCAL_SHARD` / `local_shard_idx`) implement the exact same `AtomicUsize::fetch_add(1, Relaxed)` + `thread_local!` lazy shard-index assignment.
   - **Recommendation**: Extract a small `pub(crate)` helper (e.g., `crate::util::thread_shard_index`) or share one TLS thread ID modulo the respective shard count.

5. **Duplicated RAII TLS boolean re-entrancy guard (`src/service/mod.rs:314-319` vs `src/trace/lifecycle.rs:100-105`)**
   - `IN_ERROR_LOG` (`struct Guard`) and `IN_SPAN_EVENT` (`struct Reset`) define identical private Drop-guard structs to reset a `LocalKey<Cell<bool>>` on scope exit/panic.
   - **Recommendation**: Replace both with a shared 8-line `pub(crate) struct BoolTlsGuard(&'static LocalKey<Cell<bool>>)`.

6. **Unchecked dual const generics in `encode_hex_stack` (`src/format/mod.rs:63-73`)**
   - `encode_hex_stack<const N: usize, const M: usize>(bytes: &[u8; N]) -> [u8; M]` requires `M == 2 * N` by convention without a compile-time `const { assert!(M == 2 * N) }`, and duplicates hex encoding already present in `cordis-integrity`.
   - **Recommendation**: Add `const { assert!(M == 2 * N) };` or delegate to `cordis_integrity::hash` hex helpers.

7. **Unnecessary `usize` widening in `push_escaped_slow` (`src/format/pretty.rs:45, 59`)**
   - `push_escaped_slow` accepts `flags: usize`, yet its sole caller converts a `u8` via `usize::from(flags)`.
   - **Recommendation**: Change the parameter type to `flags: u8`.

8. **Monolithic & duplicated test suite (`tests/suite/logger.rs`, `tests/suite/sampling.rs`)**
   - `tests/suite/logger.rs` is 6,017 lines long and re-defines helper exporters (`ZeroRetainExporter`, `PtrObs`, `CountExp`, `MaliciousWire`, `make_nested_arr`) that overlap with `tests/suite/common.rs`, `decode_budgets.rs`, and `service_runtime.rs`.
   - `tests/suite/sampling.rs` contains two nearly identical test functions (`tick_ms_zero_and_extreme_timestamps_handled_gracefully` and `tick_ms_zero_and_extreme_timestamps`) and two identical `CountingExporter` definitions.
   - **Recommendation**: Split `tests/suite/logger.rs` by domain (formatting, dispatch/filtering, ring buffer, serialization), consolidate shared test doubles in `tests/suite/common.rs`, and deduplicate the redundant `sampling.rs` test/helper.
