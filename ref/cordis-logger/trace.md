# `cordis-logger::trace` — Line-by-Line Reference Documentation

> Files covered:
> - `crates/cordis-logger/src/trace/mod.rs` (340 lines)
> - `crates/cordis-logger/src/trace/context.rs` (119 lines)
> - `crates/cordis-logger/src/trace/fields.rs` (219 lines)
> - `crates/cordis-logger/src/trace/lifecycle.rs` (156 lines)
> - `crates/cordis-logger/src/trace/tracestate.rs` (242 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/trace/
├── mod.rs          # `Span`, `SpanGuard` (!Send+!Sync), `SpanMeta`, split TLS (`CURRENT_SPAN`
│                   # + `CURRENT_SPAN_META`), `Instrumented<F>` (Unpin), `Instrument` trait
├── context.rs      # `SpanContext` (Copy, W3C trace_id/span_id/trace_flags, `traceparent` parse/format)
├── fields.rs       # `SpanFieldNode` immutable parent-linked chain + lazy `DynamicSpanFields`
├── lifecycle.rs    # `SpanEvents` bitflags, `SpanLifecycle` (busy_ns/idle_ns), `MonotonicTime`, `IN_SPAN_EVENT`
└── tracestate.rs   # W3C `TraceState` parser/validator/editor (max 32 entries, 4096 bytes)
```

### Communication & Data Flow

- **Span Entry/Exit**:
  - `Logger::span` / `Span::new` allocates `Arc<SpanMeta>` inheriting parent `SpanContext`, `SpanFieldNode` chain, `span_names` stack, and `TraceState` from TLS (unless detached/explicitly parented).
  - `Span::enter()` returns a `!Send + !Sync` `SpanGuard` that swaps `CURRENT_SPAN` (Drop-free `Cell<SpanContext>`) and `CURRENT_SPAN_META` (`Cell<Option<Arc<SpanMeta>>>`), restoring the previous span on `Drop` even across panics.
  - Async futures use `.instrument(span)` (`Instrumented<F>`), which enters the span for the duration of each `Future::poll` call and exits immediately upon returning `Poll::Pending`/`Poll::Ready`.
- **Log Correlation**:
  - `service::dispatch` reads `CURRENT_SPAN` first (zero atomic refcount traffic when no span is active); if active, clones `SpanFieldsArc` and `span_names` from `CURRENT_SPAN_META` into `Message::bindings`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/trace/context.rs` (Lines 1–119)

- **`SpanContext`** (`#[derive(Clone, Copy, PartialEq, Eq, Hash)]`, `!needs_drop`):
  - `trace_id: [u8; 16]` (all-zero is invalid per W3C Trace Context).
  - `span_id: [u8; 8]` (all-zero is invalid).
  - `trace_flags: u8` (`TRACE_FLAG_SAMPLED = 0x01`).
- **ID Generation**:
  - `generate_trace_id()` / `generate_span_id()`: non-zero random IDs generated from thread-local fast PRNG seeded via OS/hash entropy, avoiding global lock contention.
- **W3C `traceparent` Parsing & Formatting**:
  - `from_traceparent(header: &str) -> Option<Self>`: validates strict 55-char format `00-<32-lower-hex>-<16-lower-hex>-<2-lower-hex>`, rejects version `ff`, all-zero `trace_id`, all-zero `span_id`, and uppercase/non-hex chars.
  - `to_traceparent(&self) -> String`: formats `00-{trace_id}-{span_id}-{flags:02x}`.
  - `is_sampled(&self) -> bool`, `with_sampled(self, sampled: bool) -> Self`.

### 2.2 `src/trace/tracestate.rs` (Lines 1–242)

- **Constants**:
  - `MAX_TRACESTATE_ENTRIES: usize = 32` (W3C Trace Context spec limit).
  - `MAX_TRACESTATE_BYTES: usize = 4096`.
- **`TraceState` Storage**:
  - Compact representation: `raw: Box<str>` (canonical comma-separated header string) + `entries: Box<[(u16, u16, u16)]>` storing `(key_start, key_end, val_end)` byte offsets into `raw` — avoids 32 separate `String` allocations.
- **Validation & Manipulation**:
  - `parse(input: &str) -> Result<Self, String>`: enforces W3C key grammar (`[a-z][a-z0-9_\-*/]{0,255}` or multi-tenant `tenant@system`), value grammar (`0x20..=0x7E` excluding `,` and `=`, no trailing space, max 256 bytes), duplicate-key rejection, and entry/byte limits.
  - `get(&self, key: &str) -> Option<&str>`, `insert(&self, key: &str, value: &str) -> Result<Self, String>` (prepends per W3C spec, deduplicating existing key and evicting oldest if > 32), `remove(&self, key: &str) -> Self`, `as_header(&self) -> &str`.

### 2.3 `src/trace/fields.rs` (Lines 1–219)

- **Constants**:
  - `MAX_SPAN_CHAIN_DEPTH: usize = 16` — caps ancestor chain length; deeper chains flatten into a single sorted node to keep lookup O(depth) bounded.
  - `MAX_SPAN_FIELDS: usize = 64` — caps total fields per span.
- **`SpanFieldNode` & `SpanFieldsArc`**:
  - Immutable parent-linked node: `{ parent: Option<Arc<SpanFieldNode>>, fields: Box<[(String, LogValue)]>, depth: u8 }`.
  - Sorted key slices allow `MergedLayersIter` in `message/mod.rs` to merge outer -> inner span fields with zero cloning during log emission.
- **`DynamicSpanFields`** (lazy `OnceLock<Box<DynamicSpanFields>>` on `SpanMeta`):
  - Only allocated when `Span::record` or `Span::record_fields` is actually called on a span.
  - Contains `mutex: Mutex<BTreeMap<String, LogValue>>`, `dirty: AtomicBool`, and `snapshot: ArcSwapOption<SpanFieldNode>`.
  - Readers check `dirty` / load `snapshot` lock-free; when `dirty` is set after a `record()` call, rebuilds the flattened `SpanFieldNode` snapshot once and publishes it via `ArcSwapOption`.

### 2.4 `src/trace/lifecycle.rs` (Lines 1–156)

- **`SpanEvents`** (bitflags struct wrapping `u8`):
  - `NONE = 0`, `NEW = 1 << 0`, `ENTER = 1 << 1`, `EXIT = 1 << 2`, `CLOSE = 1 << 3`.
  - Composites: `ACTIVE = ENTER | EXIT`, `FULL = NEW | ENTER | EXIT | CLOSE`.
- **`MonotonicTime`**:
  - Native: wraps `std::time::Instant`.
  - `wasm32`: safe fallback monotonic counter/zero duration so `SpanLifecycle` compiles cleanly on `wasm32` where `Instant::now()` panics.
- **`SpanLifecycle`**:
  - Tracks `created_at`, `entered_at`, accumulated `busy_ns: AtomicU64`, `idle_ns: AtomicU64`, and active enter count.
  - On `on_enter` / `on_exit` / `on_close`, computes deltas and calls `Logger::emit_span_event` when the corresponding `SpanEvents` bit is enabled.
- **`IN_SPAN_EVENT`** (lines 95–110):
  - TLS `Cell<bool>` + `struct Reset` RAII guard preventing recursive span-event logging if an exporter itself enters a span.

### 2.5 `src/trace/mod.rs` (Lines 1–340)

- **Split TLS Design** (lines 20–75):
  - `CURRENT_SPAN: SpanSlot { state: Cell<u8>, ctx: Cell<SpanContext> }` — `Copy` / `!needs_drop`, avoiding Rust TLS destructor registration overhead on every thread.
  - `CURRENT_SPAN_META: Cell<Option<Arc<SpanMeta>>>` — only touched when a span is actually entered/active.
- **`Span` & `SpanGuard`**:
  - `Span`: cloneable handle holding `Option<Arc<SpanMeta>>` (`Span::none()` is a zero-cost disabled span).
  - Methods: `enter() -> SpanGuard`, `in_scope<F, R>(f: F) -> R`, `record(key, value)`, `record_fields(fields)`, `context() -> Option<SpanContext>`, `tracestate() -> Option<&TraceState>`, `with_tracestate(...)`, `follows_from(...)`.
  - `SpanGuard`: holds `PhantomData<*const ()>` (`!Send + !Sync`) so guards cannot be moved across threads/`.await` points and corrupt another thread's TLS stack.
- **`Instrumented<F>` & `Instrument` Trait** (lines 260–340):
  - `Instrumented<F>` stores `inner: Pin<Box<F>>` and `span: Span`, making `Instrumented<F>` unconditionally `Unpin` regardless of whether `F` is `!Unpin`.
  - `Future::poll` enters `self.span` for the poll call and drops the guard before returning.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Duplicate RAII TLS boolean guard (`src/trace/lifecycle.rs:100-105`)**
   - `struct Reset` for `IN_SPAN_EVENT` duplicates `struct Guard` for `IN_ERROR_LOG` in `src/service/mod.rs:314-319`.
   - **Recommendation**: Share a single `pub(crate) struct BoolTlsGuard`.

2. **Heap-boxing every `Instrumented<F>` (`src/trace/mod.rs:265-285`)**
   - `Instrumented<F>` wraps `F` in `Pin<Box<F>>` purely to make `Instrumented<F>: Unpin` without `pin-project-lite` or `unsafe` pin projection (due to `#![forbid(unsafe_code)]`). While intentional given `#![forbid(unsafe_code)]`, it incurs one heap allocation per `.instrument()` call even for already-`Unpin` futures.
   - **Recommendation**: Document this trade-off explicitly in `Instrument::instrument` doc comments, or provide an allocation-free `InstrumentedUnpin<F: Unpin>` fast path for `Unpin` futures.
