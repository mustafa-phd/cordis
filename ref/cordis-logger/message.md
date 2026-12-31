# `cordis-logger::message` — Line-by-Line Reference Documentation

> Files covered:
>
> - `crates/cordis-logger/src/message/mod.rs` (567 lines)
> - `crates/cordis-logger/src/message/decode.rs` (319 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/message/
├── mod.rs       # `LogValue`, `FlatBindings`, `Bindings`, `MergedLayersIter`, `Message`,
│                # `MessageWire` (custom Serialize), DoS budget constants
└── decode.rs    # Custom bounded `Deserialize` for `Message`, `LogValue`, `Bindings`
                 # built on `cordis_integrity::codec::DepthWrap`
```

### Communication & Data Flow

- **Producers**:
  - `service::dispatch` constructs or recycles `Arc<Message>` from `Logger` calls, attaching `SpanContext`, `SpanFieldsArc`, `Logger::flat_bindings`, and per-call `overlay` fields into `Bindings` with zero intermediate `BTreeMap` merging.
  - External wire/IPC/file readers deserialize `Message` via `serde` (Postcard or JSON), routed through `decode.rs` which enforces strict depth, element-count, string-length, and total-byte budgets.
- **Consumers**:
  - `format::{pretty, json}` iterate `msg.bindings.iter()` (`MergedLayersIter`) to emit sorted, deduplicated key-value pairs with last-layer-wins precedence.
  - `sampler::LogSampler` inspects `msg.args.first()` (`Option<&LogValue>`) to compute per-template rate-limit keys.
  - `service::RingBuffer` retains `Arc<Message>` and estimates retained byte footprint using `Message::estimated_bytes`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/message/mod.rs` (Lines 1–567)

- **Budget & Pool Constants** (lines 12–28):
  - `MAX_TLS_POOL_BINDING_ENTRIES: usize = 16`, `MAX_TLS_POOL_BINDING_BYTES: usize = 4096`: caps retained capacity when recycling `Arc<Message>` in TLS (`service/dispatch.rs`).
  - `MAX_LOG_STRING_BYTES: usize = 16 * 1024` (16 KiB) — max length of any string arg/value.
  - `MAX_LOG_KEY_BYTES: usize = 128` — max length of binding/object keys.
  - `MAX_LOG_FILE_BYTES: usize = 1024` — max length of `Message::file` path.
  - `MAX_LOG_VALUE_DEPTH: usize = 16` — max nesting depth of `LogValue::Array`/`Object`.
  - `MAX_LOG_ARRAY_LEN: usize = 64` — max elements in `LogValue::Array`.
  - `MAX_LOG_OBJECT_ENTRIES: usize = 64` — max entries in `LogValue::Object`.
  - `MAX_LOG_BINDINGS: usize = 64` — max top-level bindings on a `Message`.
  - `MAX_LOG_ARGS: usize = 32` — max positional arguments on a `Message`.
  - `MAX_LOG_TOTAL_BYTES: usize = 64 * 1024` (64 KiB) — aggregate byte budget across an entire decoded `Message`.
- **`LogValue`** (lines 30–195):
  - Enum variants: `String(String)`, `Int(i64)`, `Uint(u64)`, `Float(f64)`, `Bool(bool)`, `Null`, `Array(Vec<LogValue>)`, `Object(BTreeMap<String, LogValue>)`.
  - Compile-time size assertion: `const _: () = assert!(std::mem::size_of::<LogValue>() <= 32);` — guards against accidental enum bloat on the hot path.
  - `From<...>` impls for `String`, `&str`, `i8..i64`, `isize`, `u8..u64`, `usize`, `f32`, `f64`, `bool`, `Vec<LogValue>`, `BTreeMap<String, LogValue>`, and `Option<T>` (`None -> LogValue::Null`).
  - `Display`: bounded by `DEFAULT_MAX_POSTCARD_DEPTH` to prevent stack overflow on manually constructed deeply nested values.
  - `estimated_bytes(&self) -> usize`: recursive heap-size estimator used by `RingBuffer` memory accounting.
- **`FlatBindings` & `Bindings`** (lines 197–415):
  - `pub(crate) type FlatBindings = Box<[(String, LogValue)]>;` — compact, sorted, immutable slice of bindings shared across `Logger::child` clones.
  - `Bindings` struct:
    - `span: Option<SpanFieldsArc>` — snapshot of active `Span` fields (from `trace/fields.rs`).
    - `parent: Option<Arc<FlatBindings>>` — immutable bindings inherited from `Logger`.
    - `overlay: Vec<(String, LogValue)>` — per-call fields passed to `log_with_fields` / `info_fields`, sorted and deduplicated in-place.
    - `pub(crate) span_names: Option<Arc<[Arc<str>]>>` — stack of active span names (outermost to innermost).
  - **`MergedLayersIter<'a, const N: usize>`** (lines 225–295):
    - Zero-allocation k-way merge iterator over up to `N` sorted slices (`&[(K, V)]`).
    - Precedence rule: **last layer wins** on duplicate keys (`outer span < inner span < logger child < per-call overlay`).
    - Advances all layers whose current key equals the minimum key, yielding the value from the highest-indexed matching layer.
  - `Bindings` methods: `new`, `from_map`, `from_layers`, `get(&self, key: &str) -> Option<&LogValue>` (checks layers in reverse precedence order via binary search), `iter()`, `is_empty()`, `len()`, `to_map()`, `into_map()`, `clear_for_reuse()`.
  - `PartialEq for Bindings`: compares merged `(key, value)` pairs via `iter().eq(other.iter())`, intentionally ignoring internal layering structure (and ignoring `span_names`, which `Message::eq` checks separately).
- **`Message` & `MessageWire`** (lines 417–567):
  - `Message` fields:
    - `sn: u64` (monotonic sequence number), `ts: u64` (epoch ms), `name: String`, `kind: LoggerType`, `level: u8`
    - `args: Vec<LogValue>`, `bindings: Bindings`
    - `trace_id: Option<[u8; 16]>`, `span_id: Option<[u8; 8]>`, `parent_span_id: Option<[u8; 8]>`, `trace_flags: Option<u8>`
    - `span_name: Option<String>`, `tracestate: Option<TraceState>`
    - `file: Option<Cow<'static, str>>`, `line: Option<u32>`
  - `Serialize for Message`: serializes via borrowed `MessageWire<'a>` helper struct so `Bindings` is emitted as a flat map (`SerializeMap` over `MergedLayersIter`) and `span_names` is emitted as an optional sequence without cloning.
  - `PartialEq for Message`: compares all fields plus `self.bindings.span_names == other.bindings.span_names`.
  - `estimated_bytes(&self) -> usize`: sums fixed struct size + heap sizes of `name`, `args`, `bindings`, `span_name`, `tracestate`, `file`, and `span_names`.

### 2.2 `src/message/decode.rs` (Lines 1–319)

Hardened deserialization protecting against zip-bomb / deeply nested / oversized Postcard and JSON payloads.

- **Shared Depth/Budget Infrastructure**:
  - Uses `cordis_integrity::codec::{DepthWrap, DepthState, DepthGuard, WrapState}`.
  - **`LoggerDecodeState`** (lines 18–55):
    - Implements `DepthState` (`enter_depth` / `exit_depth` against `MAX_LOG_VALUE_DEPTH`).
    - Tracks `remaining_bytes: usize` initialized to `MAX_LOG_TOTAL_BYTES` (64 KiB).
    - `charge(&mut self, bytes: usize) -> Result<(), &'static str>`: checked subtraction; fails immediately when total decoded payload exceeds 64 KiB.
    - Overrides `visit_ignored_any() -> bool { true }` (and charges ignored unknown fields in JSON maps) so attackers cannot bypass byte/depth budgets by stuffing megabytes into unknown JSON keys.
- **Bounded Wrapper Deserializers**:
  - `BoundedStr<const MAX: usize>`: charges `s.len()` to `LoggerDecodeState` and rejects strings `> MAX` (`MAX_LOG_STRING_BYTES`, `MAX_LOG_KEY_BYTES`, `MAX_LOG_FILE_BYTES`).
  - `BoundedVec<T, const MAX: usize>`: caps sequence length at `MAX` (`MAX_LOG_ARGS`, `MAX_LOG_ARRAY_LEN`) and caps `Vec::with_capacity` pre-allocation so forged length prefixes cannot cause OOM.
  - `BoundedLogObject`: deserializes `BTreeMap<String, LogValue>` capped at `MAX_LOG_OBJECT_ENTRIES`, validating key length `<= MAX_LOG_KEY_BYTES` and recursing with `DepthGuard`.
  - `BindingsInner`: deserializes `Bindings` map capped at `MAX_LOG_BINDINGS`, performing streaming sort + last-write-wins deduplication into `Bindings::overlay`.
  - `RejectExcess`: helper `DeserializeSeed` / visitor guard rejecting trailing or out-of-budget elements.
- **`Deserialize for Message`** (lines 210–319):
  - Supports both map-based (JSON) and sequence-based (Postcard) deserialization using field-index / field-name dispatch.
  - Validates `TraceState` via `TraceState::parse` on decode so forged invalid W3C tracestate headers cannot enter `Message`.
  - Wraps the entire decode in a single `LoggerDecodeState` so `name`, `args`, `bindings`, `span_name`, `tracestate`, `file`, and `span_names` all share the 64 KiB aggregate `MAX_LOG_TOTAL_BYTES` budget.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`span_names` embedded in `Bindings` (`src/message/mod.rs:303, 486`)**
   - Storing `span_names: Option<Arc<[Arc<str>]>>` inside `Bindings` couples span-stack identity to key-value bindings, forcing a custom `PartialEq` on `Message` to remember `self.bindings.span_names == other.bindings.span_names` and leaking `bindings.span_names` into `MessageWire` and `format/*`.
   - **Recommendation**: Move `span_names` onto `Message` directly.

2. **Manual `PartialEq` boilerplate on `Message` (`src/message/mod.rs:475-492`)**
   - Exists solely because `span_names` lives inside `Bindings` and is skipped by `Bindings::eq`.
   - **Recommendation**: Once `span_names` is moved to `Message`, replace the manual `impl PartialEq for Message` with `#[derive(PartialEq)]`.
