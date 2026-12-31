# `cordis-logger::format` — Line-by-Line Reference Documentation

> Files covered:
>
> - `crates/cordis-logger/src/format/mod.rs` (290 lines)
> - `crates/cordis-logger/src/format/pretty.rs` (305 lines)
> - `crates/cordis-logger/src/format/json.rs` (215 lines, `#[cfg(feature = "json")]`)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/format/
├── mod.rs       # Public types (OutputFormat, TimestampFormat, FormatOptions), EncodeScratch,
│                # UTC calendar math, hex encoding, TLS scratch dispatch (`with_encoded_record`),
│                # and top-level `encode_record` / `encode_record_into`
├── pretty.rs    # Human-readable terminal/plain text formatter with ANSI & control-char escaping
└── json.rs      # #[cfg(feature = "json")] RFC 8259 JSON formatter with OTel source keys
```

### Communication & Data Flow

- **Callers**:
  - `sink::ConsoleExporter`, `sink::WriterExporter`, `sink::FileExporter`, and `sink::native` background worker call `encode_record_into` (using a per-worker `EncodeScratch`) or `with_encoded_record` (using TLS `ENCODE_SCRATCH` on non-wasm32).
  - External callers (e.g., `cordis-cli` or tests) can call `encode_record(&Message, &FormatOptions) -> Result<Vec<u8>, String>`.
- **Dispatch**:
  - `OutputFormat::Pretty` -> `pretty::encode_pretty_into`
  - `OutputFormat::Json` -> `json::encode_json_into` (when `feature = "json"`) or returns `Err("JSON output format requires the `json` feature")`
  - `OutputFormat::Postcard` -> `postcard::to_extend(msg, &mut scratch.buf)` with `max_encoded_bytes` enforcement.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/format/mod.rs` (Lines 1–290)

- **Constants**:
  - `DEFAULT_MAX_ENCODED_BYTES: usize = 256 * 1024` (256 KiB): hard upper bound on any single formatted log record to protect downstream pipes/files/memory from pathological payloads.
  - `HEX_LOWER: &[u8; 16] = b"0123456789abcdef"`: lowercase hex lookup table for trace/span IDs and Unicode escapes.
- **Public Enums & Structs**:
  - `OutputFormat` (`Pretty`, `Json`, `Postcard`, default `Pretty`): `Serialize`/`Deserialize` (`rename_all = "lowercase"`).
  - `TimestampFormat` (`Iso8601`, `TimeOnly`, `EpochMs`, default `Iso8601`): `Serialize`/`Deserialize` (`rename_all = "kebab-case"` / lowercase).
  - `FormatOptions`:
    - `format: OutputFormat`
    - `color: bool` (default `false`; only affects `Pretty`)
    - `timestamps: bool` (default `true`)
    - `timestamp_format: TimestampFormat`
    - `include_trace: bool` (default `true`)
    - `include_source: bool` (default `false`)
    - `max_encoded_bytes: usize` (default `DEFAULT_MAX_ENCODED_BYTES`)
- **Calendar & Timestamp Formatting** (lines 75–160):
  - `civil_from_days(z: i64) -> (i64, u32, u32)`: Howard Hinnant's O(1) proleptic Gregorian algorithm converting days since Unix epoch (`1970-01-01`) to `(year, month, day)` without external date crates (`chrono`/`time`).
  - `write_2digits` / `write_3digits` / `write_4digits`: branchless/division-minimal ASCII digit writers directly into byte slices.
  - `EncodeScratch` (lines 162–228):
    - `buf: Vec<u8>` — reusable output buffer.
    - `last_day: i64`, `last_ymd: [u8; 10]` (`"YYYY-MM-DD"`) — day-level cache avoiding `civil_from_days` on consecutive logs within the same UTC day.
    - `last_sec: i64`, `last_hms: [u8; 8]` (`"HH:MM:SS"`) — second-level cache.
    - `last_ts: u64`, `last_iso_ansi: [u8; 33]` (`"\x1b[2mYYYY-MM-DDTHH:MM:SS.mmmZ\x1b[0m "`) — millisecond-level cache allowing a single 33-byte `extend_from_slice` when multiple records share the same millisecond.
    - `maybe_shrink(&mut self, max_retain: usize)`: if `buf.capacity() > max_retain`, replaces or shrinks `buf` down to `max_retain.min(4096)` so occasional huge log lines do not permanently bloat TLS or worker memory.
- **Hex Helper** (lines 63–73):
  - `encode_hex_stack<const N: usize, const M: usize>(bytes: &[u8; N]) -> [u8; M]`: stack-allocates lowercase hex for 16-byte `trace_id` (`M = 32`) and 8-byte `span_id` (`M = 16`).
- **Encoding Entry Points** (lines 230–290):
  - `encode_record(msg: &Message, opts: &FormatOptions) -> Result<Vec<u8>, String>`: allocates a fresh `EncodeScratch` and delegates to `encode_record_into`.
  - `encode_record_into(msg: &Message, opts: &FormatOptions, scratch: &mut EncodeScratch) -> Result<(), String>`: clears `scratch.buf`, dispatches to Pretty/Json/Postcard, and verifies `scratch.buf.len() <= opts.max_encoded_bytes`.
  - `with_encoded_record` (`#[cfg(not(target_arch = "wasm32"))]`, `pub(crate)`): borrows TLS `ENCODE_SCRATCH` via `try_borrow_mut()` (falling back to a stack-local `EncodeScratch` on re-entrant calls), encodes, invokes caller closure `f(&[u8]) -> R`, and calls `scratch.maybe_shrink(64 * 1024)`.

### 2.2 `src/format/pretty.rs` (Lines 1–305)

- **`CHAR_CLASS: [u8; 256]`** (lines 1–35):
  - Compile-time lookup table classifying every byte with 4 bitflags:
    - `1`: ASCII whitespace or `=` (triggers quoting for field values)
    - `2`: ASCII C0 controls (`0x00..=0x1F`), `"` (`0x22`), `\` (`0x5C`), `DEL` (`0x7F`)
    - `4`: UTF-8 lead bytes `0xC2` (C1 controls U+0080..U+009F), `0xD8` (Arabic Bidi), `0xE2` (U+2028/U+2029/Bidi overrides)
    - `8`: any non-ASCII byte (`>= 0x80`)
- **Escaping Functions** (lines 37–120):
  - `push_escaped(out: &mut Vec<u8>, s: &str, quote_spaces: bool)`: fast-scans bytes OR-ing `CHAR_CLASS[b]`. If no relevant flag bits are set, emits `s` in a single `extend_from_slice` (zero-copy fast path). Otherwise calls `push_escaped_slow`.
  - `push_escaped_slow(out: &mut Vec<u8>, s: &str, flags: usize)`:
    - Escapes `\n`, `\r`, `\t`, `\"`, `\\`, `\x1b` (preventing terminal ANSI injection), C0/DEL, C1 (`U+0080..=U+009F`), Unicode line/paragraph separators (`U+2028`, `U+2029`), and Bidi control characters (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`) as `\u{XXXX}`.
    - Prevents log-forging (fake newlines) and terminal-escape spoofing from untrusted user input.
- **Value & Float Formatting** (lines 122–195):
  - `push_float(out: &mut Vec<u8>, f: f64)`: fast-path integer/fixed-3-decimal formatting for `0.0` and exact 3-decimal values in `1e-3..1e12` (avoiding `Display` overhead for common latency metrics), falling back to `write!(out, "{f}")` for general floats and `"NaN"`/`"Infinity"`/`"-Infinity"`.
  - `push_log_value(out: &mut Vec<u8>, val: &LogValue, depth: usize)`: recursively renders `LogValue` variants bounded by `DEFAULT_MAX_POSTCARD_DEPTH` (emits `"..."` if exceeded).
- **`encode_pretty_into`** (lines 197–305):
  - Output layout:
    1. Optional timestamp (`Iso8601` / `TimeOnly` / `EpochMs`), dimmed with ANSI `\x1b[2m...\x1b[0m` when `color` is true (using `last_iso_ansi` cache on `Iso8601`).
    2. Level badge: `[E]` (bold red), `[W]` (yellow), `[I]` (green), `[D]` (blue), `[T]` (magenta/dim) — plain ASCII when `color == false`.
    3. Logger `name` (escaped).
    4. Optional source location (`file:line`) when `opts.include_source` is true and `msg.file` is `Some`.
    5. Positional `msg.args` separated by spaces.
    6. Merged key-value `msg.bindings` rendered as `key=value` (keys cyan when `color == true`).
    7. Optional trace fields when `opts.include_trace` is true: `span_name`, `trace_id` (32 hex), `span_id` (16 hex), `parent_span_id` (16 hex), and `spans=[...]` from `msg.bindings.span_names`.
    8. Trailing `\n`, checking `max_encoded_bytes` throughout.

### 2.3 `src/format/json.rs` (Lines 1–215, `#[cfg(feature = "json")]`)

- **`BoundedVecWriter<'a>`** (lines 15–45):
  - Implements `std::io::Write` over `&'a mut Vec<u8>` with a hard `max_bytes` limit. Returns `io::ErrorKind::WriteZero` / custom error immediately once `buf.len() + data.len() > max_bytes`, preventing `serde_json` from allocating unbounded output before the post-encode check.
- **`SafeJsonFormatter`** (lines 47–115):
  - Wraps `serde_json::ser::CompactFormatter` and overrides `write_string_fragment`.
  - Scans fragments for `DEL` (`0x7F`), C1 controls (`U+0080..=U+009F`), `U+2028`/`U+2029` (JS line terminators), and Unicode Bidi controls, emitting RFC 8259 `\uXXXX` escapes (4-digit hex, valid JSON, unlike Rust's `\u{XXXX}`). Normal ASCII/UTF-8 runs are forwarded verbatim in bulk.
- **`JsonLogValue<'a>`** (lines 117–155):
  - Wrapper around `&'a LogValue` whose `Serialize` impl maps non-finite floats (`NaN`, `±Inf`) to JSON `null` (or string/rejected per JSON spec, preventing `serde_json` serialization failure) and enforces depth bounds.
- **`JsonEnvelope<'a>` & `encode_json_into`** (lines 157–215):
  - Serializes flat JSON object containing: `sn`, `ts` (or formatted timestamp string depending on `opts.timestamps`/`timestamp_format`), `name`, `kind`, `level`, `args`, `bindings` (via `MergedLayersIter`), optional OTel source keys `"code.file.path"` and `"code.line.number"` (when `opts.include_source`), and optional `trace_id`, `span_id`, `parent_span_id`, `trace_flags`, `span_name`, `tracestate`, `spans` (when `opts.include_trace`).
  - Appends trailing `\n` (NDJSON line format) and checks `max_encoded_bytes`.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`encode_hex_stack` lacks compile-time length invariant (`src/format/mod.rs:63-73`)**
   - Signature `encode_hex_stack<const N: usize, const M: usize>(bytes: &[u8; N]) -> [u8; M]` allows callers to pass mismatched `M != 2 * N`, which would panic at runtime on slice indexing instead of failing at compile time.
   - **Recommendation**: Add `const { assert!(M == 2 * N) };` inside the function body, or reuse a shared hex-encoding utility from `cordis-integrity`.

2. **`push_escaped_slow` takes `flags: usize` instead of `u8` (`src/format/pretty.rs:45, 59`)**
   - `CHAR_CLASS` produces `u8` bitflags, yet `push_escaped_slow` accepts `flags: usize` and its only caller widens `flags` via `usize::from(flags)`.
   - **Recommendation**: Change `push_escaped_slow`'s parameter to `flags: u8`.

3. **Duplicated Unicode control/Bidi classification (`src/format/pretty.rs:60-115` vs `src/format/json.rs:55-108`)**
   - Both `pretty.rs` and `json.rs` maintain parallel `is_unsafe_control` / Bidi / `U+2028..=U+2029` / C1-control character checks with slightly different fast-scan loops.
   - **Recommendation**: Factor a shared `#[inline] pub(super) fn is_dangerous_unicode(c: char) -> bool` helper into `src/format/mod.rs` so both formatters stay guaranteed in sync on security-sensitive control characters.
