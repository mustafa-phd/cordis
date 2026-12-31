# `cordis-logger` Tests & Benchmarks — Line-by-Line Reference Documentation

> Files covered:
> - `crates/cordis-logger/tests/perf_bench.rs` (736 lines)
> - `crates/cordis-logger/tests/suite/main.rs` (21 lines)
> - `crates/cordis-logger/tests/suite/common.rs` (123 lines)
> - `crates/cordis-logger/tests/suite/decode_budgets.rs` (361 lines)
> - `crates/cordis-logger/tests/suite/file_reopen.rs` (257 lines)
> - `crates/cordis-logger/tests/suite/instrument.rs` (102 lines)
> - `crates/cordis-logger/tests/suite/logger.rs` (6,017 lines)
> - `crates/cordis-logger/tests/suite/queue_races.rs` (363 lines)
> - `crates/cordis-logger/tests/suite/sampling.rs` (788 lines)
> - `crates/cordis-logger/tests/suite/service_runtime.rs` (308 lines)
> - `crates/cordis-logger/tests/suite/source_locations.rs` (252 lines)
> - `crates/cordis-logger/tests/suite/trace_context.rs` (483 lines)
> - `crates/cordis-logger/tests/suite/writer_exporter.rs` (234 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
tests/
├── perf_bench.rs          # `#![forbid(unsafe_code)]` micro-benchmarks for filtered-out gate,
│                          # hot-path dispatch, Pretty/JSON/Postcard encoding, sampling, and spans
└── suite/
    ├── main.rs            # `#![forbid(unsafe_code)]` single integration test binary entry point
    ├── common.rs          # Shared `TestExporter`, `CapturingExporter`, and assertion helpers
    ├── decode_budgets.rs  # Postcard/JSON DoS budget enforcement tests (depth, bytes, lengths)
    ├── file_reopen.rs     # `FileExporter` rotation, SIGHUP reopen, symlink rejection, pruning
    ├── instrument.rs      # Tokio async `Instrument` / `Instrumented` span propagation tests
    ├── logger.rs          # Monolithic core test suite covering every subsystem (6,017 lines)
    ├── queue_races.rs     # Multi-threaded `SharedQueue` backpressure, coalescing, shutdown races
    ├── sampling.rs        # `LogSampler` hashing, periodicity, saturation, and clock-skew tests
    ├── service_runtime.rs # `LoggerService` + `cordis-core` `Context` / `on_error` integration
    ├── source_locations.rs# `#[track_caller]` `file`/`line` capture and OTel JSON key tests
    ├── trace_context.rs   # W3C `traceparent`, `TraceState`, span nesting, and field precedence
    └── writer_exporter.rs # `WriterExporter` formatting, error propagation, and flush tests
```

All integration tests are consolidated under `tests/suite/main.rs` so Cargo compiles a single test binary (faster link times and shared `common` helpers) rather than 11 separate binaries.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `tests/perf_bench.rs` (Lines 1–736)

- `#![forbid(unsafe_code)]`.
- Benchmarks (typically `#[ignore]`d or gated for manual perf runs):
  - Disabled-level gate latency (measures single `AtomicU64` reject).
  - Enabled dispatch into no-op exporter (measures `ArcSwap`, TLS `SeqBatch`, and 1-slot `Arc<Message>` recycler).
  - `Pretty` (plain & ANSI), `Json` (under `feature = "json"`), and `Postcard` encoding throughput with `EncodeScratch` reuse.
  - Multi-threaded `ConsoleExporter` / `SharedQueue` throughput and contention across shards.
  - `LogSampler` steady-state hashing and CAS rate limiting.
  - `Span::enter` / `Span::record` and multi-layer `Bindings` merge overhead.

### 2.2 `tests/suite/main.rs` (Lines 1–21) & `common.rs` (Lines 1–123)

- `main.rs`: declares `#![forbid(unsafe_code)]` and mounts all 11 test submodules (`file_reopen`, `instrument`, `queue_races` gated `#[cfg(not(target_arch = "wasm32"))]`).
- `common.rs`: provides `CapturingExporter` (collects `Vec<Arc<Message>>` behind a `Mutex`), `FailingExporter`, and temp-dir / `FormatOptions` builders.

### 2.3 Focused Integration Suites

- **`decode_budgets.rs` (361 lines)**: Verifies `message/decode.rs` rejects oversized strings (`> 16 KiB`), keys (`> 128 B`), file paths (`> 1024 B`), arrays (`> 64`), objects (`> 64`), bindings (`> 64`), args (`> 32`), nesting depth (`> 16`), aggregate total bytes (`> 64 KiB`), and unknown JSON map fields attempting to bypass `MAX_LOG_TOTAL_BYTES`.
- **`file_reopen.rs` (257 lines)**: Verifies `FileExporter` size/time rotation, `max_files` pruning, atomic hard-link archiving, `reopen()` after external file rename/unlink, lazy worker non-spawning on unused drop, and symlink/FIFO rejection via `cordis-fs`.
- **`instrument.rs` (102 lines)**: Uses `tokio::test` to verify `Future::instrument(span)` preserves span context across `.await` yield points and concurrent `tokio::join!` / `tokio::spawn` tasks without leaking TLS state.
- **`queue_races.rs` (363 lines)**: Stress-tests `sink/native.rs` `SharedQueue` with concurrent producers under `BackpressureMode::Lossy` and `Block`, verifying `dropped_count()`, `reclaim_to_global`, write coalescing, `flush()` barrier semantics, and clean `shutdown()`.
- **`sampling.rs` (788 lines)**: Verifies `LogSampler` `initial`/`thereafter` counts, exact periodicity past `COUNT_MASK` (1M+ hits), `min_level` exemption for `Error`/`Warn`, 2-way set saturation fail-open, `tick_ms == 0` / extreme timestamps, and backward clock skew non-reset.
- **`service_runtime.rs` (308 lines)**: Verifies `LoggerService` registration in `cordis_core::Context`, `CallableService` invocation (`std:logger`), `LoggerIntercept` overrides, `on_error` hook realm filtering, hyphenated fiber names, and `IN_ERROR_LOG` re-entrancy guard.
- **`source_locations.rs` (252 lines)**: Verifies `#[track_caller]` captures exact caller file/line only when `capture_source` is enabled, renders `file:line` in Pretty format, and emits OTel `code.file.path` / `code.line.number` in JSON format.
- **`trace_context.rs` (483 lines)**: Verifies W3C `traceparent` parsing/rejection (all-zero IDs, version `ff`, uppercase hex), `TraceState` grammar/32-entry limit/prepending, nested `Span` parent-child linkage, `Span::record` dynamic snapshots, `SpanEvents` (`NEW`/`ENTER`/`EXIT`/`CLOSE`) timing, and 4-level field precedence (`outer span < inner span < logger child < per-call overlay`).
- **`writer_exporter.rs` (234 lines)**: Verifies `WriterExporter` formatting across `Pretty`/`Json`/`Postcard`, `ErrorSlot` reporting on write failures, and `flush()`/`shutdown()`.

### 2.4 `tests/suite/logger.rs` (Lines 1–6,017)

Comprehensive legacy + regression test suite covering:
- `LogLevelFilter` parsing (`parse_strict` rejecting `254`/`255`, `off`/`silent`, `::` and `:` prefix inheritance, empty-key `""` matching `":foo"`).
- `LogValue` conversions, `Display` depth cap, `Bindings` layer merge and equality.
- `Pretty` escaping (C0, C1, DEL, `\x1b`, Bidi overrides, `U+2028`/`U+2029`) and `Json` RFC 8259 `\uXXXX` escaping and non-finite float handling.
- `RingBuffer` count/byte eviction and oversized single-message skip.
- `ExporterStatus` failure suppression and recovery notices.
- TLS `Arc<Message>` recycling (`PtrObs`, `ZeroRetainExporter`), `SeqBatch` invalidation on `err_epoch`, and Postcard wire round-trips (`MaliciousWire`).

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Monolithic 6,017-line test file (`tests/suite/logger.rs`)**
   - `tests/suite/logger.rs` mixes unit/integration tests for formatting, level filtering, ring buffer, TLS recycling, exporter status, and wire decoding into a single 6,017-line file, re-declaring local test doubles (`ZeroRetainExporter`, `PtrObs`, `CountExp`, `MaliciousWire`, `make_nested_arr`) that duplicate `common.rs`, `decode_budgets.rs`, and `service_runtime.rs`.
   - **Recommendation**: Split `tests/suite/logger.rs` into domain-focused modules (`level_filter.rs`, `formatting.rs`, `ring_buffer.rs`, `dispatch_pool.rs`) and hoist shared test doubles into `tests/suite/common.rs`.

2. **Duplicate test & helper in `tests/suite/sampling.rs`**
   - Contains two nearly identical test functions (`tick_ms_zero_and_extreme_timestamps_handled_gracefully` and `tick_ms_zero_and_extreme_timestamps`) and two identical local `CountingExporter` structs.
   - **Recommendation**: Merge the two overlapping timestamp-edge-case tests into one parameterized test and reuse a single `CountingExporter` from `common.rs`.
