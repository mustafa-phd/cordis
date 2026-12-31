# `cordis-package-sdk` — Line-by-Line Reference & Bloat Audit

This reference documents `crates/cordis-package-sdk/`, the `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for writing sandboxed Cordis plugins targeting `cordis:plugin@1.0.0`, `wasi:http/proxy@0.2.0`, and WASI Cloud (`wasi:keyvalue`, `wasi:config`, `wasi:logging`, `wasi:otel/tracing`).

## Detailed Reference Index

- [Core, Host Bridge, Plugin Lifecycle, Runtime & Config](./cordis-package-sdk/core-and-config.md) — `Cargo.toml`, `README.md`, `src/lib.rs`, `src/host.rs`, `src/plugin.rs`, `src/runtime.rs`, `src/config.rs`
- [Built-in Host Service RPC Clients](./cordis-package-sdk/rpc.md) — `src/rpc/{mod.rs,kv.rs,logger.rs,http.rs}`
- [WASI HTTP & WASI Cloud Wrappers](./cordis-package-sdk/wasi.md) — `src/wasi_http/{mod.rs,error.rs,transport.rs}`, `src/wasi_cloud.rs`
- [Test Suite & Benchmarks](./cordis-package-sdk/tests.md) — `tests/perf_bench.rs`, `tests/suite/{main.rs,wire_and_config.rs,runtime_and_rpc.rs,wasi_wrappers.rs}`

---

## Part 1 — Directory, File & Branch Hierarchy + Host/Guest Communication

### Directory & File Hierarchy

```text
crates/cordis-package-sdk/
├── Cargo.toml                      # Crate manifest, feature gates (std, runtime, ssr, json, wasi-http, wasi-cloud), unsafe_code="deny"
├── README.md                       # Guest SDK quick-start and feature table
├── src/
│   ├── lib.rs                      # Crate attributes, impl_status_predicates!, wit_bindgen cordis:plugin@1.0.0, re-exports, prelude
│   ├── host.rs                     # Included via #[path = "host.rs"] in runtime.rs; wasm32 WIT import shim vs native error stubs
│   ├── plugin.rs                   # ConfigEncoding, CordisPlugin trait, __apply_trait_plugin, export_plugin!, plugin!
│   ├── runtime.rs                  # Thread-local RuntimeState (HeapTable/PairKey), event/callback/service dispatch, disposers, ServiceRouter
│   ├── config.rs                   # decode_wire_config + runtime flat_wire zero-copy FlatArena/SmallBuf postcard deserializer
│   ├── rpc/
│   │   ├── mod.rs                  # rpc_fns!/callback_wrappers! macros; fs, timer, env, variables, server, ssr RPC clients
│   │   ├── kv.rs                   # kv free functions + scoped KvStore handle (postcard/UTF-8/CAS/batch)
│   │   ├── logger.rs               # logger free functions + scoped Logger with size_hint DoS guard
│   │   └── http.rs                 # http free functions + RAII HttpResponseStream / HttpRequestStream
│   ├── wasi_http/
│   │   ├── mod.rs                  # wit_bindgen wasi:http@0.2.0 proxy, Method/Scheme, Request/Response, IntoResponse, HttpHandler, export macros
│   │   ├── error.rs                # 39-variant ErrorCode, HttpError, sanitized to_response(), IntoErrorResponse
│   │   └── transport.rs            # IncomingBodyStream, OutgoingBodyWriter, ResponseWriter, PendingOutgoingResponse, poll_ready/wait_any/wait_all
│   └── wasi_cloud.rs               # wit_bindgen wasi-cloud-sdk; kv, config, logging, tracing (OTel SpanGuard)
└── tests/
    ├── perf_bench.rs               # 19-case #[ignore] performance benchmark suite
    └── suite/
        ├── main.rs                 # cfg_val! macro, ResetGuard mutex, shared test helpers
        ├── wire_and_config.rs      # Codec bounds, DTO round-trips, RFC 9110 validation, WIT/example sync, flat_wire DoS tests
        ├── runtime_and_rpc.rs      # Callback routing, borrowed-tuple postcard parity, native stubs, macros, SSR callbacks
        └── wasi_wrappers.rs        # WASI HTTP builders/trailers/HEAD/error sanitization, JSON helpers, WASI Cloud & OTel tracing tests
```

### Host <-> Guest Communication Channels

1. **`cordis:plugin@1.0.0` Byte-Bus (`src/lib.rs:28-33`, `src/host.rs`, `src/plugin.rs`, `src/runtime.rs`)**:
   - **Host -> Guest exports**: `apply(config: list<u8>)`, `on-event(topic, payload)`, `on-call(service, method, payload)`, `dispose()`. Wired by `export_plugin!` / `plugin!` to `CordisPlugin` and thread-local `RUNTIME` dispatch tables.
   - **Guest -> Host imports**: `log(level, message)`, `subscribe(topic)`, `emit(topic, payload)`, `provide(service)`, `call(service, method, payload)`.
   - **Framing**: Raw `postcard` v1 frames bounded by `DEFAULT_MAX_WIRE_PAYLOAD_BYTES` (1 MiB) and `DEFAULT_MAX_WIRE_DEPTH` (128). Request framing uses stack-fast-path `with_encoded_bounded` + zero-copy borrowed tuples / `*RequestRef` structs (`BorrowedBytes`, `BorrowedStrSlice`) to avoid heap allocations on the guest side.
   - **Built-in Host Services (`src/rpc/`)**: `fs`, `http`, `timer`, `logger`, `env`, `variables`, `kv`, `server` (including host->guest route/stream callbacks), and `ssr` (head hooks, slot providers, template helpers, fragment/template rendering).
2. **`wasi:http/proxy@0.2.0` (`src/wasi_http/`)**:
   - **Host -> Guest**: `wasi:http/incoming-handler::handle(IncomingRequest, ResponseOutparam)` wired by `export_http_handler!` / `http_handler!` (buffered `HttpHandler`) or `export_streaming_http_handler!` / `streaming_http_handler!` (`StreamingHttpHandler`).
   - **Guest -> Host**: `wasi:http/outgoing-handler::handle(OutgoingRequest, Option<RequestOptions>)` + `wasi:io/poll::poll` for concurrent outbound fan-in (`start_request`, `poll_ready`, `wait_any`, `wait_all`).
3. **WASI Cloud (`src/wasi_cloud.rs`)**:
   - Guest -> Host imports for `wasi:keyvalue/{store,atomics,batch}@0.2.0-draft2`, `wasi:config/store@0.2.0-rc.1`, `wasi:logging/logging@0.1.0-draft`, `wasi:otel/tracing@0.2.0-rc.2`, and `wasi:clocks/wall-clock@0.2.0`.

---

## Part 2 — Workspace Interconnections & Design Rationale

### Cross-Crate Consumers

- **`crates/cordis-package-wasm/tests/e2e_guest`**: Compiles a real `wasm32-wasip2` guest component using `cordis_package_sdk::prelude::*` (`plugin!`, `rpc::*`, `wasi_http`, `wasi_cloud`) to test the host runtime end-to-end.
- **`examples/wasm-plugin` & `examples/wasmtime-plugin`**: Example guest plugins using `cordis_package_sdk::prelude::*`.
- **`crates/cordis-cli`**: Scaffolds new Rust plugins referencing `cordis-package-sdk` (`templates/plugin.rs`, `src/scaffold.rs`).
- **Upstream Dependencies**: Depends on `cordis-package-wasm` (`default-features = false`, wire-only `no_std` slice) and `cordis-integrity` (`default-features = false`, `HeapTable`, `fxhash`, `config_de`, bounded `postcard` codec).

### Key Design Rationales

- **`no_std` + `alloc` & Binary Size**: Uses `cordis_integrity::HeapTable` with `fxhash` (seed 0) instead of `std::collections::HashMap` to avoid SipHash codegen and OS RNG imports in Wasm components; uses `#[cold]` error formatters and declarative macros (`rpc_fns!`, `callback_wrappers!`, `define_wasi_error_code!`) to keep Wasm binary size small.
- **`unsafe_code` Policy**: `forbid(unsafe_code)` on all non-`wasm32` and wire-only builds; `deny(unsafe_code)` on `wasm32` with `#[allow(unsafe_code)]` scoped strictly to the three `wit_bindgen::generate!` modules (`src/lib.rs:30`, `src/wasi_http/mod.rs:34`, `src/wasi_cloud.rs:8`).
- **Resource & Memory Safety**:
  - `FlatArena` / `SmallBuf` in `src/config.rs` decodes `WireConfigValue` bytes with zero heap allocations for small configs while enforcing input-byte budgets against varint length bombs.
  - `IncomingBodyStream` and `OutgoingBodyWriter` enforce WASI Preview 2 child-before-parent drop ordering (`InputStream` before `IncomingBody::finish`, `OutputStream` before `OutgoingBody::finish`).
  - `HttpError::to_response()` sanitizes internal error details so guest failures never leak internal host/DB details to HTTP callers.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Stale & Incomplete `README.md` API Surface** — `crates/cordis-package-sdk/README.md:18-19`
   - **Finding**: Line 18 documents `Router` and `StreamingRouter` under `wasi-http`, neither of which exists in `src/wasi_http/`. Line 19 omits `wasi_cloud::tracing` (`wasi:otel/tracing@0.2.0-rc.2`), which occupies 396 lines of `src/wasi_cloud.rs:252-647`.
   - **Recommendation**: Update `README.md` to list the actual `wasi_http` exports (`HttpHandler`, `StreamingHttpHandler`, `ResponseWriter`, `PendingOutgoingResponse`, `wait_any`/`wait_all`, etc.) and add `wasi:otel/tracing` to the `wasi-cloud` row.

2. **Duplicated Inline-vs-Heap Collection Loop in `flat_wire`** — `crates/cordis-package-sdk/src/config.rs:250-264` & `322-338`
   - **Finding**: `ArraySeed::visit_seq` and `ObjectSeed::visit_seq` repeat the exact same `if len <= INLINE_CAP { reserve_slots + indexed set loop } else { Vec::with_capacity(len.min(MAX_PREALLOC_CAP)) + push loop + extend_from_slice }` boilerplate.
   - **Recommendation**: Add a generic `SmallBuf::try_fill<E>(&mut self, len: usize, default: T, mut next: impl FnMut() -> Result<T, E>) -> Result<Option<usize>, E>` helper and call it from both visitors.

3. **Redundant One-Line Forwarding Wrapper in `wasi_http/transport.rs`** — `crates/cordis-package-sdk/src/wasi_http/transport.rs:232-234`
   - **Finding**: `fn map_error_code(code: &types::ErrorCode) -> HttpError { map_wit_error_code(code) }` adds an unnecessary indirection around `map_wit_error_code`, which is already in scope via `super::*` (`src/wasi_http/mod.rs:11`).
   - **Recommendation**: Delete `map_error_code` and call `map_wit_error_code` directly at the 5 call sites in `transport.rs`.

4. **Dead Native Handle-Tracking Fields & Tautological `debug_assert!` in `IncomingBodyStream`** — `crates/cordis-package-sdk/src/wasi_http/transport.rs:44-45, 433-441, 459-463`
   - **Finding**: On non-`wasm32` targets, `IncomingBodyStream` stores `stream_open: bool` and `body_open: bool`, which are never read anywhere except in `close_handles()`, where `debug_assert!(!self.stream_open, ...)` is immediately preceded by `if self.stream_open { self.stream_open = false; }` (making the assertion tautologically true).
   - **Recommendation**: Remove `stream_open`, `body_open`, `close_handles()`, and the native `Drop` impl for `IncomingBodyStream`.
