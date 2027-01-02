# `cordis-package-sdk` — Line-by-Line Reference & Bloat Audit

This reference documents `crates/cordis-package-sdk/` (38 files — 28 files in `src/`, 8 files in `tests/`, plus `Cargo.toml` and `README.md`), the `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for writing sandboxed Cordis plugins targeting `cordis:plugin@1.0.0`, `wasi:http/proxy@0.2.0` (with radix `Router`, typed extractors, middleware, `http` crate interop, and streaming SSE), and WASI Cloud (`wasi:keyvalue`, `wasi:config`, `wasi:logging`, `wasi:otel/{tracing,metrics,logs}`, `wasi:blobstore`, `wasi:messaging`, `wasi:secrets`, `wasi:sql`).

## Detailed Reference Index

- [Core, Host Bridge, Plugin Lifecycle, Runtime & Config](./cordis-package-sdk/core-and-config.md) — `Cargo.toml`, `README.md`, `src/lib.rs`, `src/host.rs`, `src/plugin.rs`, `src/runtime.rs`, `src/config.rs`
- [Built-in Host Service RPC Clients](./cordis-package-sdk/rpc.md) — `src/rpc/{mod.rs,kv.rs,logger.rs,http.rs}`
- [WASI HTTP & WASI Cloud Wrappers](./cordis-package-sdk/wasi.md) — `src/wasi_http/{mod,error,extensions,extract,http_interop,transport}.rs`, `src/wasi_http/router/{mod,normalize,sse,trie}.rs`, `src/wasi_cloud/{mod,blob,config,kv,logging,messaging,otel,secrets,sql}.rs`
- [Test Suite & Benchmarks](./cordis-package-sdk/tests.md) — `tests/perf_bench.rs`, `tests/router_*.rs`, `tests/suite/{main,wire_and_config,runtime_and_rpc,wasi_wrappers}.rs`

---

## Part 1 — Directory, File & Branch Hierarchy + Host/Guest Communication

### Directory & File Hierarchy

```text
crates/cordis-package-sdk/
├── Cargo.toml                      # Crate manifest, feature gates (std, runtime, ssr, json, http, wasi-http, wasi-cloud), unsafe_code="deny"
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
│   │   ├── logger.rs               # logger free functions, formatted logging helpers/macros + scoped Logger with size_hint DoS guard
│   │   └── http.rs                 # http free functions + RAII HttpResponseStream / HttpRequestStream
│   ├── wasi_http/
│   │   ├── mod.rs                  # wit_bindgen wasi:http@0.2.0 proxy, Method/Scheme, Request/Response, IntoResponse, HttpHandler, export macros
│   │   ├── error.rs                # 39-variant ErrorCode, HttpError, sanitized to_response(), IntoErrorResponse
│   │   ├── extensions.rs           # Type-erased Extensions map attached to requests/responses
│   │   ├── extract.rs              # Typed extractors (Postcard, Query, Path, State, Extension, Headers, FromRef, FromRequest, Handler<T, S>) with sanitized 500 on missing Extension
│   │   ├── http_interop.rs         # [cfg(feature = "http")] Bidirectional conversion between ::http::HeaderMap/Request/Response and SDK types
│   │   ├── transport.rs            # IncomingBodyStream, OutgoingBodyWriter, ResponseWriter, PendingOutgoingResponse, poll_ready/wait_any/wait_all
│   │   └── router/                 # Split radix Router, middleware, and SSE streaming subsystem
│   │       ├── mod.rs              # Router<S>, Params, Next<'a, S>, middleware chain (incl. wasm32 streaming routes with middleware)
│   │       ├── normalize.rs        # Path normalization & percent-decoding helpers
│   │       ├── sse.rs              # Body, Event, Sse, SseWriter, EVENT_STREAM_CONTENT_TYPE (with WHATWG bare-CR \r line-splitting fix)
│   │       └── trie.rs             # Compressed radix trie matcher for static, param, and wildcard routes
│   └── wasi_cloud/                 # Split WASI Cloud guest wrappers (wit_bindgen wasi-cloud-sdk)
│       ├── mod.rs                  # WIT bindings & submodule re-exports
│       ├── blob.rs                 # wasi:blobstore (64 KiB chunk streaming & single-chunk io::Write)
│       ├── config.rs               # wasi:config/store@0.2.0-rc.1
│       ├── kv.rs                   # wasi:keyvalue/{store,atomics,batch}@0.2.0-draft2
│       ├── logging.rs              # wasi:logging/logging@0.1.0-draft
│       ├── messaging.rs            # wasi:messaging producer/consumer wrappers
│       ├── otel.rs                 # wasi:otel/{tracing,metrics,logs}@0.2.0-rc.2 (SpanGuard, metrics, logs)
│       ├── secrets.rs              # wasi:secrets wrappers (zeroizing invalid UTF-8 secret buffers on error)
│       └── sql.rs                  # wasi:sql typed query/exec/transaction guest wrappers
└── tests/
    ├── perf_bench.rs               # #[ignore] performance benchmark suite
    ├── router_and_query.rs         # Router, middleware, extractors, and query/path parameter tests
    ├── router_differential_oracle.rs # Differential oracle verifying radix trie routing against reference linear matcher
    ├── router_streaming_sse_and_hardening.rs # Streaming routes + middleware, SSE bare-CR handling, Extension 500 sanitization, hardening tests
    └── suite/
        ├── main.rs                 # cfg_val! macro, ResetGuard mutex, shared test helpers
        ├── wire_and_config.rs      # Codec bounds, DTO round-trips, RFC 9110 validation, WIT/example sync, flat_wire DoS tests
        ├── runtime_and_rpc.rs      # Callback routing, borrowed-tuple postcard parity, native stubs, macros, SSR callbacks
        └── wasi_wrappers.rs        # WASI HTTP builders/trailers/HEAD/error sanitization, JSON helpers, WASI Cloud (incl. secrets/sql) & OTel tests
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
3. **WASI Cloud (`src/wasi_cloud/`)**:
   - Guest -> Host imports for `wasi:keyvalue/{store,atomics,batch}@0.2.0-draft2`, `wasi:config/store@0.2.0-rc.1`, `wasi:logging/logging@0.1.0-draft`, `wasi:otel/{tracing,metrics,logs}@0.2.0-rc.2`, `wasi:blobstore`, `wasi:messaging`, `wasi:secrets` (zeroizing invalid UTF-8 secret buffers on error), `wasi:sql`, and `wasi:clocks/wall-clock@0.2.0`.

---

## Part 2 — Workspace Interconnections & Design Rationale

### Cross-Crate Consumers

- **`crates/cordis-package-wasm/tests/e2e_guest`**: Compiles a real `wasm32-wasip2` guest component using `cordis_package_sdk::prelude::*` (`plugin!`, `rpc::*`, `wasi_http`, `wasi_cloud`) to test the host runtime end-to-end.
- **`examples/wasm-plugin` & `examples/wasmtime-plugin`**: Example guest plugins using `cordis_package_sdk::prelude::*`.
- **`crates/cordis-cli`**: Scaffolds new Rust plugins referencing `cordis-package-sdk` (`templates/plugin.rs`, `src/scaffold/`).
- **Upstream Dependencies**: Depends on `cordis-package-wasm` (`default-features = false`, wire-only `no_std` slice) and `cordis-integrity` (`default-features = false`, `HeapTable`, `fxhash`, `config_de`, bounded `postcard` codec).

### Key Design Rationales

- **`no_std` + `alloc` & Binary Size**: Uses `cordis_integrity::HeapTable` with `fxhash` (seed 0) instead of `std::collections::HashMap` to avoid SipHash codegen and OS RNG imports in Wasm components; uses `#[cold]` error formatters and declarative macros (`rpc_fns!`, `callback_wrappers!`, `define_wasi_error_code!`) to keep Wasm binary size small.
- **`unsafe_code` Policy**: `forbid(unsafe_code)` on all non-`wasm32` and wire-only builds; `deny(unsafe_code)` on `wasm32` with `#[allow(unsafe_code)]` scoped strictly to the three `wit_bindgen::generate!` modules (`src/lib.rs`, `src/wasi_http/mod.rs`, `src/wasi_cloud/mod.rs`).
- **Resource & Memory Safety**:
  - `FlatArena` / `SmallBuf` in `src/config.rs` decodes `WireConfigValue` bytes with zero heap allocations for small configs while enforcing input-byte budgets against varint length bombs.
  - `IncomingBodyStream` and `OutgoingBodyWriter` enforce WASI Preview 2 child-before-parent drop ordering (`InputStream` before `IncomingBody::finish`, `OutputStream` before `OutgoingBody::finish`).
  - `HttpError::to_response()` sanitizes internal error details so guest failures never leak internal host/DB details to HTTP callers.

---

## Part 3 — Exaggerated / Redundant Code Findings

All three findings from the initial audit have been resolved on `main`:

- **Resolved**: Extracted `SmallBuf::try_fill` in `src/config.rs` (eliminating the duplicated inline-vs-heap collection loop across `ArraySeed` and `ObjectSeed`), deleted the redundant `map_error_code` wrapper in `src/wasi_http/transport.rs`, and removed the dead non-`wasm32` `stream_open`/`body_open` fields and tautological `debug_assert!` from `IncomingBodyStream`.
- No active production bloat findings remain in `crates/cordis-package-sdk/`.
