# `cordis-package-sdk` — Core, Host Bridge, Plugin Lifecycle, Runtime & Config

This document provides the line-by-line reference for the core guest runtime and configuration decoding modules of `crates/cordis-package-sdk/`.

Files covered:

- `crates/cordis-package-sdk/Cargo.toml`
- `crates/cordis-package-sdk/README.md`
- `crates/cordis-package-sdk/src/lib.rs`
- `crates/cordis-package-sdk/src/host.rs`
- `crates/cordis-package-sdk/src/plugin.rs`
- `crates/cordis-package-sdk/src/runtime.rs`
- `crates/cordis-package-sdk/src/config.rs`

---

## `Cargo.toml`

- **Package**: `cordis-package-sdk` — `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for writing sandboxed Cordis plugins (inherits workspace `version`, `edition`, `rust-version`, `license`, `repository`).
- **Features** (`Cargo.toml:10-17`):
  - `default = ["runtime", "std"]`
  - `std = ["cordis-package-wasm/std", "serde_json?/std"]`
  - `runtime = ["std", "dep:wit-bindgen"]` — enables `plugin`, `rpc`, `runtime`, `prelude`, `wit`, and `config::flat_wire`.
  - `ssr = ["cordis-package-wasm/ssr"]` — re-exports `wire::services::ssr`.
  - `json = ["dep:serde_json"]` — enables `wasi_http::Json<T>` and JSON helpers on `Request`/`Response`.
  - `wasi-http = ["dep:wit-bindgen"]` — enables `wasm32` `wasi:http@0.2.0` WIT bindings and handler export macros.
  - `wasi-cloud = ["dep:wit-bindgen"]` — enables `wasm32` `wasi:config`, `wasi:keyvalue`, `wasi:logging`, and `wasi:otel/tracing` WIT bindings.
- **Dependencies** (`Cargo.toml:19-30`):
  - `cordis-integrity` (`default-features = false`) — `HeapTable`, `fxhash`, `config_de`, bounded `postcard` codec.
  - `cordis-package-wasm` (`default-features = false`) — shared wire types (`wire::codec`, `wire::config`, `wire::fs`, `wire::services`).
  - `form_urlencoded` — query-string parsing in `wasi_http::Request`.
  - `serde` — `Serialize`/`Deserialize` traits.
  - `serde_json` (optional, gated by `json`).
  - `wit-bindgen` (optional, `[target.'cfg(target_arch = "wasm32")'.dependencies]` only) — generates Component Model bindings exclusively for `wasm32` targets so host-side `cargo test` compiles without `wit-bindgen`.
  - `[dev-dependencies]`: `postcard`.
- **Lints** (`Cargo.toml:32-40`):
  - Sets `unsafe_code = "deny"` and `unreachable_pub = "warn"` instead of inheriting workspace `unsafe_code = "forbid"` because `wit_bindgen::generate!` emits FFI glue requiring `#[allow(unsafe_code)]` on `wasm32`.

---

## `README.md`

- High-level overview of `cordis-package-sdk`, showing a `cordis:plugin@1.0.0` `plugin!` macro example, a `wasi:http/proxy@0.2.0` `http_handler!` example, and a feature flag table.
- **Documentation drift / discrepancy**: `README.md:18` claims the `wasi-http` feature provides `Router` and `StreamingRouter` (`Request, Response, Router, StreamingRouter, HttpError, Json, outbound::send`), neither of which exists in `src/wasi_http/`. Meanwhile `wasi-cloud` (`README.md:19`) omits `wasi_cloud::tracing` (`src/wasi_cloud.rs:252-647`).

---

## `src/lib.rs`

### Crate Attributes & Internal Macros

- **Lines 2-4**:
  - `#![cfg_attr(not(feature = "std"), no_std)]` — allows pure `no_std` + `alloc` builds (e.g., wire-only or `wasi-http`/`wasi-cloud` without `runtime`/`std`).
  - `#![cfg_attr(not(all(target_arch = "wasm32", any(feature = "runtime", feature = "wasi-http", feature = "wasi-cloud"))), forbid(unsafe_code))]` and `#![cfg_attr(all(target_arch = "wasm32", any(feature = "runtime", feature = "wasi-http", feature = "wasi-cloud")), deny(unsafe_code))]` — enforces `forbid(unsafe_code)` everywhere except `wasm32` builds that invoke `wit_bindgen::generate!`, where `deny` permits localized `#[allow(unsafe_code)]` on the generated `wit` modules only.
- **Line 5**: `extern crate alloc;` — makes `alloc` collections/strings available under `no_std`.
- **Lines 6-18**: `macro_rules! impl_status_predicates!($field:ident)` — generates `pub const fn is_success(&self) -> bool` (`200..300`), `is_client_error(&self) -> bool` (`400..500`), and `is_server_error(&self) -> bool` (`500..600`). Used by `wasi_http::Response` and `wasi_http::StreamingResponse` to avoid duplicating HTTP status classification.

### Modules & WIT Generation

- **Lines 19-27**: Declares `pub mod config`, `#[cfg(feature = "runtime")] mod plugin`, `#[cfg(feature = "runtime")] pub mod rpc`, `#[cfg(feature = "runtime")] pub mod runtime`, `pub mod wasi_cloud`, `pub mod wasi_http`.
- **Lines 28-33**: `#[cfg(all(feature = "runtime", target_arch = "wasm32"))] #[doc(hidden)] #[allow(unsafe_code)] pub mod wit` — invokes `wit_bindgen::generate!` against `../cordis-package-wasm/wit/plugin.wit`, world `"plugin"`, exporting the macro `export_wit_plugin`. Used by `src/host.rs` (imports) and `export_plugin!` in `src/plugin.rs` (exports).

### Re-exports & `prelude`

- **Lines 34-54**: Flat re-exports of `alloc` primitives (`BTreeMap`, `format`, `String`, `ToString`, `vec`, `Vec`), codec symbols (`DEFAULT_MAX_WIRE_DEPTH`, `DEFAULT_MAX_WIRE_PAYLOAD_BYTES`, `GuestError`, `decode`, `decode_bounded`, `decode_bounded_with_depth`, `encode`, `encode_bounded`), config symbols (`ConfigFieldSchema`, `ConfigFieldType`, `ConfigSchema`, `MAX_CONFIG_DECODE_DEPTH`, `WireConfigValue`), `cordis_package_wasm::wire::{codec, fs, services}`, `plugin` (`__apply_trait_plugin`, `ConfigEncoding`, `CordisPlugin`), `rpc` helpers (`HttpRequestStream`, `HttpResponseStream`, `KvStore`, `Logger`), `runtime` functions/types (`ServiceRouter`, `call`, `call_raw`, `debug`, `emit`, `emit_raw`, `error`, `info`, `log`, `on`, `on_dispose`, `on_raw`, `provide`, `register_callback`, `register_callback_raw`, `trace`, `unregister_callback`, `warn`), `serde::{Deserialize, Serialize}`, `HostLogLevel`, server HTTP streaming envelopes (`HttpRequestBodyCloseRequest`, `HttpRequestBodyCloseResponse`, `HttpRequestBodyReadRequest`, `HttpRequestBodyReadResponse`, `HttpRequestEnvelope`, `HttpResponseEnvelope`, `HttpStreamingRequestEnvelope`, `POSTCARD_CONTENT_TYPE`), optional `ssr`, and all `SERVICE_*` constants and service submodules (`env`, `http`, `kv`, `logger`, `server`, `timer`, `variables`).
- **Lines 55-70**: `#[cfg(feature = "runtime")] pub mod prelude` — single glob-import (`use cordis_package_sdk::prelude::*;`) used by `examples/wasm-plugin`, `examples/wasmtime-plugin`, `crates/cordis-package-wasm/tests/e2e_guest`, and `crates/cordis-cli` templates (`templates/plugin.rs`).

---

## `src/host.rs`

Included as `#[path = "host.rs"] mod host;` from `src/runtime.rs:2-3` so its visibility is restricted to `crate::runtime`.

### Symbols & Conditional Compilation

- **`#[cfg(target_arch = "wasm32")] mod imp`** (`src/host.rs:1-16`):
  - Re-exports `call`, `emit`, `provide`, `subscribe` directly from `crate::wit::cordis::plugin::host`.
  - `fn log(level: HostLogLevel, message: &str)` (`src/host.rs:5-15`): maps `cordis_package_wasm::wire::services::logger::HostLogLevel` variants (`Trace`, `Debug`, `Info`, `Warn`, `Error`) 1-to-1 to generated WIT `wit_host::Level` variants and calls `wit_host::log(l, message)`.
- **`#[cfg(not(target_arch = "wasm32"))] mod imp`** (`src/host.rs:17-36`):
  - `fn unsupported<T>() -> Result<T, String>` (`src/host.rs:20-22`): returns `Err("cordis:plugin/host@1.0.0 is only available on wasm32 targets")`.
  - `fn log`, `fn subscribe`, `fn emit`, `fn provide`, `fn call`: native stubs (`log` is a no-op; the remaining four return `unsupported()`).
- **Line 37**: `pub(super) use imp::{call, emit, log, provide, subscribe};`.

### Rationale

Isolating the `wasm32` vs native split in a single thin module lets plugin authors and the SDK test suite (`tests/suite/runtime_and_rpc.rs`) compile and unit-test dispatch logic on native targets while keeping zero overhead on `wasm32`.

---

## `src/plugin.rs`

Compiled when `feature = "runtime"`. Implements the guest plugin lifecycle trait, configuration decoding dispatch, and WIT export macros.

### Imports (`src/plugin.rs:1-3`)

- `crate::codec::GuestError`, `crate::config::{self, WireConfigValue}`, `crate::{String, Vec, format, runtime}`.

### Symbols

- **`pub enum ConfigEncoding`** (`src/plugin.rs:5-11`):
  - `Wire` (default) — decodes non-empty `guest.apply` bytes as `WireConfigValue` (matches `cordis.yml` / `config_schema` host serialization).
  - `Raw` — decodes non-empty `guest.apply` bytes directly as raw positional `postcard` for `Self::Config`.
- **`pub trait CordisPlugin`** (`src/plugin.rs:13-26`):
  - `type Config: serde::de::DeserializeOwned;`
  - `const CONFIG_ENCODING: ConfigEncoding = ConfigEncoding::Wire;`
  - `fn apply(config: Self::Config) -> Result<(), String>;`
  - Default `fn on_event(topic: &str, payload: &[u8]) -> Result<(), String>` -> delegates to `runtime::dispatch_event`.
  - Default `fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String>` -> delegates to `runtime::dispatch_call`.
  - Default `fn dispose()` -> delegates to `runtime::run_disposers`.
- **`#[cold] fn fmt_cfg_err(e: &GuestError) -> String`** (`src/plugin.rs:27-30`): formats `"config decode failed: {e}"` out-of-line to keep the happy path compact.
- **`#[cold] fn apply_empty_fallback<P: CordisPlugin>() -> Result<(), String>`** (`src/plugin.rs:31-39`): fallback chain when empty config bytes cannot decode as an empty object — tries `runtime::decode_raw(&[])`, then `WireConfigValue::Null`, then `WireConfigValue::Array(Vec::new())`.
- **`#[inline] fn apply_empty_config<P: CordisPlugin>() -> Result<(), String>`** (`src/plugin.rs:40-48`): fast-path for zero-sized `Config` types (e.g., `()`) via `size_of::<P::Config>() == 0`, otherwise tries `config::decode_empty_object` before falling back to `apply_empty_fallback`.
- **`#[doc(hidden)] pub fn __apply_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<(), String>`** (`src/plugin.rs:49-60`): entry point invoked by `export_plugin!`. Routes empty slices to `apply_empty_config`, and non-empty slices according to `P::CONFIG_ENCODING` (`Wire` -> `config::decode_wire_config_bytes`, `Raw` -> `runtime::decode_raw`).
- **`#[macro_export] macro_rules! export_plugin!`** (`src/plugin.rs:61-79`): on `wasm32`, generates `mod __cordis_plugin_export` implementing `wit::exports::cordis::plugin::guest::Guest` for `__CordisGuest` and invokes `wit::export_wit_plugin!`. On non-`wasm32`, expands to nothing so plugin crates can still run native unit tests.
- **`#[macro_export] macro_rules! plugin!`** (`src/plugin.rs:80-95`): ergonomic shorthand over `CordisPlugin` + `export_plugin!` supporting:
  - `plugin!(apply_fn)` (`Config = ()`, `Wire`)
  - `plugin!(ConfigType, apply_fn [, dispose_fn])` (`Wire`)
  - `plugin!(raw ConfigType, apply_fn [, dispose_fn])` (`Raw`)
  - Note on line 88: when a custom `$dispose` function is provided, it runs `$dispose` first and then still calls `runtime::run_disposers()` so `on_dispose` callbacks registered during `apply` are never leaked.

### Workspace Usages

- `examples/wasm-plugin/src/lib.rs`, `examples/wasmtime-plugin/src/lib.rs`, `crates/cordis-package-wasm/tests/e2e_guest/src/lib.rs`, `crates/cordis-cli/templates/plugin.rs`, `crates/cordis-package-sdk/tests/suite/runtime_and_rpc.rs`.

---

## `src/runtime.rs`

Compiled when `feature = "runtime"`. Provides the thread-local guest event bus, callback/service dispatch tables, LIFO disposer registry, and `ServiceRouter`.

### Imports (`src/runtime.rs:2-9`)

- Local `mod host;` (`src/host.rs`).
- `crate::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError}`, `crate::{HostLogLevel, String, ToString, Vec, vec}`.
- `alloc::{boxed::Box, rc::Rc}`.
- `cordis_integrity::{HeapTable, codec::PostcardDecodeError, fxhash::fx_hash_str, fxhash::fx_hash_str_pair}`.
- `core::cell::{Cell, RefCell}`, `serde::{Serialize, de::DeserializeOwned}`.

### Internal Types & Helpers

- **Lines 10-13**: Type aliases `EventHandler`, `RpcHandler`, `CallbackHandler`, `DisposeCallback` (all `+ Send` for API forward-compatibility even though guest state is `thread_local!`).
- **`struct PairKey(Box<str>, usize)`** (`src/runtime.rs:14-24`): stores `(service, method)` concatenated into a single heap allocation with the split index `self.1 = a.len()`. `matches` checks lengths first, then compares the suffix (`method`, which varies more frequently across a service's methods) before the prefix (`service`). Avoids double allocation (`(Box<str>, Box<str>)`) and allows zero-allocation lookups by `(&str, &str)` via `fx_hash_str_pair`.
- **`struct StrTable<V>(HeapTable<Box<str>, V>)`** (`src/runtime.rs:25-43`): thin wrapper around `cordis_integrity::HeapTable` seeded with `0` (deterministic, no OS randomness needed in `wasm32` guests; avoids `std::collections::HashMap` SipHash overhead and binary bloat). Exposes `get`, `get_mut`, `upsert`.
- **Lines 44-63**: Codec helpers:
  - `#[cold] fn guest_err_str(e: &GuestError) -> String`
  - `pub(crate) fn decode_raw<T>(bytes: &[u8]) -> Result<T, PostcardDecodeError>` — uses `DEFAULT_MAX_WIRE_PAYLOAD_BYTES` (1 MiB) and `DEFAULT_MAX_WIRE_DEPTH` (128).
  - `pub(crate) fn decode_str<T>(bytes: &[u8]) -> Result<T, String>`
  - `fn encode_str<T>(value: &T) -> Result<Vec<u8>, String>`
  - `pub(crate) fn with_encoded<T, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError>` — stack-fast-path bounded encoding via `crate::codec::with_encoded_bounded` (zero heap allocation for small RPC requests).
- **`struct RuntimeState`** (`src/runtime.rs:64-74`) + **`thread_local!`** (`src/runtime.rs:75-82`):
  - `RUNTIME: RefCell<RuntimeState>` holds `event_handlers`, `callback_handlers`, `service_handlers`, and `disposers`.
  - `HAS_EVENTS: Cell<bool>` — fast-path flag checked by `dispatch_event` (`src/runtime.rs:162`) to avoid borrowing `RUNTIME` or hashing `topic` when no event listeners are registered.
  - `fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R`.

### Public API

- **Logging**:
  - `pub fn log(level: HostLogLevel, message: &str)` (`src/runtime.rs:83-85`)
  - `macro_rules! host_log_fns!` (`src/runtime.rs:120-123`) generates `pub fn trace`, `debug`, `info`, `warn`, `error`.
- **Events**:
  - `pub fn on<T, F>(topic: &str, handler: F) -> Result<(), GuestError>` (`src/runtime.rs:86-88`) — typed wrapper over `on_raw`.
  - `pub fn on_raw<F>(topic: &str, handler: F) -> Result<(), GuestError>` (`src/runtime.rs:124-132`) — calls `host::subscribe(topic)` first (so host rejection does not register a local orphan handler), appends `Rc<RefCell<EventHandler>>` to `event_handlers`, sets `HAS_EVENTS = true`.
  - `pub fn emit<T>(topic: &str, value: &T) -> Result<u32, GuestError>` (`src/runtime.rs:89-91`) — stack-encodes `value` and calls `host::emit`.
  - `pub fn emit_raw(topic: &str, payload: &[u8]) -> Result<u32, GuestError>` (`src/runtime.rs:92-94`).
  - `pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String>` (`src/runtime.rs:147-163`) — clones `Rc` handle(s) before dropping the `RUNTIME` borrow (allowing handlers to re-enter `on`/`emit`/`provide` safely), then uses `try_borrow_mut()` on each handler to detect and cleanly error on reentrant dispatch to the same handler instead of panicking.
- **RPC & Callbacks**:
  - `pub fn provide<F>(service: &str, handler: F) -> Result<(), GuestError>` (`src/runtime.rs:95-99`) — registers service with host via `host::provide` then inserts into `service_handlers`.
  - `pub fn register_callback<Req, Res, F>(service: &str, method: &str, handler: F)` (`src/runtime.rs:100-102`) and `register_callback_raw` (`src/runtime.rs:103-106`) — registers local `(service, method)` callbacks (used by `rpc::http`, host timer/server callbacks, etc.) without calling `host::provide`.
  - `pub fn unregister_callback(service: &str, method: &str) -> bool` (`src/runtime.rs:107-109`).
  - `pub fn call<Req, Res>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError>` (`src/runtime.rs:110-112`) and `call_raw` (`src/runtime.rs:113-116`).
  - `pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String>` (`src/runtime.rs:164-182`) — prioritizes exact `(service, method)` `callback_handlers` over whole-service `service_handlers`, drops the `RUNTIME` borrow before invoking, and guards against reentrant handler calls with `try_borrow_mut()`.
- **Lifecycle**:
  - `pub fn on_dispose<F>(cb: F)` (`src/runtime.rs:117-119`) — pushes disposer callback.
  - `pub fn run_disposers()` (`src/runtime.rs:183-187`) — resets `HAS_EVENTS = false`, takes the entire `RuntimeState` via `core::mem::take` (clearing all handler tables so disposers cannot trigger stale handlers), and executes disposers in **LIFO** (reverse registration) order.
- **`pub struct ServiceRouter`** (`src/runtime.rs:188-210`):
  - Builder over `StrTable<Box<CallbackHandler>>` with `new()`, `method()`, `method_raw()`, `dispatch()`, and `register(service)`. Used by guests to expose multi-method RPC services cleanly.

---

## `src/config.rs`

### Imports (`src/config.rs:2-7`)

- `cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeKind, deserialize_config_node}`.
- `cordis_package_wasm::wire::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError}`.
- Re-exports `cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue}`.

### Always-Available Symbols (`src/config.rs:8-40`)

- `const WIRE_OPTS: ConfigDecodeOptions` (`src/config.rs:8-9`): configures `MAX_CONFIG_DECODE_DEPTH` (32), `reject_non_finite_floats: true`, `check_ignored_depth: true`, `checked_int_narrowing: true`.
- `fn map_cfg_err(err: ConfigDecodeError) -> GuestError` (`src/config.rs:10-15`).
- `pub fn decode_wire_config<T: DeserializeOwned>(value: &WireConfigValue) -> Result<T, GuestError>` (`src/config.rs:17-19`) — adapts an owned `WireConfigValue` via `struct WireConfigNode<'a>(&'a WireConfigValue)` (`src/config.rs:20-40`) implementing `ConfigNode<'de>`.

### `#[cfg(feature = "runtime")] mod flat_wire` (`src/config.rs:41-405`)

Zero-copy, flat-arena `postcard` deserializer for `WireConfigValue` bytes used by `plugin::__apply_trait_plugin`.

- **Why it exists**: Deserializing `WireConfigValue` directly allocates a `String` for every key/string and a `Vec` for every array/object before immediately converting into `P::Config` and dropping the tree. `flat_wire` instead decodes `postcard` bytes into a flat arena (`FlatArena<'de>`) borrowing `&'de str` directly from the input buffer, with inline stack storage (`INLINE_CAP = 16`) so small plugin configs decode with **zero heap allocations**.
- **Security & DoS bounds**:
  - `remaining_budget: usize` initialized to `bytes.len()` — `ArraySeed` consumes `len` bytes (minimum 1 byte per element) and `ObjectSeed` consumes `len * 2` bytes (minimum 1 byte key + 1 byte value) before allocating, preventing malicious varint length prefixes from triggering OOM.
  - `MAX_PREALLOC_CAP = 64` caps initial `Vec::with_capacity`.
  - Dual depth tracking: `wire_depth` checked against `DEFAULT_MAX_WIRE_DEPTH` (128, incrementing by `+2` for `Array` and `+3` for `Object` to match `WireConfigValue`'s postcard container nesting) and `config_depth` checked against `MAX_CONFIG_DECODE_DEPTH` (32).
- **Symbols**:
  - `enum WireConfigTag` (`src/config.rs:54-63`): mirrors `WireConfigValue` discriminant order (`Null`, `Bool`, `Int`, `Float`, `String`, `Array`, `Object`).
  - `enum FlatNode<'de>` (`src/config.rs:65-74`): compact `Copy` node storing scalars, `&'de str`, or `(start: u32, len: u32)` slice offsets into `FlatArena`.
  - `enum SmallBuf<T: Copy>` (`src/config.rs:76-149`): inline `[T; 16]` spilling to `Vec<T>`, with `new`, `reserve_slots`, `extend_from_slice`, `set`, `get`.
  - `struct FlatArena<'de>` (`src/config.rs:151-173`): holds `nodes: SmallBuf<FlatNode<'de>>`, `entries: SmallBuf<(&'de str, FlatNode<'de>)>`, `remaining_budget`, `wire_depth_exceeded`, `max_config_depth`.
  - `NodeSeed` / `NodeVisitor` (`src/config.rs:175-223`), `ArraySeed` (`src/config.rs:225-267`), `EntrySeed` (`src/config.rs:269-294`), `ObjectSeed` (`src/config.rs:296-341`).
  - `struct ArenaConfigNode<'a, 'de>` (`src/config.rs:343-372`): implements `ConfigNode<'de>` over `FlatArena`.
  - `struct EmptyObj` (`src/config.rs:374-386`) + `pub(crate) fn decode_empty_object<T>()` (`src/config.rs:388-390`): zero-allocation fast path for empty config bytes.
  - `pub(crate) fn decode_wire_config_bytes<T>(bytes: &[u8]) -> Result<T, GuestError>` (`src/config.rs:391-402`).

### Redundancy / Bloat Note

- `src/config.rs:250-264` (`ArraySeed::visit_seq`) and `src/config.rs:322-338` (`ObjectSeed::visit_seq`) duplicate the exact same `if len <= INLINE_CAP { reserve_slots + set loop } else { Vec::with_capacity(len.min(MAX_PREALLOC_CAP)) + push loop + extend_from_slice }` pattern. Extracting a small helper method on `SmallBuf<T>` (e.g., `try_collect_into`) would remove the duplication.
