# `cordis-package-wasm` — Runtime Core (`src/runtime/`)

This document covers the core Wasmtime host execution machinery: module compilation and caching, `cordis-core` `Component` integration, engine & epoch ticker, store state & host-heap accounting, instance pooling, RPC/event dispatch, W3C trace propagation, and bounded stream helpers.

> Capability enforcement, HTTP SSRF policy, WASI metering, WASI HTTP, and WASI Cloud are documented separately in [`runtime-capabilities-and-wasi.md`](./runtime-capabilities-and-wasi.md).

- **Files covered**:
  - `crates/cordis-package-wasm/src/runtime/mod.rs` (58 lines)
  - `crates/cordis-package-wasm/src/runtime/engine.rs` (813 lines)
  - `crates/cordis-package-wasm/src/runtime/rpc.rs` (452 lines)
  - `crates/cordis-package-wasm/src/runtime/wire.rs` (386 lines)
  - `crates/cordis-package-wasm/src/runtime/trace.rs` (240 lines)
  - `crates/cordis-package-wasm/src/runtime/stream_core.rs` (304 lines)
  - `crates/cordis-package-wasm/src/runtime/loader/mod.rs` (572 lines)
  - `crates/cordis-package-wasm/src/runtime/loader/compile.rs` (268 lines)
  - `crates/cordis-package-wasm/src/runtime/loader/component.rs` (200 lines)
  - `crates/cordis-package-wasm/src/runtime/store/mod.rs` (689 lines)
  - `crates/cordis-package-wasm/src/runtime/store/limits.rs` (240 lines)
  - `crates/cordis-package-wasm/src/runtime/store/policy.rs` (218 lines)
  - `crates/cordis-package-wasm/src/runtime/handle/mod.rs` (755 lines)
  - `crates/cordis-package-wasm/src/runtime/handle/observer.rs` (157 lines)
  - `crates/cordis-package-wasm/src/runtime/handle/support.rs` (285 lines)

---

## 1. Runtime Module Index (`src/runtime/mod.rs`, 58 lines)

Wires together all runtime submodules:

- Publicly exports `capability`, `handle`, `http_policy`, `loader`, `rpc`, `trace`, `wasi_cloud` (feature `wasi-cloud`), `wasi_http` (feature `wasi-http`), and `wire`.
- Internal (`pub(crate)`) modules: `engine`, `store`, `stream_core`, `wasi_meter`.
- Flat re-exports: `WasmPluginLoader`, `CompiledWasmPlugin`, `CompileOptions`, `ComponentOptions`, `WasmSource`, `WasmPluginHandle`, `WasmPluginHandleSlot`, `WasmPluginObserver`, `WasmRpcService`, `WasmRpcCallerContext`, `WasmLogSink`, `WasmHttpPolicy`, etc.

---

## 2. Loader, Compilation Cache & Cordis Component Mount (`src/runtime/loader/`)

### `src/runtime/loader/mod.rs` (572 lines)

**`WasmPluginLoader`** is the primary host entry point for configuring security policy, verifying signatures, compiling `.wasm` components, and creating `cordis_core::Component`s:

- **Internal state**:
  - Shared `Engine` + `Linker<WasmStoreState>` (built once via `engine::build_engine_components`).
  - `Arc<RwLock<TrustStore>>` + generation counter (`replace_trust_store` allows hot key rotation and revocation without restarting the engine).
  - `Mutex<LruCache<Blake3Hash, CachedCompiledPlugin>>`: content-addressed compiled component cache keyed by BLAKE3 digest.
  - `Mutex<HashMap<Blake3Hash, InFlightCompileSender>>`: single-flight deduplication map so concurrent loads of the same `.wasm` binary compile it only once.
  - `Option<ModuleRootAnchor>`: optional directory confinement root for `WasmSource::File` loads.
  - Policy fields: `limits`, `wasi_policy`, `http_policy`, `fs_root`, `allowed_outbound_hosts`, `require_signed`, `allow_manifest_passthrough`, `allowed_inject`, `allowed_provide`, `allowed_events_emit`, `allowed_events_subscribe`, `log_sink`, `local_http_services`, `outbound_http_hook`, `audit_ledger`.
- **Builder methods**: `new`, `with_defaults`, `with_profile`, `with_trusted_key`, `with_trust_store`, `replace_trust_store`, `with_allowed_outbound_hosts`, `with_fs_root`, `with_wasi_policy`, `with_module_root`, `with_http_policy`, `with_allow_loopback_http`, `with_block_private_ips`, `with_max_http_chain_depth`, `register_local_http_service`, `unregister_local_http_service`, `with_outbound_http_hook`, plus macro-generated `loader_cap_builders!` (`with_allowed_inject`, `with_allowed_provide`, `with_allowed_events_emit`, `with_allowed_events_subscribe`).
- **Manifest resolution & clamping**:
  - `resolve_manifest_limits`, `resolve_manifest_wasi_policy`, `resolve_manifest_fs_root`, `resolve_manifest_inject_for_plugin`.
  - Every manifest override is clamped to the loader's ceiling; `resolve_manifest_fs_root` normalizes path segments (`norm`) and rejects `..` escapes.
  - `revalidate_compiled_signer`: even on LRU cache hits, re-checks the cached signer against the current `TrustStore` so newly revoked keys are rejected immediately.

### `src/runtime/loader/compile.rs` (268 lines)

Implements the compilation pipeline (`compile_bytes`, `compile_file`, `compile_from_manifest`, `compile_source`):

1. **Size & confinement checks**: enforces `max_module_bytes` before reading/compiling; for file paths, resolves under `ModuleRootAnchor` using `safe_open` to block symlink escapes.
2. **Digest & signature verification**: computes `Blake3Hash`, loads `.wasm.sig` sidecar (if present or required), verifies ML-DSA-65 signature against `TrustStore`, and records ledger events (`record_ledger_event`).
3. **Cache + single-flight**: checks `LruCache<Blake3Hash, CachedCompiledPlugin>`. On miss, inserts a `watch`/`broadcast` channel in `in_flight` and runs `wasmtime::component::Component::new(&engine, &bytes)` on `tokio::task::spawn_blocking` (keeping async executors non-blocking during Cranelift compilation).
4. **Pre-instantiation (`InstancePre`)**: runs `engine::instantiate_plugin_pre(&linker, &component)` once per compiled module so every subsequent instance creation skips linker name resolution.

### `src/runtime/loader/component.rs` (200 lines)

Bridges a `CompiledWasmPlugin` into `cordis_core::Component`:

- **`clamp_inject`** (lines 92–102): clamps a manifest's `Inject` declaration against the loader's `allowed_inject` ceiling.
  - **Audit note (Part 3)**: constructs a throwaway `cordis_core::Context::new()` and mounts a dummy fiber solely to probe which services in `Inject` are required vs optional, because `cordis_core::Inject` lacks a direct introspection method.
- **`into_component`**: builds a `cordis_core::Component` whose `apply(ctx, config)` lifecycle:
  1. Validates `config` bytes against `WasmConfigSchema` (if configured).
  2. Creates `PluginResourceRegistry`, `LazyEventDelivery`, `InstanceFactory`, and `WasmPluginHandle`.
  3. Instantiates and runs `guest.apply(config)` with `apply` fuel/timeout budgets.
  4. Registers `ctx.on_dispose(...)` to cleanly drain subscriptions, unregister provided services, shut down the lazy event delivery task, and run `guest.dispose()` with `dispose` budgets.

---

## 3. Engine, Epoch Ticker & Instance Factory (`src/runtime/engine.rs`, 813 lines)

Central Wasmtime execution engine and instance lifecycle manager:

- **`SharedEpochTicker` / `EpochTickerRegistry`** (lines 250–339):
  - Single process-wide background OS thread driving `engine.increment_epoch()` for all active `WasmPluginLoader` engines using a min-heap / registry of `(Weak<Engine>, Arc<AtomicU64>, interval)`.
  - Avoids spawning one OS thread per loader or per plugin instance while still guaranteeing deterministic timeout preemption even when guest Wasm spins in an infinite loop.
- **`build_engine_components(limits)`** (lines 381–440):
  - Configures `wasmtime::Config`: `wasm_component_model(true)`, `async_support(true)`, `consume_fuel(true)`, `epoch_interruption(true)`, `max_wasm_stack(...)`, optional `Cache` (`configure_compilation_cache`), and optional `addr2line`/`coredump` when `debug-symbols` is enabled.
  - Builds `Linker<WasmStoreState>`, registers `cordis:plugin/host@1.0.0`, selective WASI Preview 2 interfaces (`add_selective_wasi_to_linker_async`, wired through `wasi_meter.rs`), and optionally `wasi_http` and `wasi_cloud`.
- **`configure_store`** (lines 517–555):
  - Creates `Store<WasmStoreState>`, attaches `WasmStoreLimiter` (`store.limiter(...)`), and installs `store.call_hook(...)` (`check_pending_wasi_fuel`) so fuel charges accumulated inside async WASI host calls are enforced immediately on return to Wasm.
- **`LivePluginInstance`** (lines 271–515):
  - Wraps a live `(Store<WasmStoreState>, PluginInstance)` with invocation counter, creation/last-used timestamps, and `arm_invocation(fuel_budget, hops)` (sets fuel + epoch deadline + resets per-invocation host-call counter).
  - `should_recycle_on_checkin()`: returns `true` if invocation count exceeded `max_invocations_per_instance`, linear memory exceeded `memory_recycle_threshold_bytes`, or the instance trapped/errored.
  - `dispose(...)`: runs `guest.dispose()` under the dispose deadline and drops the store.
- **`classify_wasmtime_error`** (lines 227–249): inspects Wasmtime trap codes and downcast error types to produce accurate `WasmTrapKind` variants (including distinguishing `FuelExhausted`, `EpochTimeout`, `HostCallBudgetExceeded`, `HostHeapBudgetExceeded`, and `MemoryLimitExceeded`).
- **`LazyEventDelivery`** (lines 556–707):
  - Defers spawning the per-plugin Tokio event-delivery task until the plugin actually calls `host.subscribe(...)` (`ensure_started()`), eliminating background task overhead for request-only / stateless plugins.
  - Propagates `ActivePluginStack` to enforce `MAX_EVENT_HOPS` and prevent infinite self-emission loops.
- **`InstanceFactory`** (lines 598–813):
  - `instantiate_and_apply_with(is_reapply, wasi_overrides)`: creates a fresh `Store` + `WasmStoreState`, instantiates from `InstancePre`, runs `guest.apply(config)`, and returns a ready `LivePluginInstance`.

---

## 4. Store State, Memory Limiter & Host-Heap Budget (`src/runtime/store/`)

### `src/runtime/store/mod.rs` (689 lines)

- **`WasmStoreState`**: per-Wasmtime-`Store` host state holding:
  - `WasmStoreLimiter` (Wasmtime `ResourceLimiter` + `HostHeapBudget`)
  - `WasiCtx` + `ResourceTable` (WASI Preview 2 context + custom stdio pipes)
  - `WasmWasiPolicy` + `WasmResourceLimits` + `WasmRpcCallerContext`
  - Per-invocation counters (`host_calls`, `pending_wasi_fuel`, `active_event_hops`)
  - `PluginResourceRegistry`, `LazyEventDelivery`, `WasmPluginHandleSlot`, `WasmLogSink`, `WasmPluginObserver`
  - WASI HTTP state (`WasiHttpState`, feature `wasi-http`) and WASI Cloud state (`WasiCloudState`, feature `wasi-cloud`).
- **Host import implementation (`cordis:plugin/host@1.0.0`)**:
  - `log(level, message)`: enforces host-call budget, truncates/validates UTF-8, forwards to `WasmLogSink` or `tracing`.
  - `emit(topic, payload)`: enforces `allowed_events_emit`, `max_payload_bytes`, `MAX_TOPIC_LEN`, and `MAX_EVENT_HOPS`, then dispatches on `cordis_core::Context`.
  - `subscribe(topic)`: enforces `allowed_events_subscribe`, `max_subscriptions`, starts `LazyEventDelivery`, and registers in `PluginResourceRegistry`.
  - `provide(service)`: enforces `allowed_provide`, `max_provided_services`, and registers a `WasmRpcService` backed by this plugin's `WasmPluginHandle`.
  - `call_service(service, method, payload)`: enforces `allowed_inject` (or capability policy), `max_payload_bytes`, resolves the target `WasmRpcService` from `Context` (with epoch-cached lookup), and invokes it asynchronously while propagating `WasmRpcCallerContext` and W3C `TraceContext`.

### `src/runtime/store/limits.rs` (240 lines)

- **`HostHeapBudget`** & **`HostHeapReservation`**:
  - Atomic byte-budget tracker bounding host-side allocations made *on behalf of* a guest (WASI HTTP headers/bodies, buffered streams, WASI stdout/stderr, pending queues).
  - `HostHeapReservation` is RAII: dropping a buffer or stream automatically returns its reserved bytes to the budget, preventing host OOM attacks via WASI resources.
- **`WasmStoreLimiter`** (implements `wasmtime::ResourceLimiter`):
  - Enforces `max_memory_bytes`, `max_table_elements`, `max_instances`, `max_tables`, `max_memories`.
  - Tracks peak linear memory (`peak_memory_bytes`) so `LivePluginInstance::should_recycle_on_checkin()` can recycle bloated instances after memory spikes.

### `src/runtime/store/policy.rs` (218 lines)

- **`is_blocked_ip_for_wasi_policy`** & **`is_blocked_hostname_for_wasi_policy`** (lines 2–7):
  - **Audit note (Part 3)**: trivial 1-line pass-through wrappers around `cordis_http::is_blocked_ip_for_policy` / `cordis_http::is_blocked_hostname_for_policy`.
- **WASI Sockets & DNS policy hooks**: `SocketAddrCheck` closure passed to `WasiCtxBuilder::socket_addr_check(...)` enforcing `WasiSocketsPolicy` (`allow_tcp`, `allow_udp`, `allow_loopback`, `block_private_ips`, `allowed_hosts`, `allowed_ports`) on every guest `connect`/`bind`/`send` syscall.
- **WASI Preopen confinement**: resolves preopen host directories under `fs_root` using canonical/safe directory handles so guests cannot escape their sandbox via WASI filesystem calls.

---

## 5. Plugin Handle, Pooling & Observability (`src/runtime/handle/`)

### `src/runtime/handle/mod.rs` (755 lines)

- **`WasmPluginHandle`**: cloneable, `Send + Sync` handle to a mounted Wasm plugin:
  - **Instance pool (`InstancePool`)**: bounded pool of warm `LivePluginInstance`s (`max_pooled_instances`) guarded by a `tokio::sync::Semaphore` (`max_concurrent_invocations`).
  - **Checkout / Checkin**: pops a non-expired warm instance or instantiates a fresh one via `InstanceFactory::instantiate_and_apply(is_reapply = true)`. On checkin, recycles the instance if `should_recycle_on_checkin()` is true or if the pool is full.
  - **Invocation methods**:
    - `call(service, method, payload)`: executes `guest.on_call` with fuel, epoch timeout, concurrency permit, and trace propagation.
    - `deliver_event(topic, payload, hops)`: executes `guest.on_event`.
    - `invoke_wasi_http(req)` (feature `wasi-http`): executes `wasi:http/incoming-handler.handle`.
    - `run_wasi_command(input)` (WASI CLI command mode): instantiates with custom `WasiCommandInput` (args/env/stdin) and runs `wasi:cli/run.run`.
    - `dispose()`: closes the pool, drains idle instances, runs `guest.dispose()`, and marks the handle disposed.
  - **Audit note (Part 3)**: line 689 (`Some(Ok(Ok(()))) => return Ok(())`) is unreachable dead code because `if let Some(Ok(Ok(()))) = outcome` already returned on lines 662–672.

### `src/runtime/handle/observer.rs` (157 lines)

- **`WasmPluginObserver`**: callback/trait hook interface receiving structured telemetry events (`InvocationStart`, `InvocationFinish`, `Trap`, `EventDropped`, `InstanceRecycled`, `Log`) with duration, fuel consumed, peak memory, and stage metadata.

### `src/runtime/handle/support.rs` (285 lines)

- **`WasmPluginHandleSlot`**: `Arc<RwLock<Option<WasmPluginHandle>>>` breaking the initialization cycle between `WasmStoreState` (created before `WasmPluginHandle`) and host bridges (which need to call back into the plugin).
- **`WasiCommandInput` / `WasiCommandOutput`**: stdin/args/env input and captured stdout/stderr/exit-status output for WASI CLI command execution.
- **`ActivePluginStack`**: task-local re-entrancy & hop-depth guard preventing unbounded synchronous/async call cycles between plugins.

---

## 6. RPC Registry, Wire Bridge, Trace & Stream Core

### `src/runtime/rpc.rs` (452 lines)

- **`PluginResourceRegistry`**: per-fiber ownership tracker for all subscriptions (`FiberSubEntry`) and provided services (`FiberServiceEntry`) created by a plugin.
  - Enforces `max_subscriptions` and `max_provided_services`.
  - Tracks `service_epoch` (`AtomicU64`, `UNCACHED_SERVICE_EPOCH = u64::MAX`) via a `cordis_core::Context` service-change listener so `WasmStoreState` can cache resolved `WasmRpcService` handles without hash lookups on every call while invalidating immediately on hot-reload/dispose.
  - `drain_all()` & `Drop`: guarantees all Cordis event subscriptions and services are unregistered when a plugin fiber disposes.
- **`WasmRpcCallerContext`**: immutable + atomic per-invocation identity passed to every `WasmRpcService` handler (`owner_id`, `plugin_name`, `capability_source`, `fs_root`, `allowed_events`, `allowed_variables`, `active_event_hops`, `is_reapply`, `ctx`, `plugin_handle`, `is_host`, `is_trusted`).
- **`WasmRpcService`**: trait/struct representing a callable host bridge or guest-provided service (`call(&self, method: &str, payload: &[u8], caller: &WasmRpcCallerContext) -> BoxFuture<Result<Vec<u8>, String>>`).

### `src/runtime/wire.rs` (386 lines)

Host-side RPC serialization helpers (`encode_rpc_bounded`, `decode_rpc_bounded`, `decode_rpc_empty`, `rpc_dispatch!` macro) used by all host bridges (`bridges/*`) to enforce `max_payload_bytes`, uniform error formatting, and zero-boilerplate method routing.

### `src/runtime/trace.rs` (240 lines)

W3C Trace Context (`traceparent` / `tracestate`) propagation across host ↔ guest ↔ outbound HTTP boundaries:

- **`TraceContext`**: `trace_id: [u8; 16]`, `span_id: [u8; 8]`, `trace_flags: u8`, `tracestate: Option<String>`.
- `parse_traceparent` / `format_traceparent` / `child()` (generates a fresh random `span_id` preserving `trace_id` and `trace_flags`).
- `tokio::task_local!` `ACTIVE_TRACE_CONTEXT`: `with_trace_context(ctx, fut)` and `current_trace_context()` automatically propagate trace context into `wasi_http` outbound requests and `wasi_cloud` OpenTelemetry spans.

### `src/runtime/stream_core.rs` (304 lines)

Shared deadline-reaped stream registry used by both `bridges/fs/write_stream.rs` and `bridges/net/`:

- **`StreamRegistry<S>`**: bounded `HashMap<u64, StreamEntry<S>>` + `BinaryHeap<Reverse<(Instant, u64)>>` min-heap of idle deadlines + `tokio::sync::Notify` wake-up channel.
- **Background reaper task**: sleeps until the earliest deadline (or wakes immediately if a shorter deadline is inserted), evicts expired streams, closes their resources, and restores per-plugin stream quotas.
- **Stale heap compaction**: compacts obsolete deadline entries whenever heap size grows disproportionately to live entries, preventing unbounded heap growth under high stream churn.
