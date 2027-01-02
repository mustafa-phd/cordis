# `cordis-package-wasm` — ABI, Limits, Policy, Manifest & WIT Contracts

This document covers the crate root, ABI constants, host error taxonomy, resource limits, WASI/HTTP policy types, manifest & ML-DSA-65 signature verification, and all WIT interface definitions in `crates/cordis-package-wasm/`.

- **Files covered**:
  - `crates/cordis-package-wasm/Cargo.toml` (71 lines)
  - `crates/cordis-package-wasm/README.md` (23 lines)
  - `crates/cordis-package-wasm/src/lib.rs` (90 lines)
  - `crates/cordis-package-wasm/src/abi.rs` (71 lines)
  - `crates/cordis-package-wasm/src/error.rs` (266 lines)
  - `crates/cordis-package-wasm/src/limits.rs` (452 lines)
  - `crates/cordis-package-wasm/src/wasm_policy.rs` (23 lines)
  - `crates/cordis-package-wasm/src/manifest/mod.rs` (260 lines)
  - `crates/cordis-package-wasm/src/manifest/schema.rs` (85 lines)
  - `crates/cordis-package-wasm/src/manifest/sidecar_io.rs` (271 lines)
  - `crates/cordis-package-wasm/src/manifest/signature.rs` (443 lines)
  - `crates/cordis-package-wasm/src/manifest/wasi_policy.rs` (585 lines)
  - `crates/cordis-package-wasm/wit/plugin.wit` (41 lines)
  - `crates/cordis-package-wasm/wit/wire-format.md` (299 lines)
  - `crates/cordis-package-wasm/wit/wasi-http/{proxy.wit, deps/clocks/clocks.wit, deps/io/io.wit}` (261 lines total)
  - `crates/cordis-package-wasm/wit/wasi-cloud/{world.wit, deps/*/*.wit}` (280 lines total)

---

## 1. Crate Root, Features & Module Gating

### `Cargo.toml` (71 lines) and `README.md` (23 lines)

`cordis-package-wasm` is dual-purpose:

1. **Guest / `no_std` wire-type dependency** (`default-features = false`, e.g. imported by `cordis-package-sdk` on `wasm32-wasip2`): compiles only `abi`, `wasm_policy`, and `wire` (plus `cordis-ssr` wire types when `ssr` is enabled) with zero host/Wasmtime/Tokio dependencies.
2. **Host runtime** (`default = ["host", "wasi-http", "wasi-cloud"]`, gated under `#[cfg(not(target_arch = "wasm32"))]`) with optional feature-gated bridges (`bridges`, `bridge-server`, `bridge-http`, `bridge-timer`, `bridge-ssr`, `bridge-template`, `all-bridges`), `safe-open` (`cordis-fs/local`), and `debug-symbols` (`wasmtime/addr2line`, `wasmtime/coredump`).

`README.md` (23 lines) is intentionally concise and checked by `tests/suite.rs`'s `doc_sync` test to remain in sync with `wit/plugin.wit`, `Cargo.toml` features, `wit/wire-format.md`, and `docs/guide/advanced/rust-wasm-plugins.md`.

### `src/lib.rs` (90 lines)

- `#![cfg_attr(not(feature = "std"), no_std)]` + `#![forbid(unsafe_code)]` (`extern crate alloc;`).
- **Always compiled** (including `wasm32` / `no_std`):
  - `pub mod abi;`
  - `pub mod wasm_policy;`
  - `pub mod wire;`
- **Host-only (`#[cfg(feature = "host")]`)**:
  - `pub mod error;`, `pub mod limits;`, `pub mod manifest;`, `pub mod runtime;`, `pub mod stores;`
  - `pub use cordis_integrity::safe_open;` (re-exported under `#[cfg(feature = "safe-open")]` so callers share the workspace's O_NOFOLLOW/fd-pinned safe file opening primitives).
- **Bridges (`#[cfg(feature = "bridges")]`)**:
  - `pub mod bridges;`
- **Flat re-exports**: re-exports all primary public APIs (`WasmHostError`, `WasmLifecycleStage`, `WasmTrapKind`, `WasmResourceLimits`, `WasmResourceProfile`, `WasmPluginManifest`, `WasmSignedEnvelope`, `WasmPluginLoader`, `WasmPluginHandle`, `WasmRpcService`, `WasmKvStore`, `WasmVariablesStore`, all wire types, and enabled bridges) at the crate root for ergonomic consumption by `cordis-cli`, `cordis-loader`, and integration tests.

---

## 2. ABI & Cross-Target Policy Constants

### `src/abi.rs` (71 lines)

Defines the canonical WIT world identifiers, protocol version, and structural bounds shared identically by host (`cordis-package-wasm`) and guest (`cordis-package-sdk`):

| Constant / Type                                      | Value / Definition                                                                                                                                                                          | Rationale                                                                                      |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `WIT_PACKAGE`                                        | `"cordis:plugin@1.0.0"`                                                                                                                                                                     | Canonical WIT package identifier checked against `wit/plugin.wit` in `doc_sync`.               |
| `WIT_WORLD`                                          | `"plugin"`                                                                                                                                                                                  | World name in `wit/plugin.wit`.                                                                |
| `WASM_ABI_VERSION`                                   | `1u32`                                                                                                                                                                                      | Checked during manifest validation and `GuestInit::abi_version` handshake.                     |
| `DEFAULT_MAX_PAYLOAD_BYTES`                          | `1_048_576` (1 MiB)                                                                                                                                                                         | Default cap on any single RPC/event/config payload crossing the Component Model boundary.      |
| `MAX_EVENT_HOPS`                                     | `16u8`                                                                                                                                                                                      | Hard ceiling on recursive `emit` → `on-event` → `emit` chains to prevent infinite event loops. |
| `MAX_TOPIC_LEN`, `MAX_SERVICE_LEN`, `MAX_METHOD_LEN` | `256` bytes each                                                                                                                                                                            | Prevents unbounded identifier allocations on host hash maps and log lines.                     |
| `MAX_CONFIG_NESTING_DEPTH`                           | `32`                                                                                                                                                                                        | Prevents stack overflow during recursive `WireConfigValue` deserialization/validation.         |
| `MAX_WASI_STDIO_BYTES`                               | `65_536` (64 KiB)                                                                                                                                                                           | Default per-invocation stdout/stderr capture cap.                                              |
| `MAX_TRAP_STDERR_EXCERPT_BYTES`                      | `4_096` (4 KiB)                                                                                                                                                                             | Maximum stderr excerpt attached to `WasmHostError::Trap` diagnostics.                          |
| `LogLevel`                                           | `enum { Trace, Debug, Info, Warn, Error }` (with `from_u8` / `as_u8` / `as_str`)                                                                                                            | Matches `host.log(level: u8, message: string)` without string-parsing overhead.                |
| `WasmCapabilityId` / well-known service names        | Constants for `cordis.kv`, `cordis.fs`, `cordis.http`, `cordis.server`, `cordis.timer`, `cordis.ssr`, `cordis.template`, `cordis.logger`, `cordis.variables`, `cordis.table`, `cordis.core` | Single source of truth for service routing and manifest `inject` / `provide` declarations.     |

### `src/wasm_policy.rs` (23 lines)

- `#[cfg(not(target_arch = "wasm32"))]`: re-exports `cordis_http::is_valid_host_pattern` (or validates host allowlist patterns) and `WasmPolicyError` / canonical policy helpers.
- `#[cfg(target_arch = "wasm32")]`: provides the minimal `no_std`-compatible subset so policy enums/constants can be referenced without pulling in `cordis-http`.

---

## 3. Host Error Taxonomy (`src/error.rs`, 266 lines)

- **`WasmLifecycleStage`**: `Compile`, `Instantiate`, `Apply`, `OnEvent`, `OnCall`, `Dispose`, `WasiHttp`, `WasiCommand`, `HostBridge`. Identifies the exact lifecycle phase when a fault or trap occurs.
- **`WasmTrapKind`**:
  - `FuelExhausted`, `EpochTimeout`, `MemoryLimitExceeded`, `StackOverflow`, `HostCallBudgetExceeded`, `HostHeapBudgetExceeded`, `Unreachable`, `IntegerOverflow`, `DivisionByZero`, `OutOfBoundsMemory`, `IndirectCallTypeMismatch`, `TableOutOfBounds`, `Other(String)`.
  - Classified from Wasmtime errors in `runtime/engine.rs::classify_wasmtime_error` so operators and observers can distinguish resource exhaustion from guest bugs.
- **`WasmHostError`**: comprehensive `enum` implementing `Display` and `std::error::Error` covering:
  - `CompileError`, `InvalidModule`, `ModuleTooLarge`, `InstantiateError`, `AbiMismatch`, `ManifestInvalid`, `ManifestDigestMismatch`, `SignatureRequired`, `SignatureInvalid`, `SignerUntrusted`, `SignerRevoked`
  - `CapabilityDenied(String)`, `PolicyViolation(String)`, `ConfigValidation(String)`, `WireCodec(String)`, `PayloadTooLarge`
  - `Trap { plugin, stage, kind, message, backtrace, stderr_excerpt }`
  - `GuestError { plugin, stage, message }`
  - `InvocationTimeout`, `ConcurrencyLimitExceeded`, `PluginDisposed`, `ServiceNotFound`, `Io(String)`, `Internal(String)`.
- Includes ergonomic helper constructors (`trap(...)`, `capability_denied(...)`, `manifest_invalid(...)`) and `is_retryable()` / `is_isolation_fault()` predicates used by `WasmPluginHandle` to decide whether to recycle a pooled Wasmtime instance after an error.

---

## 4. Resource Limits & Profiles (`src/limits.rs`, 452 lines)

### `WasmResourceProfile`

Pre-tuned resource presets for common deployment tiers:

- `Tight` (untrusted / multi-tenant edge plugins: tight memory, low fuel, strict concurrency)
- `Standard` (default general-purpose plugins)
- `Generous` (trusted / compute-heavy plugins: higher memory, fuel, and concurrency ceilings)

### `WasmResourceLimits`

Exhaustive per-plugin sandbox budget struct (`#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]`):

- **Module & compile caps**: `max_module_bytes` (default 16 MiB), `max_compiled_cache_entries` (LRU cache capacity), `compilation_cache_dir: Option<PathBuf>`, `enable_debug_symbols: bool`.
- **Linear memory & Wasmtime table caps**: `max_memory_bytes` (default 16 MiB), `max_table_elements`, `max_instances`, `max_tables`, `max_memories`, `max_wasm_stack_bytes`.
- **CPU & wall-clock caps**: `fuel_per_invocation: Option<u64>`, `fuel_per_apply: Option<u64>`, `fuel_per_dispose: Option<u64>`, `epoch_tick_interval: Duration`, `max_invocation_duration: Duration`, `max_apply_duration: Duration`, `max_dispose_duration: Duration`.
- **Host-call & host-heap caps**: `max_host_calls_per_invocation: u32`, `max_host_heap_bytes: usize`, `max_payload_bytes: usize`, `max_event_hops: u8`, `max_subscriptions: usize`, `max_provided_services: usize`, `max_event_queue_depth: usize`.
- **Instance pool & concurrency**: `max_concurrent_invocations: usize`, `max_pooled_instances: usize`, `idle_instance_ttl: Duration`, `max_invocations_per_instance: Option<u64>`, `memory_recycle_threshold_bytes: Option<usize>`.
- **WASI stdio & I/O caps**: `max_stdout_bytes: usize`, `max_stderr_bytes: usize`, `max_wasi_http_body_bytes: usize`, `max_wasi_http_requests_per_invocation: u32`, `max_wasi_sockets: usize`.

### Key Methods

- `WasmResourceLimits::from_profile(profile)` and `Default::default()` (`Standard`).
- `validate(&self) -> Result<(), WasmHostError>`: enforces invariants (non-zero memory/payload/duration caps, `max_payload_bytes <= HARD_MAX_PAYLOAD_BYTES`, `max_event_hops <= MAX_EVENT_HOPS`, valid stack/cache bounds).
- `clamp_to(&self, ceiling: &WasmResourceLimits) -> WasmResourceLimits`: component-wise `min()` clamping so a plugin manifest can only _tighten_ host-configured resource ceilings, never widen them.
- `effective_fuel(stage)` / `effective_timeout(stage)`: stage-aware budget lookup for `Apply`, `OnEvent`, `OnCall`, and `Dispose`.

---

## 5. Manifest, Schema, Signatures & WASI Policy (`src/manifest/`)

### `src/manifest/mod.rs` (260 lines)

- **`WasmPluginManifest`**: declarative plugin metadata (`name`, `version`, `abi_version`, `module_path`, `blake3_digest`, `inject: Vec<String>`, `optional_inject: Vec<String>`, `provide: Vec<String>`, `events_emit: Vec<String>`, `events_subscribe: Vec<String>`, `outbound_hosts: Vec<String>`, `fs_root: Option<String>`, `limits: Option<ManifestResourceOverrides>`, `wasi_policy: Option<WasmWasiPolicy>`, `config_schema: Option<WasmConfigSchema>`, `config_encoding: ConfigEncoding`, `signature: Option<WasmManifestSignature>`).
- **`ManifestResourceOverrides`**: optional per-field overrides parsed from manifest JSON/TOML and clamped against the host's `WasmResourceLimits`.
- **`WasmPluginManifest::validate(&self)`**: enforces non-empty valid plugin name (no path traversal or control chars), `abi_version == WASM_ABI_VERSION`, valid hex `blake3_digest` when present, bounded `inject`/`provide`/`events` lists, valid `outbound_hosts` patterns, and valid `wasi_policy` / `config_schema`.
- **`resolve_limits(&self, host_ceiling)`**: applies `ManifestResourceOverrides` and clamps every numeric field via `clamp_to(host_ceiling)` so manifests can never escalate host limits.

### `src/manifest/schema.rs` (85 lines)

- Re-exports and wraps `WasmConfigSchema` / `WasmConfigFieldSchema` (backed by `wire::config::ConfigSchema<WireConfigValue>`).
- Provides host-side `validate_config_bytes(&self, bytes: &[u8], encoding: ConfigEncoding)` and `validate_config_value(&self, value: &WireConfigValue)`: checks required fields, type matching (`Null`, `Bool`, `Int`, `Float`, `String`, `Bytes`, `Array`, `Object`), nesting depth (`<= MAX_CONFIG_NESTING_DEPTH`), numeric min/max bounds, string length bounds, and allowed enum variants before bytes are ever handed to `guest.apply`.

### `src/manifest/sidecar_io.rs` (271 lines)

Handles secure on-disk loading of `.wasm` modules and `.wasm.sig` / manifest sidecars:

- **`MAX_SIDECAR_BYTES`**: caps sidecar JSON/envelope file size to prevent memory exhaustion on untrusted disk artifacts.
- **`read_file_bounded(path, max_bytes)`**: uses `cordis_integrity::safe_open` (`O_NOFOLLOW`, regular-file verification, fd-pinned `fstat` + bounded read) so symlink swaps or FIFO/device files cannot hang or escape the module root.
- **`read_wasm_and_digest(path, max_bytes)`**: reads `.wasm` safely and computes its streaming `Blake3Hash` in one pass.
- **`sidecar_path_for(wasm_path)`**: computes `<file>.wasm.sig` sidecar path.
- **`load_sidecar_envelope(path)`** / **`save_sidecar_envelope(path, envelope)`**: reads/writes `WasmSignedEnvelope` with strict size and JSON validation.

### `src/manifest/signature.rs` (443 lines)

Post-quantum ML-DSA-65 cryptographic signing and verification built on `cordis-integrity`:

- **Domain separation constants**: distinct domain prefixes for module envelopes (`"cordis-wasm-module-v1"`) and manifest signatures (`"cordis-wasm-manifest-v1"`) prevent cross-context signature replay.
- **`WasmSignedEnvelope`**: contains `version`, `plugin_name`, `blake3_digest`, `signer_key_id` (`Blake3Hash` of ML-DSA-65 public key), `signature_hex` (ML-DSA-65 signature), `signed_at_unix_ms`, and optional `metadata`.
- **`WasmManifestSignature`**: canonicalizes manifest fields (excluding the signature field itself) into deterministic bytes before signing/verifying so JSON key reordering cannot forge or break signatures.
- **`sign_wasm_bytes` / `verify_wasm_envelope`**: verifies `blake3(wasm_bytes) == envelope.blake3_digest`, checks `TrustStore` (rejecting unknown or revoked signer keys), and verifies the ML-DSA-65 signature over the domain-separated payload.
- **`sign_manifest` / `verify_manifest_signature`**: verifies manifest authenticity against `TrustStore`.
- **Trust tier determination**: verified trusted signers map to `CapabilitySource::Signed(signer_key_id)` (enabling manifest allowlist passthrough if configured on the loader); unsigned plugins (when `require_signed = false`) map to `CapabilitySource::Unsigned`.

### `src/manifest/wasi_policy.rs` (585 lines)

Fine-grained, fail-closed WASI Preview 2 capability policy (`WasmWasiPolicy`):

- **Sub-policies**:
  - **CLI / Env / Args**: `allow_args: bool`, `args: Vec<String>`, `allowed_env: BTreeMap<String, String>` (explicit allowlist; host process environment is NEVER inherited).
  - **Clocks**: `allow_wall_clock: bool`, `allow_monotonic_clock: bool`, `clock_precision_ns: u64` (optional coarsening to mitigate timing side-channels).
  - **Random**: `allow_secure_random: bool`, `deterministic_seed: Option<[u8; 32]>` (for reproducible testing).
  - **Stdio**: `capture_stdout: bool`, `capture_stderr: bool`, `forward_stdio_to_logs: bool`.
  - **Filesystem (WASI preopens)**: `preopens: Vec<WasiPreopenPolicy>` (`guest_path`, `host_subpath`, `read_only: bool`) — all paths validated against traversal (`..`) and confined under the loader's `fs_root`.
  - **Sockets (`WasiSocketsPolicy`)**: `allow_tcp: bool`, `allow_udp: bool`, `allow_dns: bool`, `allow_loopback: bool`, `block_private_ips: bool`, `allowed_hosts: Vec<String>`, `allowed_ports: Vec<u16>`, `max_active_sockets: usize`.
  - **HTTP (`WasiHttpPolicy` integration)**: `allow_outbound_http: bool`, `allow_inbound_http: bool`, `allowed_outbound_hosts: Vec<String>`, `allow_loopback_http: bool`, `block_private_ips: bool`, `max_http_chain_depth: u8`.
  - **WASI Cloud (`WasiCloudPolicy`)**: `allow_keyvalue: bool`, `allow_config: bool`, `allow_logging: bool`, `allow_otel: bool`, `allowed_kv_buckets: Vec<String>`, `allowed_config_keys: Vec<String>`.
- **`validate(&self)`**: rejects invalid host patterns, relative/escaping preopen paths, and conflicting flags.
- **`clamp_to(&self, ceiling: &WasmWasiPolicy)`**: intersects boolean capabilities (`&&`), intersects host/port/bucket/key allowlists, and tightens numeric caps (`min`) so a manifest's `wasi_policy` can never escalate beyond the host loader's `WasmWasiPolicy`.

---

## 6. WIT Contracts & Wire Specification (`wit/`)

### `wit/plugin.wit` (41 lines)

Defines the minimal, stable Component Model byte-bus world `cordis:plugin@1.0.0`:

```wit
package cordis:plugin@1.0.0;

interface host {
  log: func(level: u8, message: string);
  emit: func(topic: string, payload: list<u8>) -> result<_, string>;
  subscribe: func(topic: string) -> result<_, string>;
  provide: func(service: string) -> result<_, string>;
  call-service: func(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>;
}

world plugin {
  import host;
  export apply: func(config: list<u8>) -> result<_, string>;
  export on-event: func(topic: string, payload: list<u8>) -> result<_, string>;
  export on-call: func(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>;
  export dispose: func() -> result<_, string>;
}
```

- **Why a 5-import / 4-export byte-bus?** Keeping the WIT ABI minimal means new Cordis host bridges (`kv`, `fs`, `http`, `server`, `timer`, `ssr`, `template`, `table`, `variables`, `logger`) are added purely as postcard-framed `call-service` endpoints without breaking binary compatibility or requiring guests to regenerate WIT bindings.

### `wit/wire-format.md` (299 lines)

Normative specification of the postcard binary framing for every built-in host service (`cordis.kv`, `cordis.fs`, `cordis.http`, `cordis.server`, `cordis.timer`, `cordis.ssr`, `cordis.template`, `cordis.logger`, `cordis.variables`, `cordis.table`, `cordis.core`), including method names, request/response struct layouts, streaming chunk protocols, and error semantics. Verified by `tests/suite.rs::doc_sync`.

### `wit/wasi-http/` (261 lines total)

Vendored WASI HTTP `0.2.0` (`proxy.wit`, `deps/clocks/clocks.wit`, `deps/io/io.wit`) used by `wasmtime::component::bindgen!` in `src/runtime/wasi_http/` to generate zero-boilerplate host bindings for `wasi:http/types@0.2.0`, `wasi:http/outgoing-handler@0.2.0`, and `wasi:http/incoming-handler@0.2.0` without depending on `wasmtime-wasi-http` (allowing Cordis to enforce custom `HostHeapBudget`, SSRF IP/DNS pinning, local plugin-to-plugin HTTP dispatch, and W3C `traceparent` propagation).

### `wit/wasi-cloud/` (280 lines total)

Vendored WASI Cloud interfaces (`world.wit` + `deps/` for `wasi:keyvalue` draft & draft2, `wasi:config/store` draft & rc1, `wasi:logging/logging` draft, `wasi:otel/{tracing,metrics,logs,types}` rc2, `wasi:clocks`, `wasi:blobstore`, `wasi:messaging`, `wasi:secrets`, `wasi:sql`) bound in `src/runtime/wasi_cloud/` (plus `wasi_cloud_secrets.rs` and `wasi_cloud_sql.rs`) so standard WASI Cloud guests run directly on top of Cordis's WAL-backed KV store, `VariablesStore`, `SecretsStore`, `SqlStore`, log sink, trace context, and `WasmPluginObserver` telemetry hooks.
