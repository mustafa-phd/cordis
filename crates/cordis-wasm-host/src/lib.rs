//! Wasmtime Component Model host runtime for Cordis.
//!
//! Provides:
//! - Versioned WIT interfaces (`cordis:plugin@0.1.0`) for `lifecycle`, `service`, `events`, and `fs`.
//! - `postcard` binary framing across the entire host/guest boundary (zero JSON).
//! - Capability-scoped host imports enforcing `cordis-core::Inject` and `cordis-fs` virtual paths.
//! - Per-store `StoreLimits`, fuel metering, and epoch interruption tied to `Fiber` disposal.
//! - `WasmPluginLoader` integrating with `ComponentRegistry::use_component_with` and
//!   `ComponentRegistry::replace` for in-process `.wasm` hot reload.
//! - Optional `ntex` HTTP bridge (`feature = "ntex"`) exchanging `postcard` HTTP envelopes.
//!
//! On `wasm32` targets, only the `postcard` ABI envelopes ([`abi`]) and [`error`] types are
//! compiled so workspace-wide `wasm32-unknown-unknown` builds succeed cleanly.

pub mod abi;
pub mod error;
#[cfg(not(target_arch = "wasm32"))]
pub mod host;
#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub mod http;
#[cfg(not(target_arch = "wasm32"))]
pub mod limits;
#[cfg(not(target_arch = "wasm32"))]
pub mod loader;

pub use abi::{
    decode_postcard, encode_postcard, HttpErrorEnvelope, HttpRequestEnvelope, HttpResponseEnvelope,
    WasmEventEnvelope, WasmPluginConfig, POSTCARD_CONTENT_TYPE,
};
pub use error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
#[cfg(not(target_arch = "wasm32"))]
pub use host::{WasmEvent, WasmFsScope, WasmRpcHandler, WasmRpcService, WasmStoreState};
#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub use http::{WasmHttpBridge, WasmHttpErrorHook, WasmRouteHandler};
#[cfg(not(target_arch = "wasm32"))]
pub use limits::{StoreDropTracker, WasmResourceLimits};
#[cfg(not(target_arch = "wasm32"))]
pub use loader::{
    CompiledWasmPlugin, WasmPluginHandle, WasmPluginLoader, WasmPluginObserver,
    FORBIDDEN_NATIVE_EXTENSIONS,
};
