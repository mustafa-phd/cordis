//! Wasmtime Component Model host runtime for Cordis.
//!
//! Provides:
//! - Versioned WIT interfaces (`cordis:plugin@0.1.0`) for `lifecycle`, `service`, `events`, and `fs`.
//! - `postcard` binary framing across the entire host/guest boundary (zero JSON).
//! - Capability-scoped host imports enforcing `cordis-core::Inject` and `cordis-fs` virtual paths.
//! - Per-store `StoreLimits`, fuel metering, and epoch interruption tied to `Fiber` disposal.
//! - [`WasmPluginLoader`] integrating with `ComponentRegistry::use_component_with` and
//!   `ComponentRegistry::replace` for in-process `.wasm` hot reload.
//! - Optional `ntex` HTTP bridge (`feature = "ntex"`) exchanging `postcard` HTTP envelopes.

pub mod abi;
pub mod error;
pub mod host;
#[cfg(feature = "ntex")]
pub mod http;
pub mod limits;
pub mod loader;

pub use abi::{
    decode_postcard, encode_postcard, HttpRequestEnvelope, HttpResponseEnvelope, WasmEventEnvelope,
    WasmPluginConfig, POSTCARD_CONTENT_TYPE,
};
pub use error::WasmHostError;
pub use host::{WasmEvent, WasmFsScope, WasmRpcHandler, WasmRpcService, WasmStoreState};
#[cfg(feature = "ntex")]
pub use http::{WasmHttpBridge, WasmRouteHandler};
pub use limits::{StoreDropTracker, WasmResourceLimits};
pub use loader::{
    CompiledWasmPlugin, WasmPluginHandle, WasmPluginLoader, WasmPluginObserver,
    FORBIDDEN_NATIVE_EXTENSIONS,
};
