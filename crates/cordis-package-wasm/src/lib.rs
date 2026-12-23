//! Wasmtime Component Model host runtime for Cordis (`cordis:plugin@0.2.0`).

#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
pub mod bridges;
#[cfg(not(target_arch = "wasm32"))]
pub mod host;
#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub use bridges::ntex_http as http;
#[cfg(not(target_arch = "wasm32"))]
pub mod loader;
pub mod manifest;
pub use manifest::signature;
mod types;
pub use types::{abi, error, limits};

pub mod wasm_policy {
    pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] =
        &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];
    pub const FORBIDDEN_NATIVE_EXTENSION_STEMS: &[&str] =
        &["node", "so", "dylib", "dll", "pyd", "sl"];

    #[inline]
    pub fn strip_query_and_fragment(path: &str) -> &str {
        let s = path.split('#').next().unwrap_or(path);
        s.split('?').next().unwrap_or(s)
    }

    pub fn find_forbidden_native_extension(path: &str) -> Option<&'static str> {
        let lower = strip_query_and_fragment(path).trim().to_ascii_lowercase();
        FORBIDDEN_NATIVE_EXTENSIONS
            .iter()
            .copied()
            .find(|ext| lower.ends_with(ext))
    }

    #[inline]
    pub fn is_forbidden_native_extension(path: &str) -> bool {
        find_forbidden_native_extension(path).is_some()
    }

    #[inline]
    pub fn is_wasm_path(path: &str) -> bool {
        let clean = strip_query_and_fragment(path).trim();
        clean.len() >= 5 && clean[clean.len() - 5..].eq_ignore_ascii_case(".wasm")
    }
}

pub use abi::*;
#[cfg(not(target_arch = "wasm32"))]
pub use bridges::*;
pub use error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
#[cfg(not(target_arch = "wasm32"))]
pub use host::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, WasmEvent, WasmFsScope,
    WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService, WasmStoreState,
    format_capability_denial, format_capability_denial_with_source,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub use http::{
    HTTP_ROUTE_EVENT_PREFIX, WasmHttpBridge, WasmHttpErrorHook, wasm_plugin_handler,
    wasm_route_event_name,
};
pub use limits::WasmResourceProfile;
#[cfg(not(target_arch = "wasm32"))]
pub use limits::*;
#[cfg(not(target_arch = "wasm32"))]
pub use loader::{
    CompiledWasmPlugin, FORBIDDEN_NATIVE_EXTENSIONS, WasmEventDropHook, WasmPluginErrorHook,
    WasmPluginHandle, WasmPluginHandleSlot, WasmPluginLoader, WasmPluginObserver,
    WasmSignatureVerifier, sha256_bytes, sha256_hex, validate_wasm_component_header,
};
pub use manifest::*;
pub use signature::*;
pub use wasm_policy::{
    FORBIDDEN_NATIVE_EXTENSION_STEMS, find_forbidden_native_extension,
    is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment,
};
