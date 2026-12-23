//! Minimal Wasmtime Component Model byte-bus host runtime for Cordis (`cordis:plugin@1.0.0`).

#![recursion_limit = "256"]
#![cfg_attr(not(feature = "host"), no_std)]

extern crate alloc;

pub mod wire;

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod host;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod loader;
#[cfg(feature = "host")]
pub mod manifest;
#[cfg(feature = "host")]
pub use manifest::signature;
#[cfg(feature = "host")]
mod types;
#[cfg(feature = "host")]
pub use types::{abi, error, limits};

#[cfg(feature = "host")]
pub mod wasm_policy {
  pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];
  pub const FORBIDDEN_NATIVE_EXTENSION_STEMS: &[&str] = &["node", "so", "dylib", "dll", "pyd", "sl"];

  #[inline]
  pub fn strip_query_and_fragment(path: &str) -> &str {
    let s = path.split('#').next().unwrap_or(path);
    s.split('?').next().unwrap_or(s)
  }

  pub fn find_forbidden_native_extension(path: &str) -> Option<&'static str> {
    let lower = strip_query_and_fragment(path).trim().to_ascii_lowercase();
    FORBIDDEN_NATIVE_EXTENSIONS.iter().copied().find(|ext| lower.ends_with(ext))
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

#[cfg(feature = "host")]
pub use abi::*;
#[cfg(feature = "host")]
pub use error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use host::{
  CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, WasmEvent, WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService, WasmStoreState, Wire, format_capability_denial,
  format_capability_denial_with_source,
};
#[cfg(feature = "host")]
pub use limits::WasmResourceProfile;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use limits::*;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use loader::{
  CompiledWasmPlugin, FORBIDDEN_NATIVE_EXTENSIONS, WasmAllocatorMetricsSnapshot, WasmEventDropHook, WasmLoaderMetricsSnapshot, WasmPluginErrorHook, WasmPluginHandle, WasmPluginHandleSlot,
  WasmPluginHealth, WasmPluginLoader, WasmPluginMetricsSnapshot, WasmPluginObserver, WasmPoolMetrics, WasmSignatureVerifier, sha256_bytes, sha256_hex, validate_wasm_component_header,
};
#[cfg(feature = "host")]
pub use manifest::*;
#[cfg(feature = "host")]
pub use signature::*;
#[cfg(feature = "host")]
pub use wasm_policy::{FORBIDDEN_NATIVE_EXTENSION_STEMS, find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment};
