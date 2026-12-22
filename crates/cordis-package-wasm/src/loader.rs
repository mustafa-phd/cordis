mod cache;
mod compile;
mod handle;
mod helpers;
mod instance;
mod lifecycle;
mod runtime;

pub use cache::CompiledWasmPlugin;
#[doc(hidden)]
pub use cache::InFlightCompileGuard;
pub use handle::{WasmPluginHandle, WasmPluginHandleSlot, WasmPluginObserver};
pub use helpers::{
    FORBIDDEN_NATIVE_EXTENSIONS, WasmEventDropHook, WasmPluginErrorHook, WasmSignatureVerifier,
    sha256_bytes, sha256_hex, validate_wasm_component_header,
};
pub use runtime::WasmPluginLoader;
