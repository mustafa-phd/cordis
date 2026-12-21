mod decl;
#[cfg(not(target_arch = "wasm32"))]
mod manifest;
mod native_host;
mod spawner;
mod types;
#[cfg(not(target_arch = "wasm32"))]
mod wasm_path;
#[cfg(not(target_arch = "wasm32"))]
mod wasm_table;
#[cfg(not(target_arch = "wasm32"))]
mod wasm_validation;

#[cfg(not(target_arch = "wasm32"))]
pub use manifest::{parse_decl_wasm_manifest, validate_decl_wasm_config};
pub use native_host::NativeSpecHost;
pub use spawner::build_spec_spawner;
#[cfg(target_arch = "wasm32")]
pub(crate) use spawner::build_spec_spawner_with_isolates;
#[cfg(not(target_arch = "wasm32"))]
pub use spawner::build_spec_spawner_with_wasm;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use spawner::build_spec_spawner_with_wasm_and_isolates;
pub use types::{
    ActiveIsolateMap, ComponentMap, WasmExprEvaluator, is_native_dynamic_library, is_wasm_specifier,
};
pub(crate) use types::{GlobalRealmMap, resolve_inner_fiber};
#[cfg(not(target_arch = "wasm32"))]
pub use wasm_table::{ActiveWasmPlugin, WasmPluginTable};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use wasm_validation::{
    ValidatedWasmBatch, new_shared_validated_wasm_batch, prevalidate_wasm_actions_async,
};
