mod decl;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod manifest;
mod manifest_schema;
mod native_host;
mod spawner;
mod types;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod wasm_path;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod wasm_table;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod wasm_validation;

#[doc(hidden)]
pub use decl::{SpecIsolateState, apply_decl_intercepts, parse_fs_intercept};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use manifest::{parse_decl_wasm_manifest, validate_decl_wasm_config};
pub use manifest_schema::decl_wasm_manifest_schema;
pub use native_host::NativeSpecHost;
pub use spawner::build_spec_spawner;
#[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
pub(crate) use spawner::build_spec_spawner_with_isolates;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub(crate) use spawner::build_spec_spawner_with_wasm_and_isolates;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub use spawner::lower_config_value_to_entries;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use spawner::{build_spec_spawner_with_wasm, build_spec_spawner_with_wasm_profile};
#[doc(hidden)]
pub use types::GlobalRealmMap;
pub(crate) use types::resolve_inner_fiber;
pub use types::{
    ActiveIsolateMap, ComponentMap, WasmExprEvaluator, is_native_dynamic_library, is_wasm_specifier,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use wasm_table::{ActiveWasmPlugin, WasmPluginTable};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub(crate) use wasm_validation::new_shared_validated_wasm_batch;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub use wasm_validation::{
    ValidatedWasmBatch, ValidatedWasmEntry, decl_validation_key, prevalidate_wasm_actions_async,
    prevalidate_wasm_actions_async_with_profile, validate_wasm_actions_sync,
    validate_wasm_actions_sync_with_profile,
};
