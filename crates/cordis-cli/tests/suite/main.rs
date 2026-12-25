#![forbid(unsafe_code)]
#![recursion_limit = "256"]

mod common;

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
mod build_dev_and_presets_tests;
#[cfg(feature = "runtime")]
mod cli_and_scaffold_tests;
#[cfg(feature = "runtime")]
mod config_and_diagnostics_tests;
mod env_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod hmr_and_bridges_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod runtime_and_supervisor_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod signing_roles_and_manifests_tests;
#[cfg(feature = "runtime")]
mod wasm_runtime_and_bridges_tests;
