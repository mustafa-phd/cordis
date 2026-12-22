#![forbid(unsafe_code)]

mod cli_and_yaml;
mod config_tests;
#[cfg(not(target_arch = "wasm32"))]
mod doctor_overlays;
#[cfg(not(target_arch = "wasm32"))]
mod native_checks;
#[cfg(not(target_arch = "wasm32"))]
mod phase2_checks;
#[cfg(not(target_arch = "wasm32"))]
mod schema_export;
mod wasm_manifest_validation;
