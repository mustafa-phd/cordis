#![forbid(unsafe_code)]
#![recursion_limit = "256"]
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
mod build_dev_and_presets_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod cli_and_scaffold_tests;
mod common;
#[cfg(feature = "runtime")]
#[path = "../../../../tests/common_cfg_val.rs"]
pub(crate) mod common_cfg_val;
#[cfg(feature = "runtime")]
#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod config_and_diagnostics_tests;
mod env_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod hardening_and_features_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod hmr_and_bridges_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod migration_parity_tests;
#[cfg(all(feature = "http", feature = "json", not(target_arch = "wasm32")))]
mod oci_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod parity_and_security_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod regression_and_boundary_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod run_wasm_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod runtime_and_supervisor_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod signing_roles_and_manifests_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod slsa_and_witness_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod trust_and_encrypted_keys_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod tuf_cli_and_oci_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod wasi_secrets_cli_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod wasm_runtime_and_bridges_tests;
