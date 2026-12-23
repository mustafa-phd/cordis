#![forbid(unsafe_code)]
#![recursion_limit = "256"]

mod common;

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod atomic_keys_ipc_template_tests;
#[cfg(all(feature = "runtime", feature = "builder", feature = "integrity", not(target_arch = "wasm32")))]
mod bounded_io_and_lookup_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod bridge_hardening_and_kv_buckets_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod build_dev_doctor_presets_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod cli_and_cwd_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod cli_bugfix_integration_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod cli_diagnostics_bridges_hmr_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod consolidation_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod diagnostics_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod env_polyglot_security_tests;
mod env_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod feature_diagnostics_tests;
#[cfg(feature = "runtime")]
mod group_tests;
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
mod hmr_integration;
#[cfg(feature = "runtime")]
mod include_tests;
#[cfg(feature = "runtime")]
mod interpolate_tests;
#[cfg(feature = "runtime")]
mod json_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod ledger_cli_tests;
#[cfg(feature = "runtime")]
mod overlay_patch_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod overrides_and_security_tests;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
mod preset_and_guest_decoder_tests;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
mod runtime_and_dev_tests;
#[cfg(feature = "runtime")]
mod scaffold_templates_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod scaffold_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod scaffold_unit_tests;
#[cfg(feature = "runtime")]
mod staged_env_provenance_tests;
#[cfg(all(unix, feature = "runtime"))]
mod supervisor_heartbeat_signal_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod wasm_bridges_hardening_tests;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod wasm_http_streaming_tests;
#[cfg(feature = "runtime")]
mod wasm_tests;
#[cfg(all(feature = "runtime", feature = "builder", not(target_arch = "wasm32")))]
mod wit_templates_tests;
#[cfg(feature = "runtime")]
mod yaml_tests;
