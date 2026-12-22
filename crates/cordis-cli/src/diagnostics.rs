//! Read-only environment info, configuration validation (`check`), and local
//! health diagnostics (`doctor`) for `cordis-cli`.
//!
//! All filesystem probes are gated behind `#[cfg(not(target_arch = "wasm32"))]`
//! so `cordis-cli` stays cleanly buildable on `wasm32-unknown-unknown`.

mod check;
mod config;
mod doctor;
mod graph;
mod info;
mod json_schema;
mod schema;
mod service_validation;

/// Expected 4-byte WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC_HEADER: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Policy summary printed by `cordis info`.
pub const WASM_POLICY_STATUS: &str = "wasm-only (.wasm required; native addons rejected)";

pub use check::{
    CheckDiagnostic, CheckDiagnosticKind, CheckReport, ConfigLayerSource, ResolvedConfig,
    check_yaml_content, format_check_report, run_check,
};
#[cfg(not(target_arch = "wasm32"))]
pub use check::{resolve_config_file_with_mode, run_check_file, run_check_file_with_mode};
#[cfg(not(target_arch = "wasm32"))]
pub use config::run_config_with_process_env;
pub use config::{
    ConfigDiffEntry, ConfigDiffKind, ConfigDiffOrigin, ConfigDiffReport, ConfigEnvOrigin,
    ConfigOriginEntry, ConfigOriginReport, ConfigOutput, REDACTED_VALUE, diff_resolved_configs,
    extract_referenced_env_vars, format_config_diff, format_resolved_config, lookup_config_key,
    redact_config_value, run_config,
};
pub use doctor::{
    CheckStatus, DoctorCheck, DoctorReport, build_env_doctor_check, format_doctor_report,
    run_doctor,
};
#[cfg(not(target_arch = "wasm32"))]
pub use doctor::{run_doctor_with_env, run_doctor_with_options, run_doctor_with_options_and_mode};
pub use graph::{
    GraphOutput, build_dependency_graph_for_config, format_dependency_graph, to_dot, to_mermaid,
    write_dot, write_mermaid,
};
#[cfg(not(target_arch = "wasm32"))]
pub use info::format_report_json;
pub use info::{InfoReport, collect_info, format_info, format_log_level};
pub use schema::{builtin_plugin_schema, export_config_json_schema};
