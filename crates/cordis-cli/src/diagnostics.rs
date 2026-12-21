//! Read-only environment info, configuration validation (`check`), and local
//! health diagnostics (`doctor`) for `cordis-cli-cordis`.
//!
//! All filesystem probes are gated behind `#[cfg(not(target_arch = "wasm32"))]`
//! so `cordis-cli-cordis` stays cleanly buildable on `wasm32-unknown-unknown`.

mod check;
mod doctor;
mod graph;
mod info;
mod schema;
mod service_validation;

/// Expected 4-byte WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC_HEADER: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Policy summary printed by `cordis info`.
pub const WASM_POLICY_STATUS: &str = "wasm-only (.wasm required; native addons rejected)";

pub use check::{
    CheckDiagnostic, CheckDiagnosticKind, CheckReport, check_yaml_content, format_check_report,
    run_check,
};
#[cfg(not(target_arch = "wasm32"))]
pub use check::{run_check_file, run_check_file_with_mode};
pub use doctor::{
    CheckStatus, DoctorCheck, DoctorReport, build_env_doctor_check, format_doctor_report,
    run_doctor,
};
#[cfg(not(target_arch = "wasm32"))]
pub use doctor::{run_doctor_with_env, run_doctor_with_options};
pub use graph::{GraphOutput, build_dependency_graph_for_config, format_dependency_graph};
#[cfg(not(target_arch = "wasm32"))]
pub use info::format_report_json;
pub use info::{InfoReport, collect_info, format_info, format_log_level};
pub use schema::builtin_plugin_schema;
