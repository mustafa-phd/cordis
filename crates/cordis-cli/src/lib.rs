#![recursion_limit = "256"]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

#[doc(hidden)]
#[cfg(all(any(feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub mod builder;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
#[cfg(feature = "runtime")]
pub mod runtime;
#[doc(hidden)]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use cordis_package_wasm::bridges as wasm_bridges;

// ── Minimal CLI & Runtime Public Surface (used by `main.rs`) ────────────────
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub use builder::{run_build_with_cli_env, run_dev_with_cli_env};
#[cfg(not(target_arch = "wasm32"))]
pub use cli::discover_config_path;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use cli::env::loader::load_cli_env_for_config;
#[cfg(feature = "runtime")]
pub use cli::env::loader::{CliEnvResult, extra_env_pairs, report_env_parse_warnings};
#[cfg(feature = "runtime")]
pub use cli::scaffold::ScaffoldOptions;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use cli::scaffold::run_scaffold_with_args;
pub use cli::{CORDIS_VERSION, CliError, extract_global_cwd, format_error, generate_completions};
#[cfg(feature = "runtime")]
pub use cli::{CliAction, GraphFormat, parse_args};
#[cfg(feature = "runtime")]
pub use runtime::config::{EnvLoadOptions, WorkerConfig};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use runtime::diagnostics::integrity::{run_keygen, run_manifest, run_schema, run_schema_file, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm, run_wit};
#[cfg(feature = "runtime")]
pub use runtime::diagnostics::{ConfigOutput, format_check_report, format_dependency_graph, format_doctor_report, format_info};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use runtime::diagnostics::{build_dependency_graph_with_env_and_overrides, format_report_json, run_check, run_config, run_doctor, try_collect_info};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use runtime::worker::supervisor::{Supervisor, WORKER_IPC_FLAG, WorkerLaunchSpec};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use runtime::worker::{format_startup_error, run_in_process_with_env, run_supervised_worker};
