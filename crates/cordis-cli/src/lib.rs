#![recursion_limit = "256"]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub mod builder;
pub mod cli;
#[cfg(feature = "runtime")]
pub mod config;
#[cfg(feature = "runtime")]
pub mod diagnostics;
pub mod env;
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub mod hmr;
#[cfg(feature = "runtime")]
pub mod include;
#[cfg(feature = "integrity")]
pub use diagnostics::integrity;
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use env::io;
#[cfg(feature = "runtime")]
pub mod scaffold;
#[cfg(feature = "runtime")]
pub mod supervisor;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod wasm_bridges;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod worker;

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub use builder::{
  BuildError, DEFAULT_IGNORED_WATCH_DIRS, ResolvedPluginBuild, build_single_plugin_with_signing, is_allowed_preset_compiler, matches_source_watch_path_with_filters, preset_build_steps,
  run_build_with_cli_env, run_dev_with_cli_env, validate_polyglot_plugin_source, validate_rust_plugin_source,
};
pub use cli::{CMD_SPECS, CORDIS_VERSION, CliError, Shell, extract_global_cwd, find_closest_match, find_command, format_error, generate_completions, show_command_help, show_command_list};
#[cfg(feature = "runtime")]
pub use cli::{CliAction, GraphFormat, KeygenOptions, SignWasmOptions, VerifyWasmOptions, parse_args};
#[cfg(feature = "runtime")]
pub use config::{EnvLoadOptions, PluginToolchain, WorkerConfig, normalize_config_keys};
#[cfg(feature = "runtime")]
pub use diagnostics::{ConfigOutput, check_yaml_content, format_check_report, format_dependency_graph, format_doctor_report, format_info};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use diagnostics::{build_dependency_graph_with_env_and_overrides, format_report_json, run_check, run_check_with_env, run_config, run_doctor, run_doctor_with_env, try_collect_info};
#[cfg(feature = "runtime")]
pub use env::loader::{CliEnvResult, extra_env_pairs, is_dangerous_env_key, report_env_parse_warnings};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use env::loader::{load_cli_env_for_config, load_cli_env_for_config_with_process_env};
#[cfg(all(feature = "integrity", not(target_arch = "wasm32")))]
pub use integrity::{load_secret_key, load_secret_key_async, run_keygen, run_manifest, run_schema, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm, run_wit};
#[cfg(feature = "runtime")]
pub use scaffold::ScaffoldOptions;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use scaffold::run_scaffold_with_args;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use supervisor::{Supervisor, WORKER_IPC_FLAG, WorkerLaunchSpec};
#[cfg(all(feature = "template", not(target_arch = "wasm32")))]
pub use worker::builtin_registry::parse_template_config_value;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use worker::{
  builtin_registry::{parse_env_config_value, register_builtin_components},
  format_startup_error, resolve_watched_env_paths, run_in_process_with_env, run_supervised_worker,
};
