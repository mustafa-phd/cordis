#![forbid(unsafe_code)]
#![recursion_limit = "256"]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

macro_rules! pub_structs {
  ($($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* pub struct $name { $($(#[$fm])* pub $f: $t),* })*
  };
}

#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
macro_rules! priv_structs {
  ($($(#[$m:meta])* $vis:vis struct $name:ident { $($(#[$fm:meta])* $fvis:vis $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* $vis struct $name { $($(#[$fm])* $fvis $f: $t),* })*
  };
}

macro_rules! impl_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl std::fmt::Display for $ty {
      fn fmt(&self, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let $s = self;
        $body
      }
    }
    impl std::error::Error for $ty {}
  };
  ($ty:ty, $s:ident => { $($pat:pat => $fmt:expr),* $(,)? }) => {
    impl std::fmt::Display for $ty {
      fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let $s = self;
        match $s { $($pat => $fmt(f)),* }
      }
    }
    impl std::error::Error for $ty {}
  };
}

#[doc(hidden)]
#[cfg(all(any(feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub mod builder;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod runtime;
#[doc(hidden)]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use cordis_package_wasm::bridges as wasm_bridges;

// ── Minimal CLI & Runtime Public Surface (used by `main.rs`) ────────────────
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub use builder::{run_build_with_cli_env_and_output, run_dev_with_cli_env_and_output};
#[cfg(not(target_arch = "wasm32"))]
pub use cli::discover_config_path;
pub use cli::{CORDIS_VERSION, CliError, ColorChoice, extract_global_cwd, extract_global_options, format_error_with_color, generate_completions};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {
  cli::env::loader::load_cli_env_for_config,
  cli::scaffold::run_scaffold_with_args,
  cli::{CliAction, GraphFormat, parse_args},
  runtime::config::{EnvLoadOptions, WorkerConfig},
  runtime::diagnostics::integrity::{run_keygen, run_manifest, run_schema, run_schema_file, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm, run_wit},
  runtime::diagnostics::{
    ConfigOutput, build_dependency_graph_with_env_and_overrides, format_check_report, format_dependency_graph, format_doctor_report, format_info, format_report_json, run_check, run_config,
    run_doctor, try_collect_info,
  },
  runtime::worker::supervisor::{Supervisor, WORKER_IPC_FLAG, WorkerLaunchSpec},
  runtime::worker::{format_startup_error, run_in_process_with_env, run_supervised_worker},
};
#[cfg(feature = "runtime")]
pub use {
  cli::env::loader::{CliEnvResult, extra_env_pairs, report_env_parse_warnings},
  cli::scaffold::ScaffoldOptions,
};
