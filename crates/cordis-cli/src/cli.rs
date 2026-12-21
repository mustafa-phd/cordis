mod commands;
mod options;
mod types;

pub use commands::{build_cli, parse_args, parse_input, render_completions};
pub(crate) use options::resolve_env_log_filter_spec;
#[cfg(not(target_arch = "wasm32"))]
#[allow(unused_imports)]
pub(crate) use options::resolve_env_log_format;
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(unused_imports)]
pub(crate) use options::resolve_env_log_format_from;
pub use types::{
    BuildOptions, CORDIS_VERSION, CheckOptions, CliAction, ConfigFormat, ConfigOptions, DevOptions,
    DoctorOptions, GraphFormat, InfoOptions, KeygenOptions, ManifestAction, ManifestCompileOptions,
    ManifestInspectOptions, ManifestValidateOptions, RunOptions, ScaffoldActionOptions,
    SignLedgerOptions, SignWasmOptions, VerifyWasmOptions, WitOptions,
};
