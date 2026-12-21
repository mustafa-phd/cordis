#![forbid(unsafe_code)]

//! Native Rust CLI and daemon process supervisor for Cordis (`cordis-cli-cordis`).
//!
//! Replaces `packages/cli-cordis` Node.js worker forking and JSON IPC with:
//! - CLI registration (`--version`, `run [url]` with `-d/--daemon`, `-w/--watch`, `--log-level`,
//!   `--in-process`) via [`cordis_cli`]
//! - Length-prefixed `postcard` binary IPC framing (`ConfigBootstrap`, `Start`, `Shared`,
//!   `Heartbeat`, `Exit`) with strict maximum frame size enforcement
//! - Zero JSON environment variables and strictly WASM-only plugin policy
//! - Daemon supervision rules (exit codes `51`/`52`, heartbeat timeout `SIGKILL`,
//!   `SIGINT`/`SIGTERM` forwarding, `stability_threshold` reset, and exponential crash backoff)

pub mod cli;
pub mod config;
pub mod diagnostics;
pub mod ipc;
pub mod policy;

#[cfg(not(target_arch = "wasm32"))]
mod runtime;
#[cfg(not(target_arch = "wasm32"))]
pub mod supervisor;
#[cfg(not(target_arch = "wasm32"))]
pub mod worker;

pub use cli::{
    build_cli, parse_args, parse_input, render_completions, CheckOptions, CliAction, DoctorOptions,
    InfoOptions, RunOptions, CORDIS_VERSION,
};
pub use config::{
    validate_wasm_plugin_path, DaemonConfig, PluginPolicyError, SignalKind, WorkerConfig,
    DEFAULT_CONFIG_PATH, EXIT_CODE_FATAL, EXIT_CODE_RELOAD,
};
pub use diagnostics::{
    check_yaml_content, collect_info, format_check_report, format_doctor_report, format_info,
    format_log_level, run_check, run_doctor, CheckDiagnostic, CheckDiagnosticKind, CheckReport,
    CheckStatus, DoctorCheck, DoctorReport, InfoReport, WASM_MAGIC_HEADER, WASM_POLICY_STATUS,
};
#[cfg(not(target_arch = "wasm32"))]
pub use diagnostics::{run_check_file, run_doctor_with_env};
pub use ipc::{
    decode_frame, encode_frame, ConfigBootstrap, ExitPayload, HeartbeatPayload, IpcError,
    IpcMessage, SharedState, StartPayload, DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN,
};
pub use policy::{ExitDecision, SupervisorPolicy, WorkerExitStatus};

#[cfg(not(target_arch = "wasm32"))]
pub use supervisor::{Supervisor, SupervisorOutcome, WorkerLaunchSpec, WORKER_IPC_FLAG};
#[cfg(not(target_arch = "wasm32"))]
pub use worker::{
    format_startup_error, run_in_process, run_supervised_worker, run_supervised_worker_default,
    NativeRuntime, PreloadedWasmPlugin,
};
