use std::fmt;

use cordis_core::{find_forbidden_native_extension, is_wasm_path};
use serde::{Deserialize, Serialize};

/// Exit code emitted by a worker to request an immediate supervisor reload without backoff.
pub const EXIT_CODE_RELOAD: i32 = 51;

/// Exit code emitted by a worker to request a clean supervisor stop without restarting.
pub const EXIT_CODE_FATAL: i32 = 52;

/// Default entry configuration path.
pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";

/// Process signal kinds forwarded between supervisor and worker over IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SignalKind {
    SigInt,
    SigTerm,
    SigHup,
    SigKill,
}

impl SignalKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigInt => "SIGINT",
            Self::SigTerm => "SIGTERM",
            Self::SigHup => "SIGHUP",
            Self::SigKill => "SIGKILL",
        }
    }

    /// Standard POSIX signal exit code (`128 + signal_number`).
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::SigHup => 129,
            Self::SigInt => 130,
            Self::SigKill => 137,
            Self::SigTerm => 143,
        }
    }
}

impl fmt::Display for SignalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Daemon supervision configuration mirroring `packages/cli-cordis/src/worker/daemon.ts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonConfig {
    /// Enable daemon supervision and IPC heartbeats.
    pub enabled: bool,
    /// Automatically restart the worker process on non-zero exit or heartbeat timeout.
    pub auto_restart: bool,
    /// Interval in milliseconds between worker heartbeat IPC frames.
    pub heartbeat_interval_ms: Option<u64>,
    /// Timeout in milliseconds before an unresponsive worker is killed with `SIGKILL`.
    pub heartbeat_timeout_ms: Option<u64>,
    /// Maximum time in milliseconds to wait for graceful shutdown before forcing exit.
    pub exit_timeout_ms: u64,
    /// Initial delay in milliseconds before restarting a crashed worker. Defaults to `1000`.
    pub restart_delay_ms: u64,
    /// Maximum backoff delay in milliseconds between crash restarts. Defaults to `30000`.
    pub max_restart_delay_ms: u64,
    /// Multiplier applied to restart delay after each consecutive crash. Defaults to `2.0`.
    pub backoff_multiplier: f64,
    /// Maximum crash restarts allowed within `crash_window_ms` before stopping. Defaults to `5`.
    pub max_restarts: usize,
    /// Sliding window in milliseconds used to count crash restarts. Defaults to `60000`.
    pub crash_window_ms: u64,
    /// Minimum uptime in milliseconds after `Start` before backoff/crash state resets. Defaults to `30000`.
    pub stability_threshold_ms: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_restart: true,
            heartbeat_interval_ms: None,
            heartbeat_timeout_ms: None,
            exit_timeout_ms: 10_000,
            restart_delay_ms: 1_000,
            max_restart_delay_ms: 30_000,
            backoff_multiplier: 2.0,
            max_restarts: 5,
            crash_window_ms: 60_000,
            stability_threshold_ms: 30_000,
        }
    }
}

/// CLI options controlling automatic `.env` cascade loading.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvLoadOptions {
    /// Active environment mode (overrides `NODE_ENV` / `"development"`).
    pub mode: Option<String>,
    /// Explicit `.env` file paths (replaces the default 4-file cascade when non-empty).
    pub env_files: Vec<String>,
    /// Skip `.env` file loading and use only process environment variables.
    pub no_env: bool,
}

/// Configuration transmitted from supervisor to worker via `IpcMessage::ConfigBootstrap`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerConfig {
    /// Base URL or root directory used by the worker.
    pub base_url: Option<String>,
    /// Entry configuration path (defaults to `./cordis.yml`).
    pub path: String,
    /// Daemon supervision options.
    pub daemon: DaemonConfig,
    /// Enable file watching / reload notifications.
    pub watch: bool,
    /// Optional validated log verbosity level or per-namespace filter directive
    /// (e.g. `"info"`, `"debug"`, `"info,http=debug,http:client=warn"`).
    pub log_level: Option<String>,
    /// Optional list of WASM plugin module paths (strictly `.wasm` only; native addons rejected).
    pub wasm_plugins: Vec<String>,
    /// Optional host service capability names injected into preloaded `--wasm` plugins
    /// (e.g. `"logger"`, `"timer"`, `"env"`, `"http"`, `"server"`).
    #[serde(default)]
    pub wasm_inject: Vec<String>,
    /// Explicit O(1) allowlist of host environment variable keys exposed via the `env` WASM RPC bridge.
    /// Empty by default so no host secrets leak to WASM plugins.
    #[serde(default)]
    pub env_allow: Vec<String>,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            path: DEFAULT_CONFIG_PATH.to_string(),
            daemon: DaemonConfig::default(),
            watch: false,
            log_level: None,
            wasm_plugins: Vec::new(),
            wasm_inject: Vec::new(),
            env_allow: Vec::new(),
        }
    }
}

impl WorkerConfig {
    /// Validates that all configured plugins are strictly WASM modules (no native dynamic libraries).
    pub fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
        for path in &self.wasm_plugins {
            validate_wasm_plugin_path(path)?;
        }
        Ok(())
    }
}

/// Error returned when a plugin violates the WASM-only execution policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPolicyError {
    pub path: String,
    pub reason: String,
}

impl fmt::Display for PluginPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "plugin policy violation for {:?}: {}",
            self.path, self.reason
        )
    }
}

impl std::error::Error for PluginPolicyError {}

/// Enforces that plugin execution is strictly WASM-only, rejecting native dynamic libraries
/// and Node.js native addons (`.node`, `.so`, `.dylib`, `.dll`).
pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(PluginPolicyError {
            path: path.to_string(),
            reason: "plugin path cannot be empty".to_string(),
        });
    }
    if let Some(ext) = find_forbidden_native_extension(trimmed) {
        return Err(PluginPolicyError {
            path: path.to_string(),
            reason: format!(
                "native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed"
            ),
        });
    }
    if !is_wasm_path(trimmed) {
        return Err(PluginPolicyError {
            path: path.to_string(),
            reason: "only .wasm plugin modules are supported".to_string(),
        });
    }
    Ok(())
}
