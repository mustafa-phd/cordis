use std::fmt;

use cordis_package_wasm::{WasmResourceProfile, find_forbidden_native_extension, is_wasm_path};
use cordis_spec::{ConfigValue, GROUP_NAME};
use serde::{Deserialize, Serialize};

/// Exit code emitted by a worker to request an immediate supervisor reload without backoff.
pub const EXIT_CODE_RELOAD: i32 = 51;

/// Exit code emitted by a worker to request a clean supervisor stop without restarting.
pub const EXIT_CODE_FATAL: i32 = 52;

/// Default entry configuration path.
pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";

/// Default Rust WebAssembly compilation target for source-backed Cordis plugins.
pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";

/// Default debounce window in milliseconds for `cordis dev` source watching.
pub const DEFAULT_DEV_DEBOUNCE_MS: u64 = 150;

/// Default loopback port for the `cordis dev` HMR HTTP control server (`0` selects an ephemeral port).
pub const DEFAULT_DEV_HMR_PORT: u16 = 0;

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

/// Supported WebAssembly plugin build toolchain presets for `cordis build` and `cordis dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginToolchain {
    /// Automatically detect the toolchain from project marker files in `source`.
    Auto,
    /// Rust (`cargo build --target <target>`).
    Rust,
    /// C (`clang --target=<target>` / `cmake` / `make`).
    C,
    /// C++ (`clang++ --target=<target>` / `cmake` / `make`).
    Cpp,
    /// Go / TinyGo (`tinygo build -target <target>`).
    Go,
    /// Python (`componentize-py`).
    Python,
    /// JavaScript (`jco componentize`).
    Js,
    /// TypeScript (`jco componentize`).
    Ts,
}

impl PluginToolchain {
    /// Parses a toolchain preset string (case-insensitive, zero regex).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "rust" | "rs" | "cargo" => Ok(Self::Rust),
            "c" => Ok(Self::C),
            "cpp" | "c++" | "cxx" => Ok(Self::Cpp),
            "go" | "tinygo" => Ok(Self::Go),
            "python" | "py" => Ok(Self::Python),
            "js" | "javascript" => Ok(Self::Js),
            "ts" | "typescript" => Ok(Self::Ts),
            other => Err(format!(
                "unsupported plugin toolchain \"{other}\" (expected one of: auto, rust, c, cpp, go, python, js, ts)"
            )),
        }
    }

    /// Returns the canonical lowercase preset name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rust => "rust",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Go => "go",
            Self::Python => "python",
            Self::Js => "js",
            Self::Ts => "ts",
        }
    }
}

impl fmt::Display for PluginToolchain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Default WIT world targeted by polyglot toolchain presets.
pub const DEFAULT_WIT_WORLD: &str = "plugin";

/// Supported WIT worlds for polyglot plugin builds.
pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin", "plugin-with-schema"];

/// Validates a WIT world name (`plugin` or `plugin-with-schema`) and returns its canonical name.
pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
    match raw.trim() {
        "plugin" => Ok("plugin"),
        "plugin-with-schema" => Ok("plugin-with-schema"),
        other => Err(format!(
            "unsupported WIT world \"{other}\" (expected one of: {})",
            SUPPORTED_WIT_WORLDS.join(", ")
        )),
    }
}

/// Declarative source-to-WASM build configuration for a single Cordis plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBuildConfig {
    /// Optional human-readable identifier for this plugin build.
    #[serde(default)]
    pub id: Option<String>,
    /// Source crate or project directory to compile (relative to config directory or absolute).
    pub source: String,
    /// Optional polyglot toolchain preset (`rust`, `c`, `cpp`, `go`, `python`, `js`, `ts`, `auto`).
    /// When omitted or `auto` and `build` is empty, `cordis-cli` deterministically probes marker files.
    #[serde(default)]
    pub toolchain: Option<PluginToolchain>,
    /// Optional WIT world targeted by polyglot presets (`plugin` or `plugin-with-schema`).
    /// Defaults to `plugin` when omitted and not overridden via `--world`.
    #[serde(default)]
    pub world: Option<String>,
    /// Optional ML-DSA-65 secret key path used to sign this plugin's `.wasm` output (`.wasm.sig`).
    #[serde(default)]
    pub sign_key: Option<String>,
    /// Additional watch paths (files or directories) relative to `source` or the config directory.
    /// When empty, defaults to watching `source` using the active toolchain preset's O(1) watch set.
    #[serde(default)]
    pub watch: Vec<String>,
    /// Relative paths or glob patterns excluded from source watching for this plugin.
    #[serde(default)]
    pub watch_ignore: Vec<String>,
    /// Additional directory component names excluded from source watching in O(1) via `HashSet`.
    #[serde(default)]
    pub ignore_dirs: Vec<String>,
    /// Additional file extensions (with or without leading `.`) that trigger plugin rebuilds.
    #[serde(default)]
    pub watch_extensions: Vec<String>,
    /// Optional explicit build command argument vector (`[program, arg1, ...]`).
    /// Executed directly via `tokio::process::Command` without shell interpolation.
    /// When empty, synthesized from `toolchain` (or auto-detected marker files).
    #[serde(default)]
    pub build: Vec<String>,
    /// Destination `.wasm` plugin artifact path (strictly `.wasm` only; native addons rejected).
    pub output: String,
    /// Optional intermediate `.wasm` artifact path produced by the build command when different
    /// from `output`, which is validated and atomically copied into `output`.
    #[serde(default)]
    pub artifact: Option<String>,
}

impl PluginBuildConfig {
    /// Validates that this plugin build configuration satisfies the WASM-only execution policy
    /// and has a non-empty source path and valid argv (when custom `build` is provided).
    pub fn validate(&self) -> Result<(), PluginPolicyError> {
        if self.source.trim().is_empty() {
            return Err(PluginPolicyError {
                path: self.output.clone(),
                reason: "plugin build `source` path cannot be empty".to_string(),
            });
        }
        validate_wasm_plugin_path(&self.output)?;
        if let Some(ref artifact) = self.artifact {
            validate_wasm_plugin_path(artifact)?;
        }
        if let Some(ref world) = self.world {
            validate_wit_world(world).map_err(|reason| PluginPolicyError {
                path: self.output.clone(),
                reason,
            })?;
        }
        if let Some(ref sign_key) = self.sign_key
            && sign_key.trim().is_empty()
        {
            return Err(PluginPolicyError {
                path: self.output.clone(),
                reason: "plugin build `sign_key` path cannot be empty".to_string(),
            });
        }
        if let Some(program) = self.build.first()
            && program.trim().is_empty()
        {
            return Err(PluginPolicyError {
                path: self.output.clone(),
                reason: "plugin build command program (argv[0]) cannot be empty".to_string(),
            });
        }
        Ok(())
    }
}

/// Error returned when extracting declarative [`PluginBuildConfig`] entries from a config tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginBuildConfigError {
    Policy(PluginPolicyError),
    InvalidField { entry: String, message: String },
}

impl fmt::Display for PluginBuildConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "{err}"),
            Self::InvalidField { entry, message } => {
                write!(f, "invalid plugin build config for {entry:?}: {message}")
            }
        }
    }
}

impl std::error::Error for PluginBuildConfigError {}

impl From<PluginPolicyError> for PluginBuildConfigError {
    fn from(err: PluginPolicyError) -> Self {
        Self::Policy(err)
    }
}

/// Extracts and validates all declarative [`PluginBuildConfig`] entries from a parsed
/// `cordis-spec` [`ConfigValue`] tree.
///
/// Recognizes plugin objects with a `source` field inside:
/// - Top-level entry arrays (`cordis.yml` spec lists)
/// - `@cordisjs/group` nested `config` arrays
/// - `plugins`, `wasm_plugins` / `wasmPlugins`, and `builds` / `plugin_builds` / `pluginBuilds`
pub fn extract_plugin_builds(
    value: &ConfigValue,
) -> Result<Vec<PluginBuildConfig>, PluginBuildConfigError> {
    let mut out = Vec::new();
    collect_plugin_builds(value, &mut out)?;
    Ok(out)
}

fn collect_plugin_builds(
    value: &ConfigValue,
    out: &mut Vec<PluginBuildConfig>,
) -> Result<(), PluginBuildConfigError> {
    match value {
        ConfigValue::RawValue(inner) => collect_plugin_builds(inner, out),
        ConfigValue::Array(items) => {
            for item in items {
                collect_plugin_builds(item, out)?;
            }
            Ok(())
        }
        ConfigValue::Object(entries) => {
            if value.spec_name() == Some(GROUP_NAME) {
                if let Some(cfg) = value.get("config") {
                    collect_plugin_builds(cfg, out)?;
                }
                return Ok(());
            }

            if let Some(source_val) = value.get("source") {
                let id = value
                    .get("id")
                    .and_then(ConfigValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let entry_label = id
                    .clone()
                    .or_else(|| {
                        value
                            .get("name")
                            .and_then(ConfigValue::as_str)
                            .map(ToString::to_string)
                    })
                    .unwrap_or_else(|| "<plugin>".to_string());

                let Some(source) = source_val
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                else {
                    return Err(PluginBuildConfigError::InvalidField {
                        entry: entry_label,
                        message: "`source` must be a non-empty string path".to_string(),
                    });
                };

                let output = value
                    .get("output")
                    .and_then(ConfigValue::as_str)
                    .or_else(|| value.get("name").and_then(ConfigValue::as_str))
                    .or_else(|| value.get("wasm").and_then(ConfigValue::as_str))
                    .or_else(|| value.get("path").and_then(ConfigValue::as_str))
                    .map(str::trim)
                    .map(ToString::to_string)
                    .ok_or_else(|| PluginBuildConfigError::InvalidField {
                        entry: entry_label.clone(),
                        message:
                            "plugin with `source` must declare a `.wasm` `output` (or `name`) path"
                                .to_string(),
                    })?;

                let artifact = match value.get("artifact") {
                    None | Some(ConfigValue::Null) => None,
                    Some(v) => {
                        let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                            return Err(PluginBuildConfigError::InvalidField {
                                entry: entry_label,
                                message: "`artifact` must be a non-empty `.wasm` path string"
                                    .to_string(),
                            });
                        };
                        Some(s.to_string())
                    }
                };

                let toolchain = match value.get("toolchain") {
                    None | Some(ConfigValue::Null) => None,
                    Some(v) => {
                        let Some(raw) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                            return Err(PluginBuildConfigError::InvalidField {
                                entry: entry_label,
                                message: "`toolchain` must be a non-empty preset string (auto, rust, c, cpp, go, python, js, ts)".to_string(),
                            });
                        };
                        let parsed = PluginToolchain::parse(raw).map_err(|message| {
                            PluginBuildConfigError::InvalidField {
                                entry: entry_label.clone(),
                                message,
                            }
                        })?;
                        Some(parsed)
                    }
                };

                let world = match value.get("world") {
                    None | Some(ConfigValue::Null) => None,
                    Some(v) => {
                        let Some(raw) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                            return Err(PluginBuildConfigError::InvalidField {
                                entry: entry_label,
                                message: "`world` must be a non-empty string (plugin, plugin-with-schema)".to_string(),
                            });
                        };
                        let canonical = validate_wit_world(raw).map_err(|message| {
                            PluginBuildConfigError::InvalidField {
                                entry: entry_label.clone(),
                                message,
                            }
                        })?;
                        Some(canonical.to_string())
                    }
                };

                let sign_key_raw = value
                    .get("sign_key")
                    .filter(|v| !matches!(v, ConfigValue::Null))
                    .or_else(|| value.get("signKey"));
                let sign_key = match sign_key_raw {
                    None | Some(ConfigValue::Null) => None,
                    Some(v) => {
                        let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                            return Err(PluginBuildConfigError::InvalidField {
                                entry: entry_label,
                                message: "`sign_key` must be a non-empty secret key path string"
                                    .to_string(),
                            });
                        };
                        Some(s.to_string())
                    }
                };

                let watch = parse_non_empty_string_list(value.get("watch"), "watch", &entry_label)?;
                let watch_ignore_raw = value
                    .get("watch_ignore")
                    .filter(|v| !matches!(v, ConfigValue::Null))
                    .or_else(|| value.get("watchIgnore"));
                let watch_ignore =
                    parse_non_empty_string_list(watch_ignore_raw, "watch_ignore", &entry_label)?;
                let ignore_dirs_raw = value
                    .get("ignore_dirs")
                    .filter(|v| !matches!(v, ConfigValue::Null))
                    .or_else(|| value.get("ignoreDirs"));
                let ignore_dirs =
                    parse_non_empty_string_list(ignore_dirs_raw, "ignore_dirs", &entry_label)?;
                let watch_extensions_raw = value
                    .get("watch_extensions")
                    .filter(|v| !matches!(v, ConfigValue::Null))
                    .or_else(|| value.get("watchExtensions"));
                let watch_extensions = parse_non_empty_string_list(
                    watch_extensions_raw,
                    "watch_extensions",
                    &entry_label,
                )?;
                let build = parse_build_argv(value.get("build"), &entry_label)?;

                let cfg = PluginBuildConfig {
                    id,
                    source,
                    toolchain,
                    world,
                    sign_key,
                    watch,
                    watch_ignore,
                    ignore_dirs,
                    watch_extensions,
                    build,
                    output,
                    artifact,
                };
                cfg.validate()?;
                out.push(cfg);
                return Ok(());
            }

            for (key, val) in entries {
                match key.as_str() {
                    "plugins" | "wasm_plugins" | "wasmPlugins" | "builds" | "plugin_builds"
                    | "pluginBuilds" => match val {
                        ConfigValue::Object(map) => {
                            for (plugin_key, plugin_val) in map {
                                if plugin_val.get("source").is_some() {
                                    // If `output` is omitted in a map entry, allow the map key as fallback.
                                    if plugin_val.get("output").is_none()
                                        && plugin_val.get("name").is_none()
                                        && let ConfigValue::Object(inner_map) = plugin_val
                                    {
                                        let mut cloned = inner_map.clone();
                                        cloned.insert(
                                            "output".to_string(),
                                            ConfigValue::String(plugin_key.clone()),
                                        );
                                        collect_plugin_builds(&ConfigValue::Object(cloned), out)?;
                                        continue;
                                    }
                                }
                                collect_plugin_builds(plugin_val, out)?;
                            }
                        }
                        _ => collect_plugin_builds(val, out)?,
                    },
                    _ => {}
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn parse_non_empty_string_list(
    raw: Option<&ConfigValue>,
    field_name: &str,
    entry_label: &str,
) -> Result<Vec<String>, PluginBuildConfigError> {
    match raw {
        None | Some(ConfigValue::Null) => Ok(Vec::new()),
        Some(ConfigValue::RawValue(inner)) => {
            parse_non_empty_string_list(Some(inner), field_name, entry_label)
        }
        Some(ConfigValue::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(PluginBuildConfigError::InvalidField {
                    entry: entry_label.to_string(),
                    message: format!("`{field_name}` entries must be non-empty strings"),
                });
            }
            Ok(vec![trimmed.to_string()])
        }
        Some(ConfigValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(PluginBuildConfigError::InvalidField {
                        entry: entry_label.to_string(),
                        message: format!("`{field_name}` must contain only non-empty strings"),
                    });
                };
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(PluginBuildConfigError::InvalidField {
            entry: entry_label.to_string(),
            message: format!("`{field_name}` must be a string or list of strings"),
        }),
    }
}

fn parse_build_argv(
    raw: Option<&ConfigValue>,
    entry_label: &str,
) -> Result<Vec<String>, PluginBuildConfigError> {
    match raw {
        None | Some(ConfigValue::Null) => Ok(Vec::new()),
        Some(ConfigValue::RawValue(inner)) => parse_build_argv(Some(inner), entry_label),
        Some(ConfigValue::Array(items)) => {
            let mut argv = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(PluginBuildConfigError::InvalidField {
                        entry: entry_label.to_string(),
                        message: "`build` argv entries must be strings".to_string(),
                    });
                };
                argv.push(s.to_string());
            }
            if argv.first().is_some_and(|p| p.trim().is_empty()) {
                return Err(PluginBuildConfigError::InvalidField {
                    entry: entry_label.to_string(),
                    message: "`build` command program (argv[0]) cannot be empty".to_string(),
                });
            }
            Ok(argv)
        }
        Some(ConfigValue::Object(map)) => {
            if let Some(cmd) = map.get("command") {
                let mut argv = parse_build_argv(Some(cmd), entry_label)?;
                if let Some(args) = map.get("args") {
                    argv.extend(parse_build_argv(Some(args), entry_label)?);
                }
                Ok(argv)
            } else {
                Err(PluginBuildConfigError::InvalidField {
                    entry: entry_label.to_string(),
                    message: "`build` object must contain a `command` argv array".to_string(),
                })
            }
        }
        Some(ConfigValue::String(_)) => Err(PluginBuildConfigError::InvalidField {
            entry: entry_label.to_string(),
            message: "`build` must be an explicit argv array (e.g. [\"cargo\", \"build\", \"--target\", \"wasm32-wasip2\"]); shell command strings are forbidden".to_string(),
        }),
        Some(_) => Err(PluginBuildConfigError::InvalidField {
            entry: entry_label.to_string(),
            message: "`build` must be an explicit argv array of strings".to_string(),
        }),
    }
}

/// Configuration transmitted from supervisor to worker via `IpcMessage::ConfigBootstrap`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerConfig {
    /// Base URL or root directory used by the worker.
    pub base_url: Option<String>,
    /// Entry configuration path (defaults to `./cordis.yml`).
    pub path: String,
    /// Optional mode name for Vite-style config overlays
    /// (`<stem>.local.<ext>`, `<stem>.<mode>.<ext>`, `<stem>.<mode>.local.<ext>`).
    #[serde(default)]
    pub mode: Option<String>,
    /// CLI options controlling `.env` cascade loading and watching.
    #[serde(default)]
    pub env: EnvLoadOptions,
    /// Daemon supervision options.
    pub daemon: DaemonConfig,
    /// Enable file watching / reload notifications.
    pub watch: bool,
    /// Optional validated log verbosity level or per-namespace filter directive
    /// (e.g. `"info"`, `"debug"`, `"info,http=debug,http:client=warn"`).
    pub log_level: Option<String>,
    /// Host WASM resource profile ceiling (`minimal`, `standard`, or `polyglot`).
    /// Defaults to [`WasmResourceProfile::Minimal`].
    #[serde(default)]
    pub wasm_profile: WasmResourceProfile,
    /// Optional list of WASM plugin module paths (strictly `.wasm` only; native addons rejected).
    pub wasm_plugins: Vec<String>,
    /// Optional explicit manifest file paths aligned positionally with `wasm_plugins`
    /// (binary `postcard` sidecars by default; explicit `.json` parsed via `sonic-rs`).
    #[serde(default)]
    pub wasm_manifests: Vec<String>,
    /// Optional host service capability names injected into preloaded `--wasm` plugins
    /// (e.g. `"logger"`, `"timer"`, `"env"`, `"http"`, `"server"`).
    #[serde(default)]
    pub wasm_inject: Vec<String>,
    /// Explicit O(1) allowlist of host environment variable keys exposed via the `env` WASM RPC bridge.
    /// Empty by default so no host secrets leak to WASM plugins.
    #[serde(default)]
    pub env_allow: Vec<String>,
    /// Optional declarative source-to-WASM plugin build configurations.
    #[serde(default)]
    pub plugin_builds: Vec<PluginBuildConfig>,
    /// Explicit development opt-out allowing unsigned `.wasm` plugins to load.
    /// Defaults to `false` (strict ML-DSA-65 signature verification).
    #[serde(default)]
    pub allow_unsigned_wasm: bool,
    /// Opt-in flag allowing preloaded `--wasm-inject http` bridges to reach loopback
    /// addresses (e.g. `127.0.0.1`). Defaults to `false` (strict SSRF loopback blocking).
    #[serde(default)]
    pub allow_loopback_http: bool,
    /// File paths to trusted ML-DSA-65 public keys or `postcard` trust bundles.
    #[serde(default)]
    pub trust_keys: Vec<String>,
    /// Optional log output format (`pretty`, `json`, or `postcard`).
    #[serde(default)]
    pub log_format: Option<cordis_logger::OutputFormat>,
    /// Optional destination path for rotating file logs.
    #[serde(default)]
    pub log_file: Option<String>,
    /// Optional file rotation policy (`none`, `daily`, `size:<N>[kb|mb|gb]`, `daily-or-size:<N>[kb|mb|gb]`).
    #[serde(default)]
    pub log_rotate: Option<String>,
    /// Optional maximum number of rotated archive files retained alongside the active log file.
    #[serde(default)]
    pub log_max_files: Option<usize>,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            path: DEFAULT_CONFIG_PATH.to_string(),
            mode: None,
            env: EnvLoadOptions::default(),
            daemon: DaemonConfig::default(),
            watch: false,
            log_level: None,
            wasm_profile: WasmResourceProfile::default(),
            wasm_plugins: Vec::new(),
            wasm_manifests: Vec::new(),
            wasm_inject: Vec::new(),
            env_allow: Vec::new(),
            plugin_builds: Vec::new(),
            allow_unsigned_wasm: false,
            allow_loopback_http: false,
            trust_keys: Vec::new(),
            log_format: None,
            log_file: None,
            log_rotate: None,
            log_max_files: None,
        }
    }
}

/// Validates and normalizes a `--log-rotate` policy string using O(1) ASCII matching (zero `regex`).
pub fn validate_log_rotate_spec(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("none") {
        return Ok("none".to_string());
    }
    if trimmed.eq_ignore_ascii_case("daily") {
        return Ok("daily".to_string());
    }
    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let canonical_prefix = if prefix.eq_ignore_ascii_case("size") {
            Some("size")
        } else if prefix.eq_ignore_ascii_case("daily-or-size") {
            Some("daily-or-size")
        } else {
            None
        };
        if let Some(prefix_name) = canonical_prefix {
            let size_trimmed = rest.trim();
            let bytes = size_trimmed.as_bytes();
            let split = bytes
                .iter()
                .position(|b| !b.is_ascii_digit())
                .unwrap_or(bytes.len());
            let (num_part, unit_part) = size_trimmed.split_at(split);
            if num_part.is_empty() {
                return Err(format!(
                    "invalid log rotation policy \"{raw}\": missing positive size value"
                ));
            }
            let count = num_part.parse::<u64>().map_err(|_| {
                format!("invalid log rotation policy \"{raw}\": size value overflows u64")
            })?;
            if count == 0 {
                return Err(format!(
                    "invalid log rotation policy \"{raw}\": rotation size must be greater than zero"
                ));
            }
            let (multiplier, canonical_unit): (u64, &str) = if unit_part.is_empty()
                || unit_part.eq_ignore_ascii_case("b")
            {
                (1, "b")
            } else if unit_part.eq_ignore_ascii_case("kb") {
                (1024, "kb")
            } else if unit_part.eq_ignore_ascii_case("mb") {
                (1024 * 1024, "mb")
            } else if unit_part.eq_ignore_ascii_case("gb") {
                (1024 * 1024 * 1024, "gb")
            } else {
                return Err(format!(
                    "invalid log rotation policy \"{raw}\": unknown size unit \"{unit_part}\" (expected b, kb, mb, or gb)"
                ));
            };
            if count.checked_mul(multiplier).is_none() {
                return Err(format!(
                    "invalid log rotation policy \"{raw}\": size exceeds maximum u64 bytes"
                ));
            }
            return Ok(format!("{prefix_name}:{count}{canonical_unit}"));
        }
    }
    Err(format!(
        "invalid log rotation policy \"{raw}\" (expected one of: none, daily, size:<N>[kb|mb|gb], daily-or-size:<N>[kb|mb|gb])"
    ))
}

impl WorkerConfig {
    /// Validates that all configured plugins are strictly WASM modules (no native dynamic libraries).
    pub fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
        for path in &self.wasm_plugins {
            validate_wasm_plugin_path(path)?;
        }
        for build in &self.plugin_builds {
            build.validate()?;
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

/// Default binary `postcard` sidecar suffix for `--wasm` plugin manifests
/// (e.g., `plugin.wasm` -> `plugin.wasm.postcard` or `plugin.manifest.postcard`).
pub use cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT;

/// Discovers an adjacent binary `postcard` sidecar manifest for a `.wasm` plugin path.
///
/// Checks `<path>.postcard` (e.g. `foo.wasm.postcard`) first, then `<stem>.manifest.postcard`
/// (e.g. `foo.manifest.postcard`). Never auto-loads JSON sidecars; JSON manifests are only
/// parsed when explicitly supplied via `--wasm-manifest` / `WorkerConfig::wasm_manifests`.
#[cfg(not(target_arch = "wasm32"))]
pub fn find_wasm_sidecar_manifest(wasm_path: &std::path::Path) -> Option<std::path::PathBuf> {
    cordis_package_wasm::find_wasm_sidecar_manifest(wasm_path)
}

/// Loads and validates a [`cordis_package_wasm::WasmPluginManifest`] from disk.
///
/// Uses binary `postcard` decoding by default; uses `sonic-rs` only when an explicit
/// `.json` manifest file path is supplied.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_wasm_manifest_file(
    path: &std::path::Path,
) -> Result<cordis_package_wasm::WasmPluginManifest, String> {
    let bytes = std::fs::read(path)
        .map_err(|err| format!("failed to read wasm manifest {}: {err}", path.display()))?;
    let is_json = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    let manifest: cordis_package_wasm::WasmPluginManifest = if is_json {
        sonic_rs::from_slice(&bytes).map_err(|err| {
            format!(
                "failed to parse JSON wasm manifest {}: {err}",
                path.display()
            )
        })?
    } else {
        cordis_package_wasm::decode_postcard(&bytes).map_err(|err| {
            format!(
                "failed to decode postcard wasm manifest {}: {err}",
                path.display()
            )
        })?
    };
    manifest
        .validate()
        .map_err(|err| format!("invalid wasm manifest {}: {err}", path.display()))?;
    Ok(manifest)
}
