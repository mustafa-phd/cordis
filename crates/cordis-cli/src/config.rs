use std::fmt;

use cordis_package_wasm::{WasmResourceProfile, find_forbidden_native_extension, is_wasm_path};
use cordis_spec::{ConfigValue, GROUP_NAME};
use serde::{Deserialize, Serialize};

pub const EXIT_CODE_RELOAD: i32 = 51;
pub const EXIT_CODE_FATAL: i32 = 52;
pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";
pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
pub const DEFAULT_DEV_DEBOUNCE_MS: u64 = 150;
pub const DEFAULT_DEV_HMR_PORT: u16 = 0;
pub const DEFAULT_WIT_WORLD: &str = "plugin";
pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin", "plugin-with-schema"];
pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
pub const DEFAULT_ENV_PREFIX: &str = "CORDIS";
pub use cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT;

fn default_env_prefix() -> Option<String> {
    Some(DEFAULT_ENV_PREFIX.into())
}

/// Recursively converts `camelCase` object keys in a [`ConfigValue`] to `snake_case`.
pub fn normalize_config_keys(v: &ConfigValue) -> ConfigValue {
    match v {
        ConfigValue::RawValue(i) => normalize_config_keys(i),
        ConfigValue::Array(xs) => {
            ConfigValue::Array(xs.iter().map(normalize_config_keys).collect())
        }
        ConfigValue::Object(es) => ConfigValue::object(
            es.iter()
                .map(|(k, v)| (camel_to_snake(k), normalize_config_keys(v)))
                .collect::<Vec<_>>(),
        ),
        other => other.clone(),
    }
}

pub(crate) fn extract_config<T: serde::de::DeserializeOwned>(
    v: &ConfigValue,
) -> Result<T, serde_json::Error> {
    let json = cordis_spec::dump_json(&normalize_config_keys(v));
    serde_json::from_str(&json)
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub auto_restart: bool,
    pub heartbeat_interval_ms: Option<u64>,
    pub heartbeat_timeout_ms: Option<u64>,
    pub exit_timeout_ms: u64,
    pub restart_delay_ms: u64,
    pub max_restart_delay_ms: u64,
    pub backoff_multiplier: f64,
    pub max_restarts: usize,
    pub crash_window_ms: u64,
    pub stability_threshold_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvLoadOptions {
    pub mode: Option<String>,
    #[serde(default)]
    pub env_files: Vec<String>,
    #[serde(default)]
    pub no_env: bool,
    #[serde(default = "default_env_prefix")]
    pub env_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBuildConfig {
    #[serde(default)]
    pub id: Option<String>,
    pub source: String,
    #[serde(default)]
    pub toolchain: Option<PluginToolchain>,
    #[serde(default)]
    pub world: Option<String>,
    #[serde(default)]
    pub sign_key: Option<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_ignore: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub ignore_dirs: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_extensions: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub build: Vec<String>,
    #[serde(alias = "name")]
    pub output: String,
    #[serde(default)]
    pub artifact: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkerConfig {
    pub base_url: Option<String>,
    pub path: String,
    pub mode: Option<String>,
    pub env: EnvLoadOptions,
    pub daemon: DaemonConfig,
    pub watch: bool,
    pub log_level: Option<String>,
    pub wasm_profile: WasmResourceProfile,
    pub wasm_plugins: Vec<String>,
    pub wasm_manifests: Vec<String>,
    pub wasm_inject: Vec<String>,
    pub env_allow: Vec<String>,
    pub plugin_builds: Vec<PluginBuildConfig>,
    pub allow_unsigned_wasm: bool,
    pub allow_loopback_http: bool,
    pub trust_keys: Vec<String>,
    pub log_format: Option<cordis_logger::OutputFormat>,
    pub log_file: Option<String>,
    pub log_rotate: Option<String>,
    pub log_max_files: Option<usize>,
    pub ledger_out: Option<String>,
    pub config_overrides: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPolicyError {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRunOptions {
    pub target: String,
    pub world: Option<String>,
    pub release: bool,
    pub jobs: Option<usize>,
    pub sign_key: Option<String>,
}
impl Default for BuildRunOptions {
    fn default() -> Self {
        Self {
            target: DEFAULT_WASM_BUILD_TARGET.into(),
            world: None,
            release: false,
            jobs: None,
            sign_key: None,
        }
    }
}

fn de_str_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
        Null,
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
        OneOrMany::Null => Vec::new(),
    })
}

impl Default for EnvLoadOptions {
    fn default() -> Self {
        Self {
            mode: None,
            env_files: Vec::new(),
            no_env: false,
            env_prefix: default_env_prefix(),
        }
    }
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

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            path: DEFAULT_CONFIG_PATH.into(),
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
            ledger_out: None,
            config_overrides: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginToolchain {
    Auto,
    Rust,
    C,
    Cpp,
    Go,
    Python,
    Js,
    Ts,
}

impl PluginToolchain {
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
            o => Err(format!("unsupported plugin toolchain \"{o}\"")),
        }
    }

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

pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
    match raw.trim() {
        "plugin" => Ok("plugin"),
        "plugin-with-schema" => Ok("plugin-with-schema"),
        o => Err(format!(
            "unsupported WIT world \"{o}\" (expected: {})",
            SUPPORTED_WIT_WORLDS.join(", ")
        )),
    }
}

impl PluginBuildConfig {
    pub fn validate(&self) -> Result<(), PluginPolicyError> {
        let perr = |r: &str| PluginPolicyError {
            path: self.output.clone(),
            reason: r.into(),
        };
        if self.source.trim().is_empty() {
            return Err(perr("plugin build `source` path cannot be empty"));
        }
        validate_wasm_plugin_path(&self.output)?;
        if let Some(ref a) = self.artifact {
            validate_wasm_plugin_path(a)?;
        }
        if let Some(ref w) = self.world {
            validate_wit_world(w).map_err(|r| perr(&r))?;
        }
        if self
            .sign_key
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err(perr("plugin build `sign_key` path cannot be empty"));
        }
        if self.build.first().is_some_and(|p| p.trim().is_empty()) {
            return Err(perr(
                "plugin build command program (argv[0]) cannot be empty",
            ));
        }
        Ok(())
    }
}

impl WorkerConfig {
    pub fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
        self.wasm_plugins
            .iter()
            .try_for_each(|p| validate_wasm_plugin_path(p))?;
        self.plugin_builds
            .iter()
            .try_for_each(PluginBuildConfig::validate)
    }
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

pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
    let t = path.trim();
    let perr = |r: String| PluginPolicyError {
        path: path.into(),
        reason: r,
    };
    if t.is_empty() {
        Err(perr("plugin path cannot be empty".into()))
    } else if let Some(ext) = find_forbidden_native_extension(t) {
        Err(perr(format!(
            "native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed"
        )))
    } else if !is_wasm_path(t) {
        Err(perr("only .wasm plugin modules are supported".into()))
    } else {
        Ok(())
    }
}

pub fn validate_log_rotate_spec(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("none") || t.eq_ignore_ascii_case("daily") {
        return Ok(t.to_ascii_lowercase());
    }
    let bad = || format!("invalid log rotation policy \"{raw}\"");
    let (pfx, rest) = t.split_once(':').ok_or_else(bad)?;
    let name = match pfx.to_ascii_lowercase().as_str() {
        "size" => "size",
        "daily-or-size" => "daily-or-size",
        _ => return Err(bad()),
    };
    let s = rest.trim();
    let (num, unit) = s.split_at(
        s.bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(s.len()),
    );
    let count = num.parse::<u64>().map_err(|_| bad())?;
    if count == 0 {
        return Err(format!(
            "{}: rotation size must be greater than zero",
            bad()
        ));
    }
    let (mult, cu) = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => (1u64, "b"),
        "kb" => (1024, "kb"),
        "mb" => (1024 * 1024, "mb"),
        "gb" => (1024 * 1024 * 1024, "gb"),
        _ => return Err(format!("{}: unknown size unit \"{unit}\"", bad())),
    };
    count
        .checked_mul(mult)
        .ok_or_else(|| format!("{}: size exceeds u64", bad()))?;
    Ok(format!("{name}:{count}{cu}"))
}

pub fn extract_plugin_builds(
    value: &ConfigValue,
) -> Result<Vec<PluginBuildConfig>, PluginPolicyError> {
    fn walk(v: &ConfigValue, out: &mut Vec<PluginBuildConfig>) -> Result<(), PluginPolicyError> {
        match v {
            ConfigValue::Array(xs) => xs.iter().try_for_each(|i| walk(i, out))?,
            ConfigValue::Object(es) => {
                let get = |k: &str| es.iter().find(|(ek, _)| ek == k).map(|(_, v)| v);
                let name = get("name").and_then(ConfigValue::as_str);
                if name == Some(GROUP_NAME)
                    && let Some(inner) = get("config")
                {
                    walk(inner, out)?;
                }
                for k in [
                    "plugins",
                    "wasm_plugins",
                    "wasmPlugins",
                    "builds",
                    "plugin_builds",
                    "pluginBuilds",
                ] {
                    if let Some(sub) = get(k) {
                        walk(sub, out)?;
                    }
                }
                if get("source").is_some() {
                    let path = get("id")
                        .and_then(ConfigValue::as_str)
                        .or(name)
                        .unwrap_or("<plugin>")
                        .to_string();
                    let cfg =
                        extract_config::<PluginBuildConfig>(v).map_err(|e| PluginPolicyError {
                            path,
                            reason: e.to_string(),
                        })?;
                    cfg.validate()?;
                    out.push(cfg);
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(value, &mut out)?;
    Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn find_wasm_sidecar_manifest(wasm_path: &std::path::Path) -> Option<std::path::PathBuf> {
    cordis_package_wasm::find_wasm_sidecar_manifest(wasm_path)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn load_wasm_manifest_file(
    path: &std::path::Path,
) -> Result<cordis_package_wasm::WasmPluginManifest, String> {
    let b = std::fs::read(path).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let m: cordis_package_wasm::WasmPluginManifest = if is_json {
        serde_json::from_slice(&b)
            .map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
    } else {
        cordis_package_wasm::decode_postcard(&b)
            .map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
    };
    m.validate()
        .map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
    Ok(m)
}

pub(crate) fn json_to_config_value(v: serde_json::Value) -> ConfigValue {
    match v {
        serde_json::Value::Null => ConfigValue::Null,
        serde_json::Value::Bool(b) => ConfigValue::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                ConfigValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                ConfigValue::Int(i64::try_from(u).unwrap_or(i64::MAX))
            } else {
                ConfigValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => ConfigValue::String(s),
        serde_json::Value::Array(xs) => {
            ConfigValue::Array(xs.into_iter().map(json_to_config_value).collect())
        }
        serde_json::Value::Object(map) => ConfigValue::object(
            map.into_iter()
                .map(|(k, val)| (k, json_to_config_value(val)))
                .collect::<Vec<_>>(),
        ),
    }
}

/// Parses a CLI `--config key=value` value using `serde_json::from_str` with fallback to
/// [`crate::include::coerce_env_scalar`].
pub fn parse_cli_config_value(raw: &str) -> ConfigValue {
    serde_json::from_str::<serde_json::Value>(raw)
        .map(json_to_config_value)
        .unwrap_or_else(|_| crate::include::coerce_env_scalar(raw))
}

/// Rejects group/world-readable (`0o077`) secret key file permissions on Unix.
#[cfg(not(target_arch = "wasm32"))]
pub fn validate_secret_key_permissions(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("inspect secret key {}: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "refusing to load secret key {} with overly permissive mode {:04o} (must not be group/world-accessible; run `chmod 600`)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
