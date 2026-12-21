//! Read-only environment info, configuration validation (`check`), and local
//! health diagnostics (`doctor`) for `cordis-cli-cordis`.
//!
//! All filesystem probes are gated behind `#[cfg(not(target_arch = "wasm32"))]`
//! so `cordis-cli-cordis` stays cleanly buildable on `wasm32-unknown-unknown`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use cordis_config_core::{
    ConfigValue, GROUP_NAME, PathSegment, interpolate_env, parse_yaml, unresolved_aliases,
};
use cordis_logger::{LogLevelFilter, LoggerLevel};

use crate::cli::{
    CORDIS_VERSION, CheckOptions, DoctorOptions, InfoOptions, resolve_env_log_filter_spec,
};
use crate::config::{WorkerConfig, validate_wasm_plugin_path};

/// Expected 4-byte WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC_HEADER: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Policy summary printed by `cordis info`.
pub const WASM_POLICY_STATUS: &str = "wasm-only (.wasm required; native addons rejected)";

// ---------------------------------------------------------------------------
// `cordis info`
// ---------------------------------------------------------------------------

/// Structured runtime and environment summary produced by `cordis info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub plugin_policy: String,
    pub log_level: String,
    pub working_dir: String,
    pub config_path: String,
}

fn format_scalar_level(level: u8) -> String {
    if level == LoggerLevel::Error.as_u8() {
        "error".to_string()
    } else if level == LoggerLevel::Warn.as_u8() {
        "warn".to_string()
    } else if level == LoggerLevel::Info.as_u8() {
        "info".to_string()
    } else if level == LoggerLevel::Debug.as_u8() {
        "debug".to_string()
    } else {
        format!("level({level})")
    }
}

/// Formats a scalar log level or per-namespace filter directive into a canonical string.
pub fn format_log_level(level: Option<&str>) -> String {
    let Some(raw) = level.map(str::trim).filter(|s| !s.is_empty()) else {
        return "info (default)".to_string();
    };
    match LogLevelFilter::parse(raw) {
        Some(filter) => {
            let mut parts = Vec::new();
            if let Some(default) = filter.default_level() {
                parts.push(format_scalar_level(default));
            }
            let mut targets: Vec<(&str, u8)> = filter.targets().collect();
            targets.sort_by(|a, b| a.0.cmp(b.0));
            for (target, lvl) in targets {
                parts.push(format!("{target}={}", format_scalar_level(lvl)));
            }
            if parts.is_empty() {
                "info (default)".to_string()
            } else {
                parts.join(",")
            }
        }
        None => raw.to_string(),
    }
}

/// Collects environment and configuration summary for `cordis info` without printing
/// any raw environment variable values.
pub fn collect_info(options: &InfoOptions) -> InfoReport {
    let resolved_level = options
        .log_level
        .clone()
        .or_else(resolve_env_log_filter_spec);

    #[cfg(not(target_arch = "wasm32"))]
    let (working_dir, config_path) = {
        let cwd = std::env::current_dir().ok();
        let cwd_str = cwd
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<unknown>".to_string());
        let cfg_path = std::path::Path::new(&options.config_path);
        let resolved_cfg = if cfg_path.is_absolute() {
            cfg_path.display().to_string()
        } else if let Some(ref base) = cwd {
            let trimmed = cfg_path.strip_prefix(".").unwrap_or(cfg_path);
            base.join(trimmed).display().to_string()
        } else {
            options.config_path.clone()
        };
        (cwd_str, resolved_cfg)
    };

    #[cfg(target_arch = "wasm32")]
    let (working_dir, config_path) = (
        "<unavailable on wasm32>".to_string(),
        options.config_path.clone(),
    );

    InfoReport {
        version: CORDIS_VERSION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        plugin_policy: WASM_POLICY_STATUS.to_string(),
        log_level: format_log_level(resolved_level.as_deref()),
        working_dir,
        config_path,
    }
}

/// Renders an [`InfoReport`] as a clean, copy-pasteable plain-text block.
pub fn format_info(report: &InfoReport) -> String {
    format!(
        "Cordis Environment Info\n\
         -----------------------\n\
         Cordis Version : {}\n\
         OS             : {}\n\
         Architecture   : {}\n\
         Plugin Policy  : {}\n\
         Log Level      : {}\n\
         Working Dir    : {}\n\
         Config Path    : {}",
        report.version,
        report.os,
        report.arch,
        report.plugin_policy,
        report.log_level,
        report.working_dir,
        report.config_path,
    )
}

// ---------------------------------------------------------------------------
// `cordis check`
// ---------------------------------------------------------------------------

/// Category of a configuration validation diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckDiagnosticKind {
    Io,
    YamlSyntax,
    UnresolvedAlias,
    EnvInterpolation,
    PluginPolicy,
}

impl CheckDiagnosticKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::YamlSyntax => "yaml",
            Self::UnresolvedAlias => "alias",
            Self::EnvInterpolation => "env",
            Self::PluginPolicy => "plugin",
        }
    }
}

/// Single diagnostic reported by `cordis check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckDiagnostic {
    pub kind: CheckDiagnosticKind,
    pub message: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

impl fmt::Display for CheckDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(line), Some(col)) => {
                write!(
                    f,
                    "[{}] line {}, col {}: {}",
                    self.kind.as_str(),
                    line,
                    col,
                    self.message
                )
            }
            (Some(line), None) => {
                write!(
                    f,
                    "[{}] line {}: {}",
                    self.kind.as_str(),
                    line,
                    self.message
                )
            }
            _ => write!(f, "[{}] {}", self.kind.as_str(), self.message),
        }
    }
}

/// Result of validating a Cordis configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub config_path: String,
    pub diagnostics: Vec<CheckDiagnostic>,
    pub wasm_plugins: Vec<String>,
}

impl CheckReport {
    pub fn is_ok(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

/// Validates YAML content in memory using `cordis-config-core` (`parse_yaml`,
/// `unresolved_aliases`, secret-safe `interpolate_env`) and `WorkerConfig::validate_plugins` /
/// `validate_wasm_plugin_path`.
pub fn check_yaml_content(
    config_path: &str,
    content: &str,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
) -> CheckReport {
    let mut diagnostics = Vec::new();
    let doc = parse_yaml(content);

    // Explicitly collect unresolved aliases and deduplicate against `doc.errors` in O(1).
    let mut alias_error_keys: HashSet<(usize, usize, String)> = HashSet::new();
    if let Some(ref root) = doc.root {
        for err in unresolved_aliases(root) {
            let key = (err.range.start, err.range.end, err.message.clone());
            if alias_error_keys.insert(key) {
                let (line, col) = doc.lines.line_pos(err.range.start);
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::UnresolvedAlias,
                    message: err.message,
                    line: Some(line),
                    column: Some(col),
                });
            }
        }
    }

    let mut seen_yaml_errors: HashSet<(usize, usize, String)> = HashSet::new();
    for err in &doc.errors {
        let key = (err.range.start, err.range.end, err.message.clone());
        if alias_error_keys.contains(&key) || !seen_yaml_errors.insert(key) {
            continue;
        }
        let (line, col) = doc.lines.line_pos(err.range.start);
        let kind = if err.message.to_ascii_lowercase().contains("alias") {
            CheckDiagnosticKind::UnresolvedAlias
        } else {
            CheckDiagnosticKind::YamlSyntax
        };
        diagnostics.push(CheckDiagnostic {
            kind,
            message: err.message.clone(),
            line: Some(line),
            column: Some(col),
        });
    }

    if !diagnostics.is_empty() {
        return CheckReport {
            config_path: config_path.to_string(),
            diagnostics,
            wasm_plugins: Vec::new(),
        };
    }

    // Secret-safe environment interpolation: `interpolate_env` never puts env values into issues.
    let interpolated = interpolate_env(&doc.value, env, &[]);
    for issue in interpolated.issues {
        let path_display = format_config_path(&issue.path);
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::EnvInterpolation,
            message: format!("{path_display}: {}", issue.message),
            line: issue.location.as_ref().map(|l| l.line),
            column: issue.location.as_ref().map(|l| l.column),
        });
    }

    // Extract plugin paths from the interpolated config and any extra configured plugins.
    let mut extracted_plugins = Vec::new();
    let mut seen_plugins = HashSet::new();
    collect_plugin_paths(
        &interpolated.value,
        false,
        &mut seen_plugins,
        &mut extracted_plugins,
    );
    for extra in extra_plugins {
        if seen_plugins.insert(extra.clone()) {
            extracted_plugins.push(extra.clone());
        }
    }

    // Validate all extracted plugin paths against the WASM-only policy.
    let mut valid_wasm_plugins = Vec::new();
    let worker_cfg = WorkerConfig {
        wasm_plugins: extracted_plugins.clone(),
        ..WorkerConfig::default()
    };
    if worker_cfg.validate_plugins().is_err() {
        for plugin_path in &extracted_plugins {
            match validate_wasm_plugin_path(plugin_path) {
                Ok(()) => valid_wasm_plugins.push(plugin_path.clone()),
                Err(err) => diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::PluginPolicy,
                    message: err.to_string(),
                    line: None,
                    column: None,
                }),
            }
        }
    } else {
        valid_wasm_plugins = extracted_plugins;
    }

    CheckReport {
        config_path: config_path.to_string(),
        diagnostics,
        wasm_plugins: valid_wasm_plugins,
    }
}

/// Runs `cordis check` against a file on disk after loading the `.env` cascade
/// (unless `--no-env` is specified).
pub fn run_check(options: &CheckOptions) -> CheckReport {
    #[cfg(not(target_arch = "wasm32"))]
    {
        match crate::env_loader::load_cli_env_for_config(&options.path, &options.env) {
            Ok(env_res) => run_check_file(
                std::path::Path::new(&options.path),
                env_res.loaded.env.as_map(),
                &options.extra_plugins,
            ),
            Err(err) => CheckReport {
                config_path: options.path.clone(),
                diagnostics: vec![CheckDiagnostic {
                    kind: CheckDiagnosticKind::Io,
                    message: format!("failed to load .env files: {err}"),
                    line: None,
                    column: None,
                }],
                wasm_plugins: Vec::new(),
            },
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        CheckReport {
            config_path: options.path.clone(),
            diagnostics: vec![CheckDiagnostic {
                kind: CheckDiagnosticKind::Io,
                message: "filesystem checks are unavailable on wasm32 targets".to_string(),
                line: None,
                column: None,
            }],
            wasm_plugins: Vec::new(),
        }
    }
}

/// Reads and validates `path` with an explicit environment map (useful for deterministic tests).
#[cfg(not(target_arch = "wasm32"))]
pub fn run_check_file(
    path: &std::path::Path,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
) -> CheckReport {
    let display_path = path.display().to_string();
    match std::fs::read_to_string(path) {
        Ok(content) => check_yaml_content(&display_path, &content, env, extra_plugins),
        Err(err) => CheckReport {
            config_path: display_path,
            diagnostics: vec![CheckDiagnostic {
                kind: CheckDiagnosticKind::Io,
                message: format!("failed to read config file: {err}"),
                line: None,
                column: None,
            }],
            wasm_plugins: Vec::new(),
        },
    }
}

/// Formats a [`CheckReport`] for human consumption.
pub fn format_check_report(report: &CheckReport) -> String {
    if report.is_ok() {
        format!(
            "OK: {} is valid ({} WASM plugin(s) verified)",
            report.config_path,
            report.wasm_plugins.len()
        )
    } else {
        let mut lines = Vec::with_capacity(report.diagnostics.len() + 1);
        lines.push(format!(
            "Validation failed for {} ({} error(s)):",
            report.config_path,
            report.diagnostics.len()
        ));
        for diag in &report.diagnostics {
            lines.push(format!("  - {diag}"));
        }
        lines.join("\n")
    }
}

fn format_config_path(path: &[PathSegment]) -> String {
    if path.is_empty() {
        return "<root>".to_string();
    }
    let mut out = String::new();
    for seg in path {
        match seg {
            PathSegment::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
            PathSegment::Index(i) => {
                out.push('[');
                out.push_str(&i.to_string());
                out.push(']');
            }
        }
    }
    out
}

/// Determines whether a `name` or plugin specifier refers to a local file/module path
/// rather than a bare or scoped package name (e.g. `@cordisjs/server`, `echo`).
fn looks_like_plugin_file_path(specifier: &str) -> bool {
    let trimmed = specifier.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
    {
        return true;
    }
    // Check the last path segment for a file extension (e.g. `.wasm`, `.node`, `.so`, `.dll`).
    let last_segment = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    if let Some((_, ext)) = last_segment.rsplit_once('.') {
        return !ext.is_empty();
    }
    false
}

fn push_unique_plugin(path: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    if seen.insert(path.to_string()) {
        out.push(path.to_string());
    }
}

/// Extracts plugin module paths from a Cordis configuration tree.
///
/// Supports:
/// - `wasm_plugins` / `wasmPlugins` arrays (all entries are treated as strict plugin paths)
/// - `plugins` arrays or maps
/// - Top-level or `@cordisjs/group` spec entry lists (`- id: ...\n  name: ./plugin.wasm`)
fn collect_plugin_paths(
    value: &ConfigValue,
    strict_list: bool,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    match value {
        ConfigValue::String(s) if strict_list => {
            push_unique_plugin(s, seen, out);
        }
        ConfigValue::RawValue(inner) => {
            collect_plugin_paths(inner, strict_list, seen, out);
        }
        ConfigValue::Array(items) => {
            for item in items {
                match item {
                    ConfigValue::String(s) => {
                        if strict_list || looks_like_plugin_file_path(s) {
                            push_unique_plugin(s, seen, out);
                        }
                    }
                    ConfigValue::Object(_) | ConfigValue::RawValue(_) => {
                        collect_plugin_paths(item, strict_list, seen, out);
                    }
                    _ => {}
                }
            }
        }
        ConfigValue::Object(entries) => {
            // Check if this object is a `@cordisjs/group` spec entry.
            if value.spec_name() == Some(GROUP_NAME) {
                if let Some(cfg) = value.get("config") {
                    collect_plugin_paths(cfg, false, seen, out);
                }
                return;
            }

            for (key, val) in entries {
                match key.as_str() {
                    "wasm_plugins" | "wasmPlugins" => {
                        collect_plugin_paths(val, true, seen, out);
                    }
                    "plugins" => match val {
                        ConfigValue::Array(_) | ConfigValue::RawValue(_) => {
                            collect_plugin_paths(val, false, seen, out);
                        }
                        ConfigValue::Object(plugin_map) => {
                            for (plugin_key, plugin_val) in plugin_map {
                                if looks_like_plugin_file_path(plugin_key) {
                                    push_unique_plugin(plugin_key, seen, out);
                                }
                                collect_plugin_paths(plugin_val, false, seen, out);
                            }
                        }
                        ConfigValue::String(s) if strict_list || looks_like_plugin_file_path(s) => {
                            push_unique_plugin(s, seen, out);
                        }
                        _ => {}
                    },
                    "wasm" | "module" => {
                        if let Some(s) = val.as_str() {
                            push_unique_plugin(s, seen, out);
                        }
                    }
                    "path" if strict_list => {
                        if let Some(s) = val.as_str() {
                            push_unique_plugin(s, seen, out);
                        }
                    }
                    "builds" | "plugin_builds" | "pluginBuilds" => {
                        collect_plugin_paths(val, false, seen, out);
                    }
                    "output" => {
                        if value.get("source").is_some()
                            && let Some(s) = val.as_str()
                        {
                            push_unique_plugin(s, seen, out);
                        }
                    }
                    "name" => {
                        if let Some(s) = val.as_str()
                            && (strict_list || looks_like_plugin_file_path(s))
                        {
                            push_unique_plugin(s, seen, out);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// `cordis doctor`
// ---------------------------------------------------------------------------

/// Status of an individual `cordis doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Single check item emitted by `cordis doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub fix: Option<String>,
}

/// Aggregated report produced by `cordis doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut pass = 0;
        let mut warn = 0;
        let mut fail = 0;
        for c in &self.checks {
            match c.status {
                CheckStatus::Pass => pass += 1,
                CheckStatus::Warn => warn += 1,
                CheckStatus::Fail => fail += 1,
            }
        }
        (pass, warn, fail)
    }
}

/// Builds a `cordis doctor` diagnostic check summarizing `.env` cascade loading,
/// parse warnings, and winning sources with sensitive values redacted.
pub fn build_env_doctor_check(
    result: Result<&crate::env_loader::CliEnvResult, &cordis_env::EnvError>,
) -> DoctorCheck {
    let name = "Environment (.env)".to_string();
    match result {
        Err(err) => DoctorCheck {
            name,
            status: CheckStatus::Fail,
            detail: format!("failed to load .env files: {err}"),
            fix: Some("Check file permissions and paths for your .env files.".to_string()),
        },
        Ok(env_res) if env_res.disabled => DoctorCheck {
            name,
            status: CheckStatus::Pass,
            detail: format!("skipped (--no-env; mode={})", env_res.mode),
            fix: None,
        },
        Ok(env_res) => {
            let mut parts = Vec::new();
            parts.push(format!("mode={}", env_res.mode));

            if env_res.loaded_files.is_empty() {
                parts.push("loaded=none".to_string());
            } else {
                parts.push(format!("loaded=[{}]", env_res.loaded_files.join(", ")));
            }

            if !env_res.loaded.file_keys.is_empty() {
                let mut entries = Vec::with_capacity(env_res.loaded.file_keys.len());
                for key in &env_res.loaded.file_keys {
                    let display_val = if cordis_env::is_sensitive_key(key) {
                        "[REDACTED]"
                    } else {
                        env_res.loaded.env.get(key).unwrap_or("")
                    };
                    let source = env_res
                        .loaded
                        .sources
                        .get(key)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "unknown".to_string());
                    entries.push(format!("{key}={display_val} ({source})"));
                }
                parts.push(format!("vars=[{}]", entries.join(", ")));
            }

            if !env_res.loaded.diagnostics.is_empty() {
                let warnings = env_res
                    .loaded
                    .diagnostics
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                parts.push(format!("warnings=[{warnings}]"));
                return DoctorCheck {
                    name,
                    status: CheckStatus::Warn,
                    detail: parts.join("; "),
                    fix: Some("Fix malformed lines in the reported .env file(s).".to_string()),
                };
            }

            DoctorCheck {
                name,
                status: CheckStatus::Pass,
                detail: parts.join("; "),
                fix: None,
            }
        }
    }
}

/// Runs non-destructive local health checks for `cordis doctor`.
pub fn run_doctor(options: &DoctorOptions) -> DoctorReport {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let temp_dir = std::env::temp_dir();
        let env_result = crate::env_loader::load_cli_env_for_config(&options.path, &options.env);
        let env_check = build_env_doctor_check(env_result.as_ref());
        let fallback_env: BTreeMap<String, String> = if env_result.is_ok() {
            BTreeMap::new()
        } else {
            std::env::vars().collect()
        };
        let env_map = match &env_result {
            Ok(env_res) => env_res.loaded.env.as_map(),
            Err(_) => &fallback_env,
        };
        let mut report = run_doctor_with_env(
            std::path::Path::new(&options.path),
            env_map,
            &options.extra_plugins,
            &temp_dir,
        );
        report.checks.insert(0, env_check);
        report
    }

    #[cfg(target_arch = "wasm32")]
    {
        DoctorReport {
            checks: vec![DoctorCheck {
                name: "Runtime environment".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "local filesystem checks for {} are unavailable on wasm32 targets",
                    options.path
                ),
                fix: Some("Run `cordis doctor` from the native CLI binary.".to_string()),
            }],
        }
    }
}

/// Runs `cordis doctor` with explicit config path, environment map, and IPC temp directory.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_doctor_with_env(
    config_path: &std::path::Path,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
    temp_dir: &std::path::Path,
) -> DoctorReport {
    let mut checks = Vec::new();
    let display_path = config_path.display().to_string();

    // 1. Config file existence & readability.
    let config_content = match std::fs::read_to_string(config_path) {
        Ok(content) => {
            checks.push(DoctorCheck {
                name: "Config file".to_string(),
                status: CheckStatus::Pass,
                detail: format!("{display_path} exists and is readable"),
                fix: None,
            });
            Some(content)
        }
        Err(err) => {
            let fix = if err.kind() == std::io::ErrorKind::NotFound {
                format!("Create {display_path} or pass a custom path via `cordis doctor <path>`.")
            } else {
                format!("Check read permissions on {display_path}.")
            };
            checks.push(DoctorCheck {
                name: "Config file".to_string(),
                status: CheckStatus::Fail,
                detail: format!("cannot read {display_path}: {err}"),
                fix: Some(fix),
            });
            None
        }
    };

    // 2. Config validation (YAML syntax, aliases, env interpolation, WASM plugin policy).
    let mut valid_wasm_plugins = Vec::new();
    if let Some(content) = config_content {
        let check_report = check_yaml_content(&display_path, &content, env, extra_plugins);
        if check_report.is_ok() {
            checks.push(DoctorCheck {
                name: "Config validation".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "YAML syntax, aliases, env vars, and plugin policy are valid ({} WASM plugin(s))",
                    check_report.wasm_plugins.len()
                ),
                fix: None,
            });
            valid_wasm_plugins = check_report.wasm_plugins;
        } else {
            let summary = check_report
                .diagnostics
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            checks.push(DoctorCheck {
                name: "Config validation".to_string(),
                status: CheckStatus::Fail,
                detail: summary,
                fix: Some(format!(
                    "Run `cordis check {display_path}` and resolve the reported configuration errors."
                )),
            });
            valid_wasm_plugins = check_report.wasm_plugins;
        }
    } else {
        checks.push(DoctorCheck {
            name: "Config validation".to_string(),
            status: CheckStatus::Warn,
            detail: "skipped because config file could not be read".to_string(),
            fix: Some(format!(
                "Ensure {display_path} exists and re-run `cordis doctor`."
            )),
        });
    }

    // 3. Configured `.wasm` plugin files: existence and `\0asm` 4-byte magic header check.
    if valid_wasm_plugins.is_empty() {
        checks.push(DoctorCheck {
            name: "WASM plugins".to_string(),
            status: CheckStatus::Warn,
            detail: "no local .wasm plugin files configured".to_string(),
            fix: Some(
                "Add `.wasm` plugin paths to your configuration if you expect local WASM plugins."
                    .to_string(),
            ),
        });
    } else {
        let base_dir = config_path.parent().filter(|p| !p.as_os_str().is_empty());
        for plugin in &valid_wasm_plugins {
            let plugin_path = std::path::Path::new(plugin);
            let resolved = if plugin_path.is_absolute() {
                plugin_path.to_path_buf()
            } else if let Some(dir) = base_dir {
                dir.join(plugin_path)
            } else {
                plugin_path.to_path_buf()
            };
            checks.push(verify_wasm_plugin_file(plugin, &resolved));
        }
    }

    // 4. Writability of the system temp directory used for supervisor IPC sockets.
    checks.push(verify_ipc_temp_dir(temp_dir));

    DoctorReport { checks }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_wasm_plugin_file(configured: &str, resolved: &std::path::Path) -> DoctorCheck {
    use std::io::Read;

    let label = format!("WASM plugin ({configured})");
    let mut file = match std::fs::File::open(resolved) {
        Ok(f) => f,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!("cannot open {}: {err}", resolved.display()),
                fix: Some(format!(
                    "Verify the plugin path and build the module for `wasm32-unknown-unknown` at {}.",
                    resolved.display()
                )),
            };
        }
    };

    let mut magic = [0u8; 4];
    match file.read_exact(&mut magic) {
        Ok(()) if magic == WASM_MAGIC_HEADER => DoctorCheck {
            name: label,
            status: CheckStatus::Pass,
            detail: format!("{} has valid \\0asm magic header", resolved.display()),
            fix: None,
        },
        Ok(()) => DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "{} has invalid WASM magic header (got {:02x?}, expected \\0asm)",
                resolved.display(),
                magic
            ),
            fix: Some(format!(
                "Rebuild {} as a valid WebAssembly binary (`cargo build --target wasm32-unknown-unknown`).",
                resolved.display()
            )),
        },
        Err(err) => DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "failed to read 4-byte WASM header from {}: {err}",
                resolved.display()
            ),
            fix: Some(format!(
                "Ensure {} is a non-empty, valid WebAssembly module.",
                resolved.display()
            )),
        },
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_ipc_temp_dir(temp_dir: &std::path::Path) -> DoctorCheck {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

    let mut hasher = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos.hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    PROBE_SEQ.fetch_add(1, Ordering::Relaxed).hash(&mut hasher);
    let probe_name = format!(".cordis-doctor-probe-{:016x}", hasher.finish());
    let probe_path = temp_dir.join(probe_name);

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(_file) => {
            let _ = std::fs::remove_file(&probe_path);
            DoctorCheck {
                name: "IPC temp directory".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "{} is writable for supervisor IPC sockets",
                    temp_dir.display()
                ),
                fix: None,
            }
        }
        Err(err) => DoctorCheck {
            name: "IPC temp directory".to_string(),
            status: CheckStatus::Fail,
            detail: format!("cannot write to {}: {err}", temp_dir.display()),
            fix: Some(format!(
                "Grant write permissions to {} or set `TMPDIR` to a writable directory.",
                temp_dir.display()
            )),
        },
    }
}

/// Formats a [`DoctorReport`] with `[PASS]` / `[WARN]` / `[FAIL]` lines and actionable fixes.
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    lines.push("Cordis Doctor".to_string());
    lines.push("-------------".to_string());
    for check in &report.checks {
        lines.push(format!(
            "[{}] {}: {}",
            check.status.label(),
            check.name,
            check.detail
        ));
        if let Some(ref fix) = check.fix {
            lines.push(format!("       Fix: {fix}"));
        }
    }
    let (pass, warn, fail) = report.counts();
    lines.push(format!(
        "Summary: {pass} passed, {warn} warning(s), {fail} failed"
    ));
    lines.join("\n")
}
