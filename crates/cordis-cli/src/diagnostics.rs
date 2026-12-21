//! Read-only environment info, configuration validation (`check`), and local
//! health diagnostics (`doctor`) for `cordis-cli-cordis`.
//!
//! All filesystem probes are gated behind `#[cfg(not(target_arch = "wasm32"))]`
//! so `cordis-cli-cordis` stays cleanly buildable on `wasm32-unknown-unknown`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::OnceLock;

use cordis_config_core::{
    ConfigValue, GROUP_NAME, PathSegment, SchemaType, interpolate_env, parse_yaml,
    unresolved_aliases,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_config_core::{
    apply_patches, overlay_layers_to_patches, resolve_overlay_paths, validate_mode_name,
};
use cordis_core::{Component, Context, DependencyGraphSnapshot, EffectOutput};
use cordis_logger::{LogLevelFilter, LoggerLevel};
use serde::Serialize;

use crate::cli::{
    CORDIS_VERSION, CheckOptions, DoctorOptions, GraphFormat, InfoOptions,
    resolve_env_log_filter_spec,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::config::DEFAULT_WASM_BUILD_TARGET;
use crate::config::{EnvLoadOptions, WorkerConfig, validate_wasm_plugin_path};

/// Expected 4-byte WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC_HEADER: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Policy summary printed by `cordis info`.
pub const WASM_POLICY_STATUS: &str = "wasm-only (.wasm required; native addons rejected)";

// ---------------------------------------------------------------------------
// `cordis info`
// ---------------------------------------------------------------------------

/// Structured runtime and environment summary produced by `cordis info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    let resolved_level = options.log_level.clone().or_else(|| {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Ok(env_res) =
                crate::env_loader::load_cli_env_for_config(&options.config_path, &options.env)
            {
                let map = env_res.loaded.env.as_map();
                for key in ["CORDIS_LOG_LEVEL", "LOG_LEVEL"] {
                    if let Some(raw) = map.get(key) {
                        let trimmed = raw.trim();
                        if LogLevelFilter::parse(trimmed).is_some() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
        resolve_env_log_filter_spec()
    });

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

/// Serializes an [`InfoReport`] as compact JSON via `sonic-rs`.
#[cfg(not(target_arch = "wasm32"))]
pub fn format_info_json(report: &InfoReport) -> Result<String, sonic_rs::Error> {
    sonic_rs::to_string(report)
}

// ---------------------------------------------------------------------------
// Dependency graph export (`--graph`)
// ---------------------------------------------------------------------------

/// Rendered dependency graph output produced by `--graph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphOutput {
    /// UTF-8 text output (`dot`, `mermaid`, `json`).
    Text(String),
    /// Binary `postcard` output (`postcard`).
    Binary(Vec<u8>),
}

/// Formats a [`DependencyGraphSnapshot`] according to the requested [`GraphFormat`].
///
/// - `dot` and `mermaid` delegate to `cordis-core`'s pure zero-regex formatters.
/// - `json` serializes using `sonic-rs` (on non-wasm32 targets).
/// - `postcard` encodes using [`cordis_core::encode_postcard`].
pub fn format_dependency_graph(
    snapshot: &DependencyGraphSnapshot,
    format: GraphFormat,
) -> Result<GraphOutput, String> {
    match format {
        GraphFormat::Dot => Ok(GraphOutput::Text(snapshot.to_dot())),
        GraphFormat::Mermaid => Ok(GraphOutput::Text(snapshot.to_mermaid())),
        GraphFormat::Json => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                sonic_rs::to_string(snapshot)
                    .map(GraphOutput::Text)
                    .map_err(|err| format!("failed to serialize dependency graph as JSON: {err}"))
            }
            #[cfg(target_arch = "wasm32")]
            {
                Err(
                    "JSON dependency graph serialization is unavailable on wasm32 targets"
                        .to_string(),
                )
            }
        }
        GraphFormat::Postcard => cordis_core::encode_postcard(snapshot)
            .map(GraphOutput::Binary)
            .map_err(|err| format!("failed to encode dependency graph as postcard: {err}")),
    }
}

fn builtin_plugin_wiring(specifier: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match strip_plugin_instance_suffix(specifier) {
        "@cordisjs/server" => (&["server", "std:wasm-http-bridge"], &[]),
        "@cordisjs/http" => (&["http"], &[]),
        "@cordisjs/timer" => (&["timer"], &[]),
        "@cordisjs/ssr" => (&["ssr", "std:ssr-bridge"], &["server"]),
        "@cordisjs/template" => (&["std:template"], &[]),
        "@cordisjs/hmr" => (&["hmr"], &[]),
        "@cordisjs/package-manager" => (&["package-manager"], &[]),
        "@cordisjs/logger" => (&["logger"], &[]),
        "@cordisjs/env" => (&["env"], &[]),
        _ => (&[], &[]),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn collect_configured_plugin_names(
    value: &ConfigValue,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    match value {
        ConfigValue::RawValue(inner) => collect_configured_plugin_names(inner, seen, out),
        ConfigValue::Array(items) => {
            for item in items {
                match item {
                    ConfigValue::String(s) if !s.trim().is_empty() => {
                        push_unique_plugin(s.trim(), seen, out);
                    }
                    ConfigValue::Object(_) | ConfigValue::RawValue(_) => {
                        collect_configured_plugin_names(item, seen, out);
                    }
                    _ => {}
                }
            }
        }
        ConfigValue::Object(entries) => {
            if value.spec_name() == Some(GROUP_NAME) {
                if let Some(cfg) = value.get("config") {
                    collect_configured_plugin_names(cfg, seen, out);
                }
                return;
            }
            for (key, val) in entries {
                match key.as_str() {
                    "plugins" => match val {
                        ConfigValue::Object(plugin_map) => {
                            for (plugin_key, plugin_val) in plugin_map {
                                if !plugin_key.trim().is_empty() {
                                    push_unique_plugin(plugin_key.trim(), seen, out);
                                }
                                collect_configured_plugin_names(plugin_val, seen, out);
                            }
                        }
                        ConfigValue::Array(_) | ConfigValue::RawValue(_) => {
                            collect_configured_plugin_names(val, seen, out);
                        }
                        ConfigValue::String(s) if !s.trim().is_empty() => {
                            push_unique_plugin(s.trim(), seen, out);
                        }
                        _ => {}
                    },
                    "wasm_plugins" | "wasmPlugins" => {
                        collect_plugin_paths(val, true, seen, out);
                    }
                    "name" => {
                        if let Some(s) = val.as_str() {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() && trimmed != GROUP_NAME {
                                push_unique_plugin(trimmed, seen, out);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Builds a read-only static [`DependencyGraphSnapshot`] for a Cordis configuration
/// file and any extra `--wasm` plugins without starting network services or executing
/// WASM code.
pub fn build_dependency_graph_for_config(
    config_path: &str,
    env: &EnvLoadOptions,
    extra_plugins: &[String],
    require_config: bool,
) -> Result<DependencyGraphSnapshot, String> {
    let ctx = Context::new();
    let mut seen = HashSet::new();
    let mut plugins = Vec::new();

    #[cfg(not(target_arch = "wasm32"))]
    let base_dir: Option<&std::path::Path> = {
        let path = std::path::Path::new(config_path);
        match std::fs::read_to_string(path) {
            Ok(content) => {
                let doc = parse_yaml(&content);
                if let Some(err) = doc.errors.first() {
                    return Err(format!(
                        "failed to parse config {config_path}: {}",
                        err.message
                    ));
                }
                collect_configured_plugin_names(&doc.value, &mut seen, &mut plugins);
            }
            Err(err) if !require_config && err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("failed to read config file {config_path}: {err}"));
            }
        }
        let _ = env;
        path.parent().filter(|p| !p.as_os_str().is_empty())
    };

    #[cfg(target_arch = "wasm32")]
    {
        let _ = (config_path, env);
        if require_config {
            return Err("filesystem checks are unavailable on wasm32 targets".to_string());
        }
    }

    for extra in extra_plugins {
        if !extra.trim().is_empty() {
            push_unique_plugin(extra.trim(), &mut seen, &mut plugins);
        }
    }

    for specifier in plugins {
        let (builtin_provides, builtin_injects) = builtin_plugin_wiring(&specifier);
        let provides: Vec<String> = builtin_provides.iter().map(|s| (*s).to_string()).collect();

        #[cfg(not(target_arch = "wasm32"))]
        let (display_name, injects) = {
            let mut display_name = specifier.clone();
            let mut injects: Vec<String> =
                builtin_injects.iter().map(|s| (*s).to_string()).collect();
            if looks_like_plugin_file_path(&specifier) {
                let resolved = resolve_plugin_disk_path(&specifier, base_dir);
                if let Some(manifest_path) = crate::config::find_wasm_sidecar_manifest(&resolved)
                    && let Ok(manifest) = crate::config::load_wasm_manifest_file(&manifest_path)
                {
                    if !manifest.name.trim().is_empty() {
                        display_name = manifest.name;
                    }
                    for dep in manifest.inject {
                        if !injects.contains(&dep) {
                            injects.push(dep);
                        }
                    }
                }
            }
            (display_name, injects)
        };

        #[cfg(target_arch = "wasm32")]
        let (display_name, injects) = (
            specifier.clone(),
            builtin_injects
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<String>>(),
        );

        let mut comp = Component::new(|_ctx| Ok(EffectOutput::None)).with_name(display_name);
        if !provides.is_empty() {
            comp = comp.with_provide(provides);
        }
        if !injects.is_empty() {
            comp = comp.with_inject(injects);
        }
        let _ = ctx.use_component(comp);
    }

    Ok(ctx.dependency_graph())
}

// ---------------------------------------------------------------------------
// `cordis check`
// ---------------------------------------------------------------------------

/// Category of a configuration validation diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckDiagnosticKind {
    Io,
    YamlSyntax,
    UnresolvedAlias,
    EnvInterpolation,
    PluginPolicy,
    ServiceConfig,
    Schema,
}

impl CheckDiagnosticKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::YamlSyntax => "yaml",
            Self::UnresolvedAlias => "alias",
            Self::EnvInterpolation => "env",
            Self::PluginPolicy => "plugin",
            Self::ServiceConfig => "service-config",
            Self::Schema => "schema",
        }
    }
}

/// Single diagnostic reported by `cordis check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub config_path: String,
    pub diagnostics: Vec<CheckDiagnostic>,
    pub wasm_plugins: Vec<String>,
    pub files_verified: bool,
}

impl CheckReport {
    pub fn is_ok(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

/// Serializes a [`CheckReport`] as compact JSON via `sonic-rs`.
#[cfg(not(target_arch = "wasm32"))]
pub fn format_check_report_json(report: &CheckReport) -> Result<String, sonic_rs::Error> {
    sonic_rs::to_string(report)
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
            files_verified: false,
        };
    }

    let root_pos = doc
        .root
        .as_ref()
        .map(|n| doc.lines.line_pos(n.range().start));
    validate_parsed_config_value(config_path, &doc.value, root_pos, env, extra_plugins)
}

fn validate_parsed_config_value(
    config_path: &str,
    root_value: &ConfigValue,
    root_pos: Option<(usize, usize)>,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
) -> CheckReport {
    let mut diagnostics = Vec::new();

    // Secret-safe environment interpolation: `interpolate_env` never puts env values into issues.
    let interpolated = interpolate_env(root_value, env, &[]);
    for issue in interpolated.issues {
        let path_display = format_config_path(&issue.path);
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::EnvInterpolation,
            message: format!("{path_display}: {}", issue.message),
            line: issue.location.as_ref().map(|l| l.line),
            column: issue.location.as_ref().map(|l| l.column),
        });
    }

    // Validate top-level array structure, root entry schemas, built-in plugin schemas,
    // and inline declarative `.wasm` `config_schema` blocks.
    let unwrapped_root = unwrap_raw_config_value(&interpolated.value);
    match unwrapped_root {
        ConfigValue::Array(items) => {
            validate_root_entries(items, "$", &mut diagnostics);
        }
        _ => {
            let (line, col) = root_pos.unwrap_or((1, 1));
            diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::Schema,
                message: "config file must be a top-level array".to_string(),
                line: Some(line),
                column: Some(col),
            });
        }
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

    // Validate built-in @cordisjs/server and @cordisjs/http service configurations.
    #[cfg(not(target_arch = "wasm32"))]
    let base_dir = std::path::Path::new(config_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    validate_builtin_service_configs(
        &interpolated.value,
        #[cfg(not(target_arch = "wasm32"))]
        base_dir,
        &mut diagnostics,
    );

    CheckReport {
        config_path: config_path.to_string(),
        diagnostics,
        wasm_plugins: valid_wasm_plugins,
        files_verified: false,
    }
}

/// Runs `cordis check` against a file on disk after loading the `.env` cascade
/// (unless `--no-env` is specified).
pub fn run_check(options: &CheckOptions) -> CheckReport {
    #[cfg(not(target_arch = "wasm32"))]
    {
        match crate::env_loader::load_cli_env_for_config(&options.path, &options.env) {
            Ok(env_res) => {
                let mut report = run_check_file_with_mode(
                    std::path::Path::new(&options.path),
                    Some(env_res.mode.as_str()),
                    env_res.loaded.env.as_map(),
                    &options.extra_plugins,
                );
                for diag in &env_res.loaded.diagnostics {
                    let message = match &diag.file {
                        Some(file) => format!(
                            ".env parse error in {file} ({}): {}",
                            diag.kind, diag.message
                        ),
                        None => format!(".env parse error ({}): {}", diag.kind, diag.message),
                    };
                    report.diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::EnvInterpolation,
                        message,
                        line: Some(diag.line),
                        column: None,
                    });
                }
                report
            }
            Err(err) => CheckReport {
                config_path: options.path.clone(),
                diagnostics: vec![CheckDiagnostic {
                    kind: CheckDiagnosticKind::Io,
                    message: format!("failed to load .env files: {err}"),
                    line: None,
                    column: None,
                }],
                wasm_plugins: Vec::new(),
                files_verified: false,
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
            files_verified: false,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_plugin_disk_path(
    plugin: &str,
    base_dir: Option<&std::path::Path>,
) -> std::path::PathBuf {
    let plugin_path = std::path::Path::new(plugin);
    if plugin_path.is_absolute() {
        return plugin_path.to_path_buf();
    }
    if let Some(dir) = base_dir {
        let joined = dir.join(plugin_path);
        if joined.exists() || !plugin_path.exists() {
            return joined;
        }
    }
    plugin_path.to_path_buf()
}

/// Validates an 8-byte WebAssembly binary header (`\0asm` + core v1 or Component Model version/layer).
#[cfg(not(target_arch = "wasm32"))]
fn is_valid_wasm_8byte_header(header: &[u8; 8]) -> bool {
    if header[..4] != WASM_MAGIC_HEADER {
        return false;
    }
    // Core WebAssembly module v1: version=1, layer=0 (`01 00 00 00`).
    if header[4..8] == [0x01, 0x00, 0x00, 0x00] {
        return true;
    }
    // WebAssembly Component Model: non-zero 16-bit version (e.g. 0x000d) + layer=1 (`01 00`).
    header[6..8] == [0x01, 0x00] && (header[4] != 0 || header[5] != 0)
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_layer_for_check(
    filename: Option<&str>,
    content: &str,
    diagnostics: &mut Vec<CheckDiagnostic>,
) -> Option<Vec<ConfigValue>> {
    let doc = parse_yaml(content);
    let initial_len = diagnostics.len();
    let format_msg = |msg: &str| match filename {
        Some(name) => format!("{name}: {msg}"),
        None => msg.to_string(),
    };

    let mut alias_error_keys: HashSet<(usize, usize, String)> = HashSet::new();
    if let Some(ref root) = doc.root {
        for err in unresolved_aliases(root) {
            let key = (err.range.start, err.range.end, err.message.clone());
            if alias_error_keys.insert(key) {
                let (line, col) = doc.lines.line_pos(err.range.start);
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::UnresolvedAlias,
                    message: format_msg(&err.message),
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
            message: format_msg(&err.message),
            line: Some(line),
            column: Some(col),
        });
    }

    if diagnostics.len() > initial_len {
        return None;
    }

    match doc.value {
        ConfigValue::Array(items) => Some(items),
        _ => {
            let (line, col) = doc
                .root
                .as_ref()
                .map(|n| doc.lines.line_pos(n.range().start))
                .unwrap_or((1, 1));
            diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::Schema,
                message: format_msg("config file must be a top-level array"),
                line: Some(line),
                column: Some(col),
            });
            None
        }
    }
}

/// Reads and validates `path` with an explicit environment map (useful for deterministic tests).
///
/// In addition to in-memory YAML, schema, env, and plugin-policy checks, verifies in O(1) per
/// plugin that every referenced `.wasm` artifact exists on disk and begins with a valid 8-byte
/// WebAssembly header.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_check_file(
    path: &std::path::Path,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
) -> CheckReport {
    run_check_file_with_mode(path, None, env, extra_plugins)
}

/// Reads and validates `path` together with any Vite-style mode overlay files beside it
/// (`<stem>.local.<ext>`, `<stem>.<mode>.<ext>`, `<stem>.<mode>.local.<ext>`), reporting
/// the exact offending source filename for any YAML or validation error.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_check_file_with_mode(
    path: &std::path::Path,
    mode: Option<&str>,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
) -> CheckReport {
    use std::io::Read;

    let display_path = path.display().to_string();
    let validated_mode = match mode {
        Some(raw) => match validate_mode_name(raw) {
            Ok(m) => Some(m),
            Err(err) => {
                return CheckReport {
                    config_path: display_path,
                    diagnostics: vec![CheckDiagnostic {
                        kind: CheckDiagnosticKind::Schema,
                        message: err.to_string(),
                        line: None,
                        column: None,
                    }],
                    wasm_plugins: Vec::new(),
                    files_verified: false,
                };
            }
        },
        None => None,
    };

    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) => {
            return CheckReport {
                config_path: display_path,
                diagnostics: vec![CheckDiagnostic {
                    kind: CheckDiagnosticKind::Io,
                    message: format!("failed to read config file: {err}"),
                    line: None,
                    column: None,
                }],
                wasm_plugins: Vec::new(),
                files_verified: false,
            };
        }
    };

    // Resolve up to 3 candidate overlay paths beside `path` using exact suffix splitting.
    let mut overlay_files: Vec<(String, String)> = Vec::with_capacity(3);
    let mut overlay_io_errors: Vec<CheckDiagnostic> = Vec::new();
    if let Some(file_name) = path.file_name().and_then(|n| n.to_str())
        && let Ok(candidates) = resolve_overlay_paths(file_name, validated_mode)
    {
        for candidate_name in candidates.into_iter().flatten() {
            let candidate_path = path.with_file_name(&candidate_name);
            match std::fs::read_to_string(&candidate_path) {
                Ok(text) => overlay_files.push((candidate_path.display().to_string(), text)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => overlay_io_errors.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Io,
                    message: format!(
                        "failed to read overlay config file {}: {err}",
                        candidate_path.display()
                    ),
                    line: None,
                    column: None,
                }),
            }
        }
    }

    let mut report = if overlay_files.is_empty() && overlay_io_errors.is_empty() {
        check_yaml_content(&display_path, &content, env, extra_plugins)
    } else {
        let mut parse_diagnostics = overlay_io_errors;
        let base_items =
            parse_layer_for_check(Some(&display_path), &content, &mut parse_diagnostics);
        let mut parsed_overlays: Vec<Vec<ConfigValue>> = Vec::with_capacity(overlay_files.len());
        for (overlay_display, overlay_content) in &overlay_files {
            if let Some(items) = parse_layer_for_check(
                Some(overlay_display),
                overlay_content,
                &mut parse_diagnostics,
            ) {
                parsed_overlays.push(items);
            }
        }
        if !parse_diagnostics.is_empty() {
            return CheckReport {
                config_path: display_path,
                diagnostics: parse_diagnostics,
                wasm_plugins: Vec::new(),
                files_verified: false,
            };
        }
        let base_items = base_items.unwrap_or_default();
        let layer_slices: Vec<&[ConfigValue]> = parsed_overlays.iter().map(Vec::as_slice).collect();
        let overlay_patches = overlay_layers_to_patches(&base_items, &layer_slices);
        let merged = apply_patches(&base_items, &overlay_patches);
        let merged_value = ConfigValue::Array(merged.data);
        validate_parsed_config_value(&display_path, &merged_value, None, env, extra_plugins)
    };

    let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let mut verified_plugins = Vec::with_capacity(report.wasm_plugins.len());

    for plugin in &report.wasm_plugins {
        let resolved = resolve_plugin_disk_path(plugin, base_dir);
        match std::fs::File::open(&resolved) {
            Ok(mut file) => {
                let mut header = [0u8; 8];
                let mut read_total = 0usize;
                let mut read_err = None;
                while read_total < header.len() {
                    match file.read(&mut header[read_total..]) {
                        Ok(0) => break,
                        Ok(n) => read_total += n,
                        Err(err) => {
                            read_err = Some(err);
                            break;
                        }
                    }
                }
                if let Some(err) = read_err {
                    report.diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::PluginPolicy,
                        message: format!(
                            "failed to read WASM plugin `{plugin}` at {}: {err}",
                            resolved.display()
                        ),
                        line: None,
                        column: None,
                    });
                } else if read_total < 8 {
                    report.diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::PluginPolicy,
                        message: format!(
                            "WASM plugin `{plugin}` at {} is too short ({read_total} bytes; expected at least 8-byte WebAssembly header)",
                            resolved.display()
                        ),
                        line: None,
                        column: None,
                    });
                } else if !is_valid_wasm_8byte_header(&header) {
                    report.diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::PluginPolicy,
                        message: format!(
                            "WASM plugin `{plugin}` at {} has invalid 8-byte WebAssembly header ({:02x?})",
                            resolved.display(),
                            header
                        ),
                        line: None,
                        column: None,
                    });
                } else {
                    verified_plugins.push(plugin.clone());
                }
            }
            Err(err) => {
                report.diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::PluginPolicy,
                    message: format!(
                        "WASM plugin `{plugin}` not found or unreadable at {}: {err}",
                        resolved.display()
                    ),
                    line: None,
                    column: None,
                });
            }
        }
    }

    report.wasm_plugins = verified_plugins;
    report.files_verified = true;
    report
}

/// Formats a [`CheckReport`] for human consumption.
pub fn format_check_report(report: &CheckReport) -> String {
    if report.is_ok() {
        if report.files_verified {
            format!(
                "OK: {} is valid ({} WASM plugin(s) verified on disk)",
                report.config_path,
                report.wasm_plugins.len()
            )
        } else {
            format!(
                "OK: {} syntax is valid ({} WASM plugin path(s) referenced; on-disk files not checked)",
                report.config_path,
                report.wasm_plugins.len()
            )
        }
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

/// Strips an optional `:instance` suffix from a plugin map key (e.g. `@cordisjs/server:main`).
fn strip_plugin_instance_suffix(key: &str) -> &str {
    key.split_once(':').map_or(key, |(base, _)| base).trim()
}

fn validate_single_service_config(
    specifier: &str,
    config: &ConfigValue,
    #[cfg(not(target_arch = "wasm32"))] base_dir: Option<&std::path::Path>,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    match specifier {
        "@cordisjs/server" => {
            #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
            {
                if let Err(err) =
                    crate::builtin_registry::parse_server_config_value(config, base_dir)
                {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::ServiceConfig,
                        message: err.to_string(),
                        line: None,
                        column: None,
                    });
                }
            }
            #[cfg(not(all(feature = "server", not(target_arch = "wasm32"))))]
            {
                #[cfg(not(target_arch = "wasm32"))]
                let _ = base_dir;
                validate_server_keys_fallback(config, diagnostics);
            }
        }
        "@cordisjs/http" => {
            #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
            {
                if let Err(err) = crate::builtin_registry::parse_http_config_value(config) {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::ServiceConfig,
                        message: err.to_string(),
                        line: None,
                        column: None,
                    });
                }
            }
            #[cfg(not(all(feature = "http", not(target_arch = "wasm32"))))]
            {
                validate_http_keys_fallback(config, diagnostics);
            }
        }
        _ => {}
    }
}

#[cfg(not(all(feature = "server", not(target_arch = "wasm32"))))]
fn validate_server_keys_fallback(config: &ConfigValue, diagnostics: &mut Vec<CheckDiagnostic>) {
    let raw = match config {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    };
    if matches!(raw, ConfigValue::Null) {
        return;
    }
    let Some(entries) = raw.as_object() else {
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::ServiceConfig,
            message: "@cordisjs/server config must be a mapping object".to_string(),
            line: None,
            column: None,
        });
        return;
    };
    for (k, _) in entries {
        match k.as_str() {
            "host"
            | "port"
            | "max_port"
            | "maxPort"
            | "public_url"
            | "publicUrl"
            | "selfUrl"
            | "body_limit"
            | "bodyLimit"
            | "force_close_connections"
            | "forceCloseConnections"
            | "return_503_on_closing"
            | "return503OnClosing"
            | "close_timeout_ms"
            | "closeTimeoutMs"
            | "workers"
            | "compression"
            | "request_id_header"
            | "requestIdHeader"
            | "max_payload"
            | "maxPayload"
            | "heartbeat_interval_ms"
            | "heartbeatIntervalMs"
            | "heartbeat_timeout_ms"
            | "heartbeatTimeoutMs"
            | "keep_alive_ms"
            | "keepAliveMs"
            | "client_request_timeout_ms"
            | "clientRequestTimeoutMs"
            | "request_timeout_ms"
            | "requestTimeoutMs"
            | "max_connections"
            | "maxConnections"
            | "max_header_bytes"
            | "maxHeaderBytes"
            | "security_headers"
            | "securityHeaders"
            | "health"
            | "error_format"
            | "errorFormat"
            | "tls" => {}
            unknown => diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::ServiceConfig,
                message: format!("@cordisjs/server: unknown configuration key `{unknown}`"),
                line: None,
                column: None,
            }),
        }
    }
}

#[cfg(not(all(feature = "http", not(target_arch = "wasm32"))))]
fn validate_http_keys_fallback(config: &ConfigValue, diagnostics: &mut Vec<CheckDiagnostic>) {
    let raw = match config {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    };
    if matches!(raw, ConfigValue::Null) {
        return;
    }
    let Some(entries) = raw.as_object() else {
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::ServiceConfig,
            message: "@cordisjs/http config must be a mapping object".to_string(),
            line: None,
            column: None,
        });
        return;
    };
    for (k, _) in entries {
        match k.as_str() {
            "base_url" | "baseUrl" | "headers" | "timeout" | "connect_timeout"
            | "connectTimeout" | "headers_timeout" | "headersTimeout" | "body_timeout"
            | "bodyTimeout" | "redirect" | "max_redirects" | "maxRedirects" | "keep_alive"
            | "keepAlive" | "proxy_agent" | "proxyAgent" | "no_proxy" | "noProxy" | "retry" => {}
            unknown => diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::ServiceConfig,
                message: format!("@cordisjs/http: unknown configuration key `{unknown}`"),
                line: None,
                column: None,
            }),
        }
    }
}

fn validate_builtin_service_configs(
    value: &ConfigValue,
    #[cfg(not(target_arch = "wasm32"))] base_dir: Option<&std::path::Path>,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    match value {
        ConfigValue::RawValue(inner) => {
            validate_builtin_service_configs(
                inner,
                #[cfg(not(target_arch = "wasm32"))]
                base_dir,
                diagnostics,
            );
        }
        ConfigValue::Array(items) => {
            for item in items {
                validate_builtin_service_configs(
                    item,
                    #[cfg(not(target_arch = "wasm32"))]
                    base_dir,
                    diagnostics,
                );
            }
        }
        ConfigValue::Object(entries) => {
            if let Some(name) = value.spec_name() {
                if name == GROUP_NAME {
                    if let Some(cfg) = value.get("config") {
                        validate_builtin_service_configs(
                            cfg,
                            #[cfg(not(target_arch = "wasm32"))]
                            base_dir,
                            diagnostics,
                        );
                    }
                    return;
                }
                if matches!(name, "@cordisjs/server" | "@cordisjs/http")
                    && let Some(cfg) = value.get("config")
                {
                    validate_single_service_config(
                        name,
                        cfg,
                        #[cfg(not(target_arch = "wasm32"))]
                        base_dir,
                        diagnostics,
                    );
                }
            }

            for (key, val) in entries {
                if key == "plugins" {
                    match val {
                        ConfigValue::Array(_) | ConfigValue::RawValue(_) => {
                            validate_builtin_service_configs(
                                val,
                                #[cfg(not(target_arch = "wasm32"))]
                                base_dir,
                                diagnostics,
                            );
                        }
                        ConfigValue::Object(plugin_map) => {
                            for (plugin_key, plugin_val) in plugin_map {
                                let base = strip_plugin_instance_suffix(plugin_key);
                                if matches!(base, "@cordisjs/server" | "@cordisjs/http") {
                                    validate_single_service_config(
                                        base,
                                        plugin_val,
                                        #[cfg(not(target_arch = "wasm32"))]
                                        base_dir,
                                        diagnostics,
                                    );
                                } else {
                                    validate_builtin_service_configs(
                                        plugin_val,
                                        #[cfg(not(target_arch = "wasm32"))]
                                        base_dir,
                                        diagnostics,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Static O(1) Schema Registry & Root Entry Validation
// ---------------------------------------------------------------------------

fn unwrap_raw_config_value(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    }
}

fn schema_string() -> SchemaType {
    SchemaType::String {
        min_len: None,
        max_len: None,
        one_of: None,
    }
}

fn schema_non_empty_string() -> SchemaType {
    SchemaType::String {
        min_len: Some(1),
        max_len: None,
        one_of: None,
    }
}

fn schema_non_neg_int() -> SchemaType {
    SchemaType::Number {
        min: Some(0.0),
        max: None,
        integer: true,
    }
}

fn schema_optional(inner: SchemaType) -> SchemaType {
    SchemaType::Optional {
        inner: Box::new(inner),
    }
}

fn schema_string_or_list() -> SchemaType {
    SchemaType::Union {
        variants: vec![
            schema_string(),
            SchemaType::Array {
                items: Box::new(schema_string()),
                max_items: None,
            },
        ],
    }
}

fn root_entry_schema() -> &'static SchemaType {
    static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        SchemaType::object()
            .field("id", schema_optional(schema_string()), false)
            .field("name", schema_non_empty_string(), true)
            .field("disabled", schema_optional(SchemaType::Boolean), false)
            .field("config", SchemaType::Any, false)
            .field(
                "config_schema",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field("when", SchemaType::Any, false)
            // Declarative WASM manifest fields accepted by cordis-include
            .field("inject", schema_optional(schema_string_or_list()), false)
            .field(
                "limits",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field("fs_allow", schema_optional(schema_string_or_list()), false)
            .field("fs_deny", schema_optional(schema_string_or_list()), false)
            .field("sha256", schema_optional(schema_string()), false)
            .field("blake3", schema_optional(schema_string()), false)
            .field(
                "signature",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            // Declarative build fields accepted by `cordis build` / `cordis dev`
            .field("source", schema_optional(schema_string()), false)
            .field("output", schema_optional(schema_string()), false)
            .field("artifact", schema_optional(schema_string()), false)
            .field("watch", schema_optional(schema_string_or_list()), false)
            .field("build", schema_optional(schema_string_or_list()), false)
            .build()
    })
}

fn builtin_schema_registry() -> &'static HashMap<&'static str, SchemaType> {
    static REGISTRY: OnceLock<HashMap<&'static str, SchemaType>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut map = HashMap::with_capacity(9);

        // `@cordisjs/server`
        let server_schema = SchemaType::object()
            .field("host", schema_optional(schema_string()), false)
            .field("port", schema_optional(schema_non_neg_int()), false)
            .field("max_port", schema_optional(schema_non_neg_int()), false)
            .field("maxPort", schema_optional(schema_non_neg_int()), false)
            .field("public_url", schema_optional(schema_string()), false)
            .field("publicUrl", schema_optional(schema_string()), false)
            .field("selfUrl", schema_optional(schema_string()), false)
            .field("body_limit", SchemaType::Any, false)
            .field("bodyLimit", SchemaType::Any, false)
            .field("force_close_connections", SchemaType::Any, false)
            .field("forceCloseConnections", SchemaType::Any, false)
            .field(
                "return_503_on_closing",
                schema_optional(SchemaType::Boolean),
                false,
            )
            .field(
                "return503OnClosing",
                schema_optional(SchemaType::Boolean),
                false,
            )
            .field(
                "close_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "closeTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("workers", schema_optional(schema_non_neg_int()), false)
            .field("compression", SchemaType::Any, false)
            .field("request_id_header", schema_optional(schema_string()), false)
            .field("requestIdHeader", schema_optional(schema_string()), false)
            .field("max_payload", schema_optional(schema_non_neg_int()), false)
            .field("maxPayload", schema_optional(schema_non_neg_int()), false)
            .field(
                "heartbeat_interval_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "heartbeatIntervalMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "heartbeat_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "heartbeatTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "keep_alive_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("keepAliveMs", schema_optional(schema_non_neg_int()), false)
            .field(
                "client_request_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "clientRequestTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "request_timeout_ms",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "requestTimeoutMs",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "max_connections",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "maxConnections",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "max_header_bytes",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "maxHeaderBytes",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("security_headers", SchemaType::Any, false)
            .field("securityHeaders", SchemaType::Any, false)
            .field("health", SchemaType::Any, false)
            .field("error_format", schema_optional(schema_string()), false)
            .field("errorFormat", schema_optional(schema_string()), false)
            .field("tls", SchemaType::Any, false)
            .build();
        map.insert("@cordisjs/server", server_schema);

        // `@cordisjs/http`
        let http_schema = SchemaType::object()
            .field("base_url", schema_optional(schema_string()), false)
            .field("baseUrl", schema_optional(schema_string()), false)
            .field(
                "headers",
                schema_optional(SchemaType::object().lenient().build()),
                false,
            )
            .field("timeout", schema_optional(schema_non_neg_int()), false)
            .field(
                "connect_timeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "connectTimeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "headers_timeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field(
                "headersTimeout",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("body_timeout", schema_optional(schema_non_neg_int()), false)
            .field("bodyTimeout", schema_optional(schema_non_neg_int()), false)
            .field(
                "redirect",
                schema_optional(SchemaType::String {
                    min_len: None,
                    max_len: None,
                    one_of: Some(vec![
                        "follow".to_string(),
                        "manual".to_string(),
                        "error".to_string(),
                    ]),
                }),
                false,
            )
            .field(
                "max_redirects",
                schema_optional(schema_non_neg_int()),
                false,
            )
            .field("maxRedirects", schema_optional(schema_non_neg_int()), false)
            .field("keep_alive", schema_optional(SchemaType::Boolean), false)
            .field("keepAlive", schema_optional(SchemaType::Boolean), false)
            .field("proxy_agent", schema_optional(schema_string()), false)
            .field("proxyAgent", schema_optional(schema_string()), false)
            .field("no_proxy", schema_optional(schema_string_or_list()), false)
            .field("noProxy", schema_optional(schema_string_or_list()), false)
            .field("retry", SchemaType::Any, false)
            .build();
        map.insert("@cordisjs/http", http_schema);

        // `@cordisjs/env`
        let env_schema = SchemaType::object()
            .field("populate", schema_optional(SchemaType::Boolean), false)
            .field("mode", schema_optional(schema_string()), false)
            .field("env_dir", schema_optional(schema_string()), false)
            .field("envDir", schema_optional(schema_string()), false)
            .field(
                "env_file_path",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "envFilePath",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field(
                "env_prefix",
                schema_optional(schema_string_or_list()),
                false,
            )
            .field("envPrefix", schema_optional(schema_string_or_list()), false)
            .build();
        map.insert("@cordisjs/env", env_schema);

        // `@cordisjs/logger`
        let logger_schema = SchemaType::object()
            .field("name", schema_optional(schema_string()), false)
            .field("namespace", schema_optional(schema_string()), false)
            .field(
                "level",
                schema_optional(SchemaType::Union {
                    variants: vec![
                        schema_string(),
                        SchemaType::Number {
                            min: Some(0.0),
                            max: Some(3.0),
                            integer: true,
                        },
                    ],
                }),
                false,
            )
            .build();
        map.insert("@cordisjs/logger", logger_schema);

        // `@cordisjs/timer`
        let timer_schema = SchemaType::object().build();
        map.insert("@cordisjs/timer", timer_schema);

        // `@cordisjs/fs`
        let fs_schema = SchemaType::object()
            .field("root", schema_optional(schema_string()), false)
            .field("base_url", schema_optional(schema_string()), false)
            .field("baseUrl", schema_optional(schema_string()), false)
            .field("readonly", schema_optional(SchemaType::Boolean), false)
            .build();
        map.insert("@cordisjs/fs", fs_schema);

        // `@cordisjs/ssr`
        let ssr_schema = SchemaType::object().build();
        map.insert("@cordisjs/ssr", ssr_schema);

        // `@cordisjs/template`
        let template_schema = SchemaType::object().build();
        map.insert("@cordisjs/template", template_schema);

        // `@cordisjs/hmr`
        let hmr_schema = SchemaType::object()
            .field("debounce_ms", schema_optional(schema_non_neg_int()), false)
            .field("debounceMs", schema_optional(schema_non_neg_int()), false)
            .field("debounce", schema_optional(schema_non_neg_int()), false)
            .build();
        map.insert("@cordisjs/hmr", hmr_schema);

        // `@cordisjs/package-manager`
        let pm_schema = SchemaType::object()
            .field("timeout_ms", schema_optional(schema_non_neg_int()), false)
            .field("timeoutMs", schema_optional(schema_non_neg_int()), false)
            .field("timeout", schema_optional(schema_non_neg_int()), false)
            .field("root", schema_optional(schema_string()), false)
            .field("cwd", schema_optional(schema_string()), false)
            .build();
        map.insert("@cordisjs/package-manager", pm_schema);

        map
    })
}

/// Looks up the static [`SchemaType`] for a built-in `@cordisjs/*` plugin in O(1).
pub fn builtin_plugin_schema(name: &str) -> Option<&'static SchemaType> {
    builtin_schema_registry().get(name)
}

#[cfg(target_arch = "wasm32")]
fn validate_inline_wasm_config_schema_wasm32(
    entry_path: &str,
    specifier: &str,
    entry: &ConfigValue,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let Some(schema_val) = entry.get("config_schema").map(unwrap_raw_config_value) else {
        return;
    };
    if matches!(schema_val, ConfigValue::Null) {
        return;
    }
    let Some(entries) = schema_val.as_object() else {
        diagnostics.push(CheckDiagnostic {
            kind: CheckDiagnosticKind::Schema,
            message: format!(
                "{entry_path}.config_schema: wasm plugin `{specifier}` `config_schema` must be an object"
            ),
            line: None,
            column: None,
        });
        return;
    };

    let mut strict = true;
    let mut fields_source = entries;
    let has_fields_key = entries.iter().any(|(k, _)| k == "fields");
    for (k, v) in entries {
        if k == "strict" {
            match unwrap_raw_config_value(v) {
                ConfigValue::Bool(b) => strict = *b,
                ConfigValue::Null => {}
                other => {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::Schema,
                        message: format!(
                            "{entry_path}.config_schema.strict: expected boolean, got {}",
                            other.kind()
                        ),
                        line: None,
                        column: None,
                    });
                    return;
                }
            }
        } else if has_fields_key && k == "fields" {
            match unwrap_raw_config_value(v).as_object() {
                Some(inner) => fields_source = inner,
                None => {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::Schema,
                        message: format!("{entry_path}.config_schema.fields: expected an object"),
                        line: None,
                        column: None,
                    });
                    return;
                }
            }
        }
    }

    let mut builder = if strict {
        SchemaType::object()
    } else {
        SchemaType::object().lenient()
    };
    for (field_name, field_spec) in fields_source {
        if !has_fields_key && field_name == "strict" {
            continue;
        }
        let (ty_str, required) = match unwrap_raw_config_value(field_spec) {
            ConfigValue::String(s) => (s.as_str(), false),
            ConfigValue::Object(_) => {
                let Some(t) = field_spec
                    .get("type")
                    .and_then(|v| unwrap_raw_config_value(v).as_str())
                else {
                    diagnostics.push(CheckDiagnostic {
                        kind: CheckDiagnosticKind::Schema,
                        message: format!(
                            "{entry_path}.config_schema.{field_name}: requires a `type` string"
                        ),
                        line: None,
                        column: None,
                    });
                    return;
                };
                let req = field_spec
                    .get("required")
                    .and_then(|v| match unwrap_raw_config_value(v) {
                        ConfigValue::Bool(b) => Some(*b),
                        _ => None,
                    })
                    .unwrap_or(false);
                (t, req)
            }
            other => {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: format!(
                        "{entry_path}.config_schema.{field_name}: expected type string or object, got {}",
                        other.kind()
                    ),
                    line: None,
                    column: None,
                });
                return;
            }
        };
        let field_schema = match ty_str {
            "string" => schema_string(),
            "boolean" | "bool" => SchemaType::Boolean,
            "integer" | "int" => SchemaType::Number {
                min: None,
                max: None,
                integer: true,
            },
            "number" | "float" => SchemaType::Number {
                min: None,
                max: None,
                integer: false,
            },
            "array" => SchemaType::Array {
                items: Box::new(SchemaType::Any),
                max_items: None,
            },
            "object" => SchemaType::object().lenient().build(),
            "any" => SchemaType::Any,
            unknown => {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: format!(
                        "{entry_path}.config_schema.{field_name}: unknown type \"{unknown}\""
                    ),
                    line: None,
                    column: None,
                });
                return;
            }
        };
        let final_schema = if required {
            field_schema
        } else {
            schema_optional(field_schema)
        };
        builder = builder.field(field_name, final_schema, required);
    }

    let obj_schema = builder.build();
    let cfg_val = entry
        .get("config")
        .map(unwrap_raw_config_value)
        .filter(|v| !matches!(v, ConfigValue::Null));
    let empty_obj = ConfigValue::Object(Default::default());
    let target = cfg_val.unwrap_or(&empty_obj);
    if let Err(errors) = obj_schema.validate_all_at(target, &format!("{entry_path}.config")) {
        for err in errors {
            diagnostics.push(CheckDiagnostic {
                kind: CheckDiagnosticKind::Schema,
                message: err.to_string(),
                line: None,
                column: None,
            });
        }
    }
}

fn validate_root_entries(
    items: &[ConfigValue],
    prefix: &str,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let entry_schema = root_entry_schema();
    for (idx, item) in items.iter().enumerate() {
        let entry_path = format!("{prefix}[{idx}]");
        let raw_item = unwrap_raw_config_value(item);

        // Validate root entry object shape (`id`, `name`, `disabled`, `config`, `config_schema`, etc.).
        if let Err(errors) = entry_schema.validate_all_at(raw_item, &entry_path) {
            for err in errors {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: err.to_string(),
                    line: None,
                    column: None,
                });
            }
        }

        let Some(name) = raw_item.spec_name() else {
            continue;
        };

        if name == GROUP_NAME {
            if let Some(cfg) = raw_item.get("config").map(unwrap_raw_config_value)
                && let ConfigValue::Array(nested) = cfg
            {
                validate_root_entries(nested, &format!("{entry_path}.config"), diagnostics);
            }
            continue;
        }

        // Coordinate cleanly with existing `ServiceConfig` validation for `@cordisjs/server`
        // and `@cordisjs/http` so there are no duplicate or conflicting errors.
        if !matches!(name, "@cordisjs/server" | "@cordisjs/http")
            && let Some(plugin_schema) = builtin_plugin_schema(name)
            && let Some(cfg) = raw_item.get("config").map(unwrap_raw_config_value)
            && !matches!(cfg, ConfigValue::Null)
            && let Err(errors) = plugin_schema.validate_all_at(cfg, &format!("{entry_path}.config"))
        {
            for err in errors {
                diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: format!("{name}: {err}"),
                    line: None,
                    column: None,
                });
            }
        }

        // Validate declarative `.wasm` plugin entries with inline `config_schema`.
        if validate_wasm_plugin_path(name).is_ok() && raw_item.get("config_schema").is_some() {
            #[cfg(not(target_arch = "wasm32"))]
            {
                match cordis_include::parse_decl_wasm_manifest(raw_item) {
                    Ok(manifest) => {
                        if let Some(ref wasm_schema) = manifest.config_schema
                            && let Err(err) = cordis_include::validate_decl_wasm_config(
                                name,
                                raw_item.get("config"),
                                wasm_schema,
                            )
                        {
                            diagnostics.push(CheckDiagnostic {
                                kind: CheckDiagnosticKind::Schema,
                                message: format!("{entry_path}.config: {err}"),
                                line: None,
                                column: None,
                            });
                        }
                    }
                    Err(err) => {
                        diagnostics.push(CheckDiagnostic {
                            kind: CheckDiagnosticKind::Schema,
                            message: format!("{entry_path}.config_schema: {err}"),
                            line: None,
                            column: None,
                        });
                    }
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                validate_inline_wasm_config_schema_wasm32(&entry_path, name, raw_item, diagnostics);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// `cordis doctor`
// ---------------------------------------------------------------------------

/// Status of an individual `cordis doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub fix: Option<String>,
}

/// Aggregated report produced by `cordis doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

/// Serializes a [`DoctorReport`] as compact JSON via `sonic-rs`.
#[cfg(not(target_arch = "wasm32"))]
pub fn format_doctor_report_json(report: &DoctorReport) -> Result<String, sonic_rs::Error> {
    sonic_rs::to_string(report)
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
        Err(cordis_env::EnvError::NotFound(path)) => DoctorCheck {
            name,
            status: CheckStatus::Fail,
            detail: format!("explicit .env file not found: {path}"),
            fix: Some(format!(
                "Create {path} or pass a valid path via `--env-file <path>`."
            )),
        },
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
        let mut report = run_doctor_with_options(
            std::path::Path::new(&options.path),
            env_map,
            &options.extra_plugins,
            &temp_dir,
            options.allow_unsigned_wasm,
            &options.trust_keys,
            &options.ledgers,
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

/// Runs `cordis doctor` with explicit config path, environment map, and IPC temp directory
/// using the default strict ML-DSA-65 verification policy.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_doctor_with_env(
    config_path: &std::path::Path,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
    temp_dir: &std::path::Path,
) -> DoctorReport {
    run_doctor_with_options(config_path, env, extra_plugins, temp_dir, false, &[], &[])
}

/// Runs `cordis doctor` with explicit trust policy, trusted ML-DSA-65 public keys, and optional
/// `postcard`-encoded BLAKE3 integrity ledger files to verify.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_doctor_with_options(
    config_path: &std::path::Path,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
    temp_dir: &std::path::Path,
    allow_unsigned_wasm: bool,
    trust_keys: &[String],
    ledgers: &[String],
) -> DoctorReport {
    let mut checks = Vec::new();
    let display_path = config_path.display().to_string();
    let base_dir = config_path.parent().filter(|p| !p.as_os_str().is_empty());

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

    // 2b. Load configured ML-DSA-65 trust store (if any `--trust-key` paths were supplied).
    let trust_store = match crate::integrity_cli::load_trust_store_from_paths(trust_keys, base_dir)
    {
        Ok(store) => {
            if !trust_keys.is_empty() {
                checks.push(DoctorCheck {
                    name: "ML-DSA-65 trust store".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "loaded {} trusted ML-DSA-65 public key(s) from {} path(s)",
                        store.len(),
                        trust_keys.len()
                    ),
                    fix: None,
                });
            }
            store
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "ML-DSA-65 trust store".to_string(),
                status: CheckStatus::Fail,
                detail: err,
                fix: Some(
                    "Verify `--trust-key` paths point to valid postcard-encoded ML-DSA-65 public keys or trust bundles."
                        .to_string(),
                ),
            });
            cordis_wasm_host::WasmTrustStore::new()
        }
    };

    // 3. Configured `.wasm` plugin files: Wasmtime component validation, BLAKE3 digest, and ML-DSA-65 signature.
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
        #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
        let wasm_loader = cordis_wasm_host::WasmPluginLoader::with_defaults()
            .map(|l| l.with_trust_policy(cordis_wasm_host::WasmTrustPolicy::AllowUnsigned));
        for plugin in &valid_wasm_plugins {
            let resolved = resolve_plugin_disk_path(plugin, base_dir);
            checks.push(verify_wasm_plugin_file(
                plugin,
                &resolved,
                allow_unsigned_wasm,
                &trust_store,
                #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
                wasm_loader.as_ref().ok(),
            ));
        }
    }

    // 4. Verify explicit `--ledger` files and any adjacent `<config>.ledger.postcard`.
    let mut ledger_paths: Vec<std::path::PathBuf> = ledgers
        .iter()
        .map(|raw| {
            let p = std::path::Path::new(raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else if let Some(dir) = base_dir {
                dir.join(p)
            } else {
                p.to_path_buf()
            }
        })
        .collect();
    let mut adjacent_ledger = config_path.as_os_str().to_os_string();
    adjacent_ledger.push(".ledger.postcard");
    let adjacent_ledger_path = std::path::PathBuf::from(adjacent_ledger);
    if adjacent_ledger_path.is_file() && !ledger_paths.contains(&adjacent_ledger_path) {
        ledger_paths.push(adjacent_ledger_path);
    }
    for ledger_path in &ledger_paths {
        checks.push(verify_ledger_file(ledger_path));
    }

    // 5. Writability of the system temp directory used for supervisor IPC sockets.
    checks.push(verify_ipc_temp_dir(temp_dir));

    DoctorReport { checks }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_wasm_plugin_file(
    configured: &str,
    resolved: &std::path::Path,
    allow_unsigned_wasm: bool,
    trust_store: &cordis_wasm_host::WasmTrustStore,
    #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))] wasm_loader: Option<
        &cordis_wasm_host::WasmPluginLoader,
    >,
) -> DoctorCheck {
    let label = format!("WASM plugin ({configured})");
    let bytes = match std::fs::read(resolved) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!("cannot open {}: {err}", resolved.display()),
                fix: Some(format!(
                    "Verify the plugin path and build the component for `{DEFAULT_WASM_BUILD_TARGET}` (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`) at {}.",
                    resolved.display()
                )),
            };
        }
    };

    if bytes.len() < 8 {
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "failed to read 8-byte WASM header from {} (file too short: {} bytes)",
                resolved.display(),
                bytes.len()
            ),
            fix: Some(format!(
                "Rebuild {} as a valid WebAssembly component (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`).",
                resolved.display()
            )),
        };
    }

    if bytes[..4] != WASM_MAGIC_HEADER {
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "{} has invalid WASM magic header (got {:02x?}, expected \\0asm)",
                resolved.display(),
                &bytes[..4]
            ),
            fix: Some(format!(
                "Rebuild {} as a valid WebAssembly component (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`).",
                resolved.display()
            )),
        };
    }

    #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
    if let Some(loader) = wasm_loader {
        let plugin_name = resolved
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(configured);
        if let Err(err) = loader.compile_bytes(plugin_name, &bytes) {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "Wasmtime component validation failed for {}: {err}",
                    resolved.display()
                ),
                fix: Some(format!(
                    "Rebuild {} as a valid WebAssembly Component (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`).",
                    resolved.display()
                )),
            };
        }
    }

    let digest = cordis_core::integrity::blake3_hash(&bytes);
    let sig_path = cordis_wasm_host::WasmSignatureEnvelope::sidecar_path_for(resolved);
    if !sig_path.is_file() {
        if allow_unsigned_wasm {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Warn,
                detail: format!(
                    "{} has valid \\0asm header (blake3={}) but is unsigned (missing {}; permitted by --allow-unsigned-wasm)",
                    resolved.display(),
                    digest.to_hex(),
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Sign with `cordis sign-wasm {} --key <secret-key.sk>` before production deployment.",
                    resolved.display()
                )),
            };
        }
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "{} has valid \\0asm header (blake3={}) but is missing detached ML-DSA-65 signature {}",
                resolved.display(),
                digest.to_hex(),
                sig_path.display()
            ),
            fix: Some(format!(
                "Sign with `cordis sign-wasm {} --key <secret-key.sk>` or pass `--allow-unsigned-wasm` for local dev.",
                resolved.display()
            )),
        };
    }

    let sig_bytes = match std::fs::read(&sig_path) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "cannot read signature sidecar {}: {err}",
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Check read permissions on {} or re-sign with `cordis sign-wasm`.",
                    sig_path.display()
                )),
            };
        }
    };

    let envelope = match cordis_wasm_host::WasmSignatureEnvelope::from_postcard(&sig_bytes) {
        Ok(env) => env,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "invalid ML-DSA-65 signature sidecar {}: {err}",
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Re-sign {} with `cordis sign-wasm {} --key <secret-key.sk>`.",
                    resolved.display(),
                    resolved.display()
                )),
            };
        }
    };

    if trust_store.is_empty() {
        let status = if allow_unsigned_wasm {
            CheckStatus::Warn
        } else {
            CheckStatus::Fail
        };
        return DoctorCheck {
            name: label,
            status,
            detail: format!(
                "{} has signature sidecar {} (key_id={}, blake3={}) but no trusted ML-DSA-65 public keys were configured",
                resolved.display(),
                sig_path.display(),
                envelope.key_id.to_hex(),
                digest.to_hex()
            ),
            fix: Some(
                "Pass `--trust-key <public-key.pk>` to verify the ML-DSA-65 signature against a trusted key."
                    .to_string(),
            ),
        };
    }

    match trust_store.verify_envelope_with_digest(digest, &envelope) {
        Ok(verified) => DoctorCheck {
            name: label,
            status: CheckStatus::Pass,
            detail: format!(
                "{} verified (\\0asm, blake3={}, ML-DSA-65 key_id={})",
                resolved.display(),
                verified.digest.to_hex(),
                verified.signer_key_id.unwrap_or(envelope.key_id).to_hex()
            ),
            fix: None,
        },
        Err(err) => DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "ML-DSA-65 signature verification failed for {}: {err}",
                resolved.display()
            ),
            fix: Some(format!(
                "Ensure {} was not modified and is signed by a trusted key (`cordis sign-wasm`).",
                resolved.display()
            )),
        },
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_ledger_file(path: &std::path::Path) -> DoctorCheck {
    let label = format!("Integrity ledger ({})", path.display());
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!("cannot read ledger {}: {err}", path.display()),
                fix: Some(format!(
                    "Verify the ledger path {} exists and is readable.",
                    path.display()
                )),
            };
        }
    };
    match cordis_core::integrity::IntegrityLedger::from_postcard_verified(&bytes) {
        Ok(ledger) => DoctorCheck {
            name: label,
            status: CheckStatus::Pass,
            detail: format!(
                "{} hash chain verified ({} entry(ies), head={})",
                path.display(),
                ledger.len(),
                ledger.head().to_hex()
            ),
            fix: None,
        },
        Err(err) => DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "integrity ledger verification failed for {}: {err}",
                path.display()
            ),
            fix: Some(
                "The BLAKE3 hash chain is corrupted or tampered; investigate before trusting runtime state."
                    .to_string(),
            ),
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
