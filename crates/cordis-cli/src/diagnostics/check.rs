use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use cordis_include::{
    InterpolationIssue, ParsedDocument, interpolate_env, parse_yaml, unresolved_aliases,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_include::{
    apply_patches, overlay_layers_to_patches, resolve_overlay_paths, validate_mode_name,
};
use cordis_spec::{ConfigValue, GROUP_NAME, PathSegment};
use serde::Serialize;

#[cfg(not(target_arch = "wasm32"))]
use super::WASM_MAGIC_HEADER;
use super::schema::{unwrap_raw_config_value, validate_root_entries};
use super::service_validation::validate_builtin_service_configs;
use crate::cli::CheckOptions;
use crate::config::{WorkerConfig, validate_wasm_plugin_path};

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
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub wasm_plugin_ids: HashMap<String, String>,
    pub files_verified: bool,
}

impl CheckReport {
    pub fn is_ok(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

/// A single parsed configuration file layer (base or overlay) retained for origin tracking.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigLayerSource {
    pub path: String,
    pub value: ConfigValue,
}

/// Effective configuration produced by resolving overlays and running `interpolate_env`.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedConfig {
    pub config_path: String,
    pub merged_before_env: ConfigValue,
    pub value: ConfigValue,
    pub layers: Vec<ConfigLayerSource>,
    pub interpolation_issues: Vec<InterpolationIssue>,
    pub root_pos: Option<(usize, usize)>,
}

fn collect_yaml_doc_diagnostics(
    filename: Option<&str>,
    doc: &ParsedDocument,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let format_msg = |msg: &str| match filename {
        Some(name) => format!("{name}: {msg}"),
        None => msg.to_string(),
    };

    // Explicitly collect unresolved aliases and deduplicate against `doc.errors` in O(1).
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
}

/// Validates YAML content in memory using `cordis-include` (`parse_yaml`,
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
    collect_yaml_doc_diagnostics(None, &doc, &mut diagnostics);

    if !diagnostics.is_empty() {
        return CheckReport {
            config_path: config_path.to_string(),
            diagnostics,
            wasm_plugins: Vec::new(),
            wasm_plugin_ids: HashMap::new(),
            files_verified: false,
        };
    }

    let root_pos = doc
        .root
        .as_ref()
        .map(|n| doc.lines.line_pos(n.range().start));
    validate_parsed_config_value(config_path, &doc.value, root_pos, env, extra_plugins)
}

pub(super) fn validate_parsed_config_value(
    config_path: &str,
    root_value: &ConfigValue,
    root_pos: Option<(usize, usize)>,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
) -> CheckReport {
    // Secret-safe environment interpolation: `interpolate_env` never puts env values into issues.
    let interpolated = interpolate_env(root_value, env, &[]);
    validate_interpolated_config_value(
        config_path,
        &interpolated.value,
        interpolated.issues,
        root_pos,
        extra_plugins,
    )
}

pub(super) fn validate_interpolated_config_value(
    config_path: &str,
    interpolated_value: &ConfigValue,
    interpolation_issues: Vec<InterpolationIssue>,
    root_pos: Option<(usize, usize)>,
    extra_plugins: &[String],
) -> CheckReport {
    let mut diagnostics = Vec::new();

    for issue in interpolation_issues {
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
    let unwrapped_root = unwrap_raw_config_value(interpolated_value);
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

    // Extract plugin paths and optional declared `id`s from the interpolated config and any extra configured plugins.
    let mut extracted_plugins = Vec::new();
    let mut extracted_plugin_ids = HashMap::new();
    let mut seen_plugins = HashSet::new();
    collect_plugin_paths_with_ids(
        interpolated_value,
        false,
        &mut seen_plugins,
        &mut extracted_plugins,
        Some(&mut extracted_plugin_ids),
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
        let mut valid_set = HashSet::new();
        for plugin_path in &extracted_plugins {
            match validate_wasm_plugin_path(plugin_path) {
                Ok(()) => {
                    valid_set.insert(plugin_path.clone());
                    valid_wasm_plugins.push(plugin_path.clone());
                }
                Err(err) => diagnostics.push(CheckDiagnostic {
                    kind: CheckDiagnosticKind::PluginPolicy,
                    message: err.to_string(),
                    line: None,
                    column: None,
                }),
            }
        }
        extracted_plugin_ids.retain(|path, _| valid_set.contains(path));
    } else {
        valid_wasm_plugins = extracted_plugins;
    }

    // Validate built-in @cordisjs/server and @cordisjs/http service configurations.
    #[cfg(not(target_arch = "wasm32"))]
    let base_dir = std::path::Path::new(config_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    validate_builtin_service_configs(
        interpolated_value,
        #[cfg(not(target_arch = "wasm32"))]
        base_dir,
        &mut diagnostics,
    );

    CheckReport {
        config_path: config_path.to_string(),
        diagnostics,
        wasm_plugins: valid_wasm_plugins,
        wasm_plugin_ids: extracted_plugin_ids,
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
                wasm_plugin_ids: HashMap::new(),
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
            wasm_plugin_ids: HashMap::new(),
            files_verified: false,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn resolve_plugin_disk_path(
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
pub(super) fn is_valid_wasm_8byte_header(header: &[u8; 8]) -> bool {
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

    collect_yaml_doc_diagnostics(filename, &doc, diagnostics);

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

/// Resolves `path` together with any Vite-style mode overlay files beside it
/// (`<stem>.local.<ext>`, `<stem>.<mode>.<ext>`, `<stem>.<mode>.local.<ext>`),
/// merges layers via `overlay_layers_to_patches` + `apply_patches`, and runs
/// secret-safe `interpolate_env`.
///
/// Shared by `cordis check` and `cordis config`.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_config_file_with_mode(
    path: &std::path::Path,
    mode: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<ResolvedConfig, Vec<CheckDiagnostic>> {
    let display_path = path.display().to_string();
    let validated_mode = match mode {
        Some(raw) => match validate_mode_name(raw) {
            Ok(m) => Some(m),
            Err(err) => {
                return Err(vec![CheckDiagnostic {
                    kind: CheckDiagnosticKind::Schema,
                    message: err.to_string(),
                    line: None,
                    column: None,
                }]);
            }
        },
        None => None,
    };

    let content = std::fs::read_to_string(path).map_err(|err| {
        vec![CheckDiagnostic {
            kind: CheckDiagnosticKind::Io,
            message: format!("failed to read config file: {err}"),
            line: None,
            column: None,
        }]
    })?;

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

    if overlay_files.is_empty() && overlay_io_errors.is_empty() {
        let mut diagnostics = Vec::new();
        let doc = parse_yaml(&content);
        collect_yaml_doc_diagnostics(None, &doc, &mut diagnostics);
        if !diagnostics.is_empty() {
            return Err(diagnostics);
        }
        let root_pos = doc
            .root
            .as_ref()
            .map(|n| doc.lines.line_pos(n.range().start));
        let layers = vec![ConfigLayerSource {
            path: display_path.clone(),
            value: doc.value.clone(),
        }];
        let interpolated = interpolate_env(&doc.value, env, &[]);
        return Ok(ResolvedConfig {
            config_path: display_path,
            merged_before_env: doc.value,
            value: interpolated.value,
            layers,
            interpolation_issues: interpolated.issues,
            root_pos,
        });
    }

    let mut parse_diagnostics = overlay_io_errors;
    let base_items = parse_layer_for_check(Some(&display_path), &content, &mut parse_diagnostics);
    let mut parsed_overlays: Vec<(String, Vec<ConfigValue>)> =
        Vec::with_capacity(overlay_files.len());
    for (overlay_display, overlay_content) in &overlay_files {
        if let Some(items) = parse_layer_for_check(
            Some(overlay_display),
            overlay_content,
            &mut parse_diagnostics,
        ) {
            parsed_overlays.push((overlay_display.clone(), items));
        }
    }
    if !parse_diagnostics.is_empty() {
        return Err(parse_diagnostics);
    }

    let base_items = base_items.unwrap_or_default();
    let mut layers = Vec::with_capacity(1 + parsed_overlays.len());
    layers.push(ConfigLayerSource {
        path: display_path.clone(),
        value: ConfigValue::Array(base_items.clone()),
    });
    for (overlay_display, items) in &parsed_overlays {
        layers.push(ConfigLayerSource {
            path: overlay_display.clone(),
            value: ConfigValue::Array(items.clone()),
        });
    }

    let layer_slices: Vec<&[ConfigValue]> = parsed_overlays
        .iter()
        .map(|(_, items)| items.as_slice())
        .collect();
    let overlay_patches = overlay_layers_to_patches(&base_items, &layer_slices);
    let merged = apply_patches(&base_items, &overlay_patches);
    let merged_before_env = ConfigValue::Array(merged.data);
    let interpolated = interpolate_env(&merged_before_env, env, &[]);

    Ok(ResolvedConfig {
        config_path: display_path,
        merged_before_env,
        value: interpolated.value,
        layers,
        interpolation_issues: interpolated.issues,
        root_pos: None,
    })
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
    let resolved = match resolve_config_file_with_mode(path, mode, env) {
        Ok(res) => res,
        Err(diagnostics) => {
            return CheckReport {
                config_path: display_path,
                diagnostics,
                wasm_plugins: Vec::new(),
                wasm_plugin_ids: HashMap::new(),
                files_verified: false,
            };
        }
    };

    let mut report = validate_interpolated_config_value(
        &resolved.config_path,
        &resolved.value,
        resolved.interpolation_issues,
        resolved.root_pos,
        extra_plugins,
    );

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

    let verified_set: HashSet<&str> = verified_plugins.iter().map(String::as_str).collect();
    report
        .wasm_plugin_ids
        .retain(|path, _| verified_set.contains(path.as_str()));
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

pub(super) fn format_config_path(path: &[PathSegment]) -> String {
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
pub(super) fn looks_like_plugin_file_path(specifier: &str) -> bool {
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

pub(super) fn push_unique_plugin(path: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    if seen.insert(path.to_string()) {
        out.push(path.to_string());
    }
}

fn record_plugin_path(
    path: &str,
    plugin_id: Option<&str>,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    plugin_ids: Option<&mut HashMap<String, String>>,
) {
    push_unique_plugin(path, seen, out);
    if let (Some(id), Some(map)) = (plugin_id, plugin_ids) {
        map.entry(path.to_string())
            .or_insert_with(|| id.to_string());
    }
}

/// Extracts plugin module paths from a Cordis configuration tree.
///
/// Supports:
/// - `wasm_plugins` / `wasmPlugins` arrays (all entries are treated as strict plugin paths)
/// - `plugins` arrays or maps
/// - Top-level or `@cordisjs/group` spec entry lists (`- id: ...\n  name: ./plugin.wasm`)
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn collect_plugin_paths(
    value: &ConfigValue,
    strict_list: bool,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    collect_plugin_paths_with_ids(value, strict_list, seen, out, None);
}

fn collect_plugin_paths_with_ids(
    value: &ConfigValue,
    strict_list: bool,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
    mut plugin_ids: Option<&mut HashMap<String, String>>,
) {
    match value {
        ConfigValue::String(s) if strict_list => {
            push_unique_plugin(s, seen, out);
        }
        ConfigValue::RawValue(inner) => {
            collect_plugin_paths_with_ids(inner, strict_list, seen, out, plugin_ids);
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
                        collect_plugin_paths_with_ids(
                            item,
                            strict_list,
                            seen,
                            out,
                            plugin_ids.as_deref_mut(),
                        );
                    }
                    _ => {}
                }
            }
        }
        ConfigValue::Object(entries) => {
            // Check if this object is a `@cordisjs/group` spec entry.
            if value.spec_name() == Some(GROUP_NAME) {
                if let Some(cfg) = value.get("config") {
                    collect_plugin_paths_with_ids(cfg, false, seen, out, plugin_ids);
                }
                return;
            }

            let entry_id = value
                .get("id")
                .map(unwrap_raw_config_value)
                .and_then(ConfigValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            for (key, val) in entries {
                match key.as_str() {
                    "wasm_plugins" | "wasmPlugins" => {
                        collect_plugin_paths_with_ids(
                            val,
                            true,
                            seen,
                            out,
                            plugin_ids.as_deref_mut(),
                        );
                    }
                    "plugins" => match val {
                        ConfigValue::Array(_) | ConfigValue::RawValue(_) => {
                            collect_plugin_paths_with_ids(
                                val,
                                false,
                                seen,
                                out,
                                plugin_ids.as_deref_mut(),
                            );
                        }
                        ConfigValue::Object(plugin_map) => {
                            for (plugin_key, plugin_val) in plugin_map {
                                if looks_like_plugin_file_path(plugin_key) {
                                    let map_entry_id = unwrap_raw_config_value(plugin_val)
                                        .get("id")
                                        .map(unwrap_raw_config_value)
                                        .and_then(ConfigValue::as_str)
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty());
                                    record_plugin_path(
                                        plugin_key,
                                        map_entry_id,
                                        seen,
                                        out,
                                        plugin_ids.as_deref_mut(),
                                    );
                                }
                                collect_plugin_paths_with_ids(
                                    plugin_val,
                                    false,
                                    seen,
                                    out,
                                    plugin_ids.as_deref_mut(),
                                );
                            }
                        }
                        ConfigValue::String(s) if strict_list || looks_like_plugin_file_path(s) => {
                            record_plugin_path(s, entry_id, seen, out, plugin_ids.as_deref_mut());
                        }
                        _ => {}
                    },
                    "wasm" | "module" => {
                        if let Some(s) = val.as_str() {
                            record_plugin_path(s, entry_id, seen, out, plugin_ids.as_deref_mut());
                        }
                    }
                    "path" if strict_list => {
                        if let Some(s) = val.as_str() {
                            record_plugin_path(s, entry_id, seen, out, plugin_ids.as_deref_mut());
                        }
                    }
                    "builds" | "plugin_builds" | "pluginBuilds" => {
                        collect_plugin_paths_with_ids(
                            val,
                            false,
                            seen,
                            out,
                            plugin_ids.as_deref_mut(),
                        );
                    }
                    "output" => {
                        if value.get("source").is_some()
                            && let Some(s) = val.as_str()
                        {
                            record_plugin_path(s, entry_id, seen, out, plugin_ids.as_deref_mut());
                        }
                    }
                    "name" => {
                        if let Some(s) = val.as_str()
                            && (strict_list || looks_like_plugin_file_path(s))
                        {
                            record_plugin_path(s, entry_id, seen, out, plugin_ids.as_deref_mut());
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}
