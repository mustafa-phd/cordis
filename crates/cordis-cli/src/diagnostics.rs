//! Configuration validation (`check`), inspection (`config`), environment & integrity
//! diagnostics (`doctor`), runtime summary (`info`), dependency graphs, and JSON Schema export.

use std::fmt::Write as _;

use crate::env::{EnvError, is_sensitive_key};
pub use crate::include::lookup_config_key;
use crate::include::{
    DiffLeaf, collect_diff_leaves, format_yaml_errors, lookup_config_key_with_paths, parse_yaml,
};
use cordis_spec::{ConfigValue, GROUP_NAME};
use serde::Serialize;

use crate::cli::GraphFormat;
use crate::config::{extract_plugin_builds, validate_wasm_plugin_path};
use crate::env_loader::CliEnvResult;

pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
pub const REDACTED_VALUE: &str = "[REDACTED]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}
impl CheckStatus {
    const fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckDiagnostic {
    pub kind: &'static str,
    pub severity: CheckStatus,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub config_path: String,
    pub mode: String,
    pub diagnostics: Vec<CheckDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub config_path: String,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InfoReport {
    pub version: String,
    pub config_path: String,
    pub mode: String,
    pub log_level: String,
    pub wasm_policy: String,
    pub env_files_loaded: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DependencyGraphSnapshot {
    pub nodes: Vec<String>,
    pub edges: Vec<(String, String)>,
}

impl CheckReport {
    pub fn is_ok(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|d| d.severity == CheckStatus::Fail)
    }
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        self.checks
            .iter()
            .fold((0, 0, 0), |(p, w, f), c| match c.status {
                CheckStatus::Pass => (p + 1, w, f),
                CheckStatus::Warn => (p, w + 1, f),
                CheckStatus::Fail => (p, w, f + 1),
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigOutput {
    Text(String),
    Binary(Vec<u8>),
}
pub type GraphOutput = ConfigOutput;

fn fdiag(kind: &'static str, path: &str, msg: impl Into<String>) -> CheckDiagnostic {
    CheckDiagnostic {
        kind,
        severity: CheckStatus::Fail,
        path: Some(path.into()),
        message: msg.into(),
    }
}

fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.into(),
        status,
        message: msg.into(),
    }
}

pub fn redact_config_value(v: &ConfigValue, reveal: bool) -> ConfigValue {
    if reveal {
        return v.clone();
    }
    match v {
        ConfigValue::Object(es) => {
            let m = es.iter().map(|(k, val)| {
                let rv = if is_sensitive_key(k) {
                    ConfigValue::String(REDACTED_VALUE.into())
                } else {
                    redact_config_value(val, false)
                };
                (k.clone(), rv)
            });
            ConfigValue::object(m.collect::<Vec<_>>())
        }
        ConfigValue::Array(xs) => {
            ConfigValue::Array(xs.iter().map(|x| redact_config_value(x, false)).collect())
        }
        ConfigValue::RawValue(i) => ConfigValue::RawValue(Box::new(redact_config_value(i, false))),
        other => other.clone(),
    }
}

fn collect_plugins<'a>(
    v: &'a ConfigValue,
    out: &mut Vec<(Option<&'a str>, &'a str, &'a ConfigValue)>,
) {
    match v {
        ConfigValue::Array(xs) => xs.iter().for_each(|i| collect_plugins(i, out)),
        ConfigValue::Object(es) => {
            let get = |k: &str| es.iter().find(|(ek, _)| ek == k).map(|(_, v)| v);
            if let Some(n) = get("name").and_then(ConfigValue::as_str) {
                let cfg = get("config").unwrap_or(&ConfigValue::Null);
                if n == GROUP_NAME {
                    collect_plugins(cfg, out);
                } else {
                    out.push((get("id").and_then(ConfigValue::as_str), n, cfg));
                }
            }
            for k in ["plugins", "wasm_plugins", "wasmPlugins"] {
                if let Some(s) = get(k) {
                    collect_plugins(s, out);
                }
            }
        }
        ConfigValue::RawValue(i) => collect_plugins(i, out),
        _ => {}
    }
}

fn check_config_value(value: &ConfigValue, cfg_path: &str, diags: &mut Vec<CheckDiagnostic>) {
    if let Err(e) = extract_plugin_builds(value) {
        diags.push(fdiag("invalid_config", cfg_path, e.to_string()));
    }
    let mut entries = Vec::new();
    collect_plugins(value, &mut entries);
    for (_, name, cfg) in entries {
        if !name.starts_with("@cordisjs/") {
            if let Err(e) = validate_wasm_plugin_path(name) {
                diags.push(fdiag("plugin_policy", name, e.to_string()));
            }
        } else {
            #[cfg(not(target_arch = "wasm32"))]
            if let Err(e) = crate::builtin_registry::validate_builtin_service_config(name, cfg) {
                diags.push(fdiag("invalid_config", name, format!("{name}: {e}")));
            }
            #[cfg(target_arch = "wasm32")]
            let _ = cfg;
        }
    }
}

pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
    let doc = parse_yaml(content);
    let mut diags: Vec<_> = doc
        .errors
        .iter()
        .map(|e| fdiag("yaml_syntax", cfg_path, &e.message))
        .collect();
    check_config_value(&doc.value, cfg_path, &mut diags);
    CheckReport {
        config_path: cfg_path.into(),
        mode: mode.into(),
        diagnostics: diags,
    }
}

fn loaded_env_files(loaded: &crate::env::LoadedEnv) -> Vec<String> {
    let mut files = Vec::new();
    for src in loaded.sources.values() {
        if let crate::env::EnvValueSource::File { file: p, .. } = src
            && !files.contains(p)
        {
            files.push(p.clone());
        }
    }
    files
}

pub fn build_env_doctor_check(result: Result<&CliEnvResult, &EnvError>) -> DoctorCheck {
    use CheckStatus::*;
    let (st, msg) = match result {
        Err(e) => (Fail, format!("failed to load .env files: {e}")),
        Ok(r) if r.disabled => (
            Pass,
            format!("mode={}, .env loading disabled (--no-env)", r.mode),
        ),
        Ok(r) => {
            let (fs, w) = (loaded_env_files(&r.loaded), r.loaded.diagnostics.len());
            if fs.is_empty() {
                (Pass, format!("mode={}, no .env files found", r.mode))
            } else {
                let warn = if w > 0 {
                    format!(" with {w} parse warning(s)")
                } else {
                    String::new()
                };
                let s = if w > 0 { Warn } else { Pass };
                (
                    s,
                    format!(
                        "mode={}, loaded {} file(s) ({}){warn}",
                        r.mode,
                        fs.len(),
                        fs.join(", ")
                    ),
                )
            }
        }
    };
    dcheck("env", st, msg)
}

pub fn format_dependency_graph(
    s: &DependencyGraphSnapshot,
    fmt: GraphFormat,
) -> Result<GraphOutput, String> {
    match fmt {
        GraphFormat::Dot => {
            let esc = |x: &str| x.replace('"', "\\\"");
            let mut o = String::from("digraph cordis {\n");
            for n in &s.nodes {
                let _ = writeln!(o, "  \"{}\";", esc(n));
            }
            for (a, b) in &s.edges {
                let _ = writeln!(o, "  \"{}\" -> \"{}\";", esc(a), esc(b));
            }
            o.push_str("}\n");
            Ok(ConfigOutput::Text(o))
        }
        GraphFormat::Mermaid => {
            let fmt_node = |id: &str| {
                if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    id.to_owned()
                } else {
                    format!("\"{}\"", id.replace('\\', "\\\\").replace('"', "\\\""))
                }
            };
            let mut o = String::from("graph TD\n");
            for n in &s.nodes {
                if !s.edges.iter().any(|(a, b)| a == n || b == n) {
                    let _ = writeln!(o, "  {}", fmt_node(n));
                }
            }
            for (a, b) in &s.edges {
                let _ = writeln!(o, "  {} --> {}", fmt_node(a), fmt_node(b));
            }
            Ok(ConfigOutput::Text(o))
        }
        GraphFormat::Postcard => cordis_core::codec::encode_postcard(s)
            .map(ConfigOutput::Binary)
            .map_err(|e| e.to_string()),
    }
}

pub fn format_check_report(r: &CheckReport) -> String {
    if r.diagnostics.is_empty() {
        return format!("OK: {} (mode: {})", r.config_path, r.mode);
    }
    let mut o = format!("Check report for {} (mode: {})\n", r.config_path, r.mode);
    for d in &r.diagnostics {
        let p = d
            .path
            .as_deref()
            .map_or_else(String::new, |s| format!(" [{s}]"));
        let _ = writeln!(o, "  {}{p}: {}", d.severity.tag(), d.message);
    }
    o
}

pub fn format_doctor_report(r: &DoctorReport) -> String {
    let mut o = format!("Cordis Doctor ({})\n", r.config_path);
    for c in &r.checks {
        let _ = writeln!(o, "  [{}] {}: {}", c.status.tag(), c.name, c.message);
    }
    let (p, w, f) = r.counts();
    let _ = write!(o, "Summary: {p} passed, {w} warnings, {f} failed");
    o
}

pub fn format_info(r: &InfoReport) -> String {
    let e = if r.env_files_loaded.is_empty() {
        "(none)".into()
    } else {
        r.env_files_loaded.join(", ")
    };
    format!(
        "Cordis CLI  : v{}\nConfig      : {}\nMode        : {}\nLog Level   : {}\nWASM Policy : {}\nEnv Files   : {e}",
        r.version, r.config_path, r.mode, r.log_level, r.wasm_policy
    )
}

pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
    let schema = match service {
        None => serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "cordis.yml",
            "description": "Cordis application configuration schema",
            "type": "object",
            "properties": {
                "plugins": {
                    "type": "array",
                    "description": "Plugin and service declarations",
                    "items": { "$ref": "#/$defs/PluginSpec" }
                },
                "wasm_plugins": {
                    "type": "array",
                    "description": "WASM plugin declarations",
                    "items": { "$ref": "#/$defs/PluginSpec" }
                },
                "builds": {
                    "type": "array",
                    "description": "WASM plugin build targets",
                    "items": { "$ref": "#/$defs/PluginBuildConfig" }
                },
                "plugin_builds": {
                    "type": "array",
                    "description": "WASM plugin build targets",
                    "items": { "$ref": "#/$defs/PluginBuildConfig" }
                }
            },
            "$defs": {
                "PluginSpec": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                        "id": { "type": "string", "description": "Unique plugin instance identifier" },
                        "name": { "type": "string", "description": "Built-in @cordisjs/* service name or .wasm plugin path" },
                        "disabled": { "type": "boolean", "description": "Disable this plugin entry" },
                        "config": { "type": "object", "description": "Plugin or service configuration object" },
                        "inject": {
                            "oneOf": [
                                { "type": "string" },
                                { "type": "array", "items": { "type": "string" } },
                                { "type": "object" }
                            ],
                            "description": "Host services injected into the plugin"
                        },
                        "profile": { "type": "string", "enum": ["minimal", "standard", "polyglot"] },
                        "fs_root": { "type": "string", "description": "Confined filesystem root for WASM plugin" },
                        "limits": { "type": "object", "description": "WASM resource limit overrides" },
                        "wasi": { "type": "object", "description": "WASI capability policy" }
                    }
                },
                "PluginBuildConfig": {
                    "type": "object",
                    "required": ["source", "output"],
                    "properties": {
                        "id": { "type": "string" },
                        "source": { "type": "string", "description": "Plugin source directory" },
                        "toolchain": { "type": "string", "enum": ["auto", "rust", "c", "cpp", "go", "python"] },
                        "world": { "type": "string", "enum": ["plugin", "plugin-with-schema"] },
                        "sign_key": { "type": "string", "description": "ML-DSA-65 signing secret key path" },
                        "watch": { "oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }] },
                        "watch_ignore": { "oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }] },
                        "ignore_dirs": { "oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }] },
                        "watch_extensions": { "oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }] },
                        "build": { "oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }] },
                        "output": { "type": "string", "description": "Output .wasm artifact path" },
                        "artifact": { "type": "string", "description": "Intermediate built .wasm artifact path" }
                    }
                }
            }
        }),
        Some("@cordisjs/server" | "server") => serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "@cordisjs/server",
            "description": "Cordis HTTP server service configuration",
            "type": "object",
            "properties": {
                "host": { "type": "string", "default": "127.0.0.1", "description": "Bind host address" },
                "port": { "type": "integer", "minimum": 0, "maximum": 65535, "description": "Bind TCP port" },
                "max_port": { "type": "integer", "minimum": 0, "maximum": 65535, "description": "Upper port bound for fallback" },
                "public_url": { "type": "string", "description": "Externally visible base URL" },
                "body_limit": { "type": "integer", "minimum": 0, "description": "Maximum request body size in bytes" },
                "force_close_connections": { "type": "boolean", "description": "Force-close connections on shutdown" },
                "return_503_on_closing": { "type": "boolean", "description": "Return HTTP 503 while shutting down" },
                "close_timeout_ms": { "type": "integer", "minimum": 0 },
                "workers": { "type": "integer", "minimum": 1, "description": "HTTP worker thread count" },
                "compression": { "type": "object", "description": "Response compression settings" },
                "request_id_header": { "type": "string" },
                "max_payload": { "type": "integer", "minimum": 0 },
                "heartbeat_interval_ms": { "type": "integer", "minimum": 0 },
                "heartbeat_timeout_ms": { "type": "integer", "minimum": 0 },
                "keep_alive_ms": { "type": "integer", "minimum": 0 },
                "client_request_timeout_ms": { "type": "integer", "minimum": 0 },
                "request_timeout_ms": { "type": "integer", "minimum": 0 },
                "max_connections": { "type": "integer", "minimum": 0 },
                "max_header_bytes": { "type": "integer", "minimum": 0 },
                "security_headers": { "type": "object", "description": "HTTP security response header policy" },
                "health": { "type": "object", "description": "Liveness and readiness probe configuration" },
                "error_format": { "type": "string", "enum": ["json", "text", "html"] },
                "tls": { "type": "object", "description": "TLS certificate and key configuration" }
            }
        }),
        Some("@cordisjs/http" | "http") => serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "@cordisjs/http",
            "description": "Cordis HTTP client service configuration",
            "type": "object",
            "properties": {
                "base_url": { "type": "string", "description": "Default base URL for outbound requests" },
                "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Default request headers" },
                "timeout": { "type": "integer", "minimum": 0, "description": "Total request timeout in milliseconds" },
                "connect_timeout": { "type": "integer", "minimum": 0, "description": "TCP connect timeout in milliseconds" },
                "headers_timeout": { "type": "integer", "minimum": 0 },
                "body_timeout": { "type": "integer", "minimum": 0 },
                "redirect": { "type": "string", "enum": ["follow", "error", "manual"] },
                "max_redirects": { "type": "integer", "minimum": 0 },
                "max_body_bytes": { "type": "integer", "minimum": 0 },
                "max_sse_event_bytes": { "type": "integer", "minimum": 0 },
                "auto_decompress": { "type": "boolean" },
                "max_decompression_ratio": { "type": "integer", "minimum": 1 },
                "keep_alive": { "type": "boolean" },
                "proxy_agent": { "type": "string" },
                "no_proxy": { "type": "array", "items": { "type": "string" } },
                "retry": { "type": "object", "description": "Retry policy configuration" },
                "tls": { "type": "object", "description": "Outbound TLS configuration" },
                "block_private_ips": { "type": "boolean", "description": "SSRF protection blocking private IP ranges" },
                "allow_loopback": { "type": "boolean", "description": "Permit requests to loopback addresses" }
            }
        }),
        Some("@cordisjs/env" | "env") => serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "@cordisjs/env",
            "description": "Cordis environment service configuration",
            "type": "object",
            "properties": {
                "mode": { "type": "string", "description": "Environment mode name (e.g. development, production)" },
                "env_dir": { "type": "string", "description": "Directory containing .env files" },
                "env_file_path": { "type": "array", "items": { "type": "string" }, "description": "Explicit .env file paths" },
                "env_prefix": { "type": "array", "items": { "type": "string" }, "description": "Allowed environment variable prefixes" }
            }
        }),
        Some("@cordisjs/template" | "template") => serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "@cordisjs/template",
            "description": "Cordis template service configuration",
            "type": "object",
            "properties": {
                "max_fuel": { "type": "integer", "minimum": 1, "description": "Maximum VM execution fuel per render" },
                "max_depth": { "type": "integer", "minimum": 1, "description": "Maximum template nesting/call depth" },
                "max_loop_iterations": { "type": "integer", "minimum": 1, "description": "Maximum loop iterations per render" },
                "max_allocations": { "type": "integer", "minimum": 1, "description": "Maximum heap allocations per render" }
            }
        }),
        Some(s) => return Err(format!("unknown service `{s}` for schema export")),
    };
    let mut out = serde_json::to_string_pretty(&schema).map_err(|e| e.to_string())?;
    out.push('\n');
    Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use crate::cli::{
        CORDIS_VERSION, CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, InfoOptions,
    };
    use crate::config::EnvLoadOptions;
    use crate::env_loader::{load_cli_env_for_config_with_process_env, resolve_effective_mode};
    use crate::include::{
        ResolvedConfig, dump_yaml, env_origins_for_path, lookup_winning_file, resolve_config_sync,
        validate_mode_name,
    };
    use crate::integrity::load_trust_store_from_paths;
    use cordis_package_wasm::{
        WasmSignatureEnvelope, is_wasm_path, validate_wasm_component_header,
    };
    use cordis_spec::dump_json;
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};

    pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(r)
    }
    fn base_dir(p: &Path) -> &Path {
        p.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }
    fn resolve_rel(base: &Path, raw: &str) -> PathBuf {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base.join(p)
        }
    }
    fn config_wasm_paths_from_value(v: &ConfigValue) -> Vec<String> {
        let mut es = Vec::new();
        collect_plugins(v, &mut es);
        es.into_iter()
            .map(|(_, n, _)| n)
            .filter(|n| is_wasm_path(n))
            .map(String::from)
            .collect()
    }

    fn diff_resolved_configs(
        active: &ResolvedConfig,
        target: &ResolvedConfig,
        key: Option<&str>,
        reveal: bool,
        show_origins: bool,
    ) -> ConfigValue {
        let red_active = redact_config_value(&active.value, reveal);
        let red_target = redact_config_value(&target.value, reveal);

        let mut leaves_a = Vec::new();
        let mut leaves_b = Vec::new();
        match key {
            Some(k) => {
                if let Some((val, sem, mut pos)) = lookup_config_key_with_paths(&red_active, k) {
                    collect_diff_leaves(val, &sem, &mut pos, &mut leaves_a);
                }
                if let Some((val, sem, mut pos)) = lookup_config_key_with_paths(&red_target, k) {
                    collect_diff_leaves(val, &sem, &mut pos, &mut leaves_b);
                }
            }
            None => {
                collect_diff_leaves(&red_active, "", &mut Vec::new(), &mut leaves_a);
                collect_diff_leaves(&red_target, "", &mut Vec::new(), &mut leaves_b);
            }
        }

        let map_a: HashMap<&str, &DiffLeaf> = leaves_a
            .iter()
            .map(|leaf| (leaf.path.as_str(), leaf))
            .collect();
        let map_b: HashMap<&str, &DiffLeaf> = leaves_b
            .iter()
            .map(|leaf| (leaf.path.as_str(), leaf))
            .collect();

        let format_side = |resolved: &ResolvedConfig, leaf: &DiffLeaf| {
            if !show_origins {
                return leaf.value.clone();
            }
            let mut fields = vec![
                ("value".to_owned(), leaf.value.clone()),
                (
                    "origin".to_owned(),
                    ConfigValue::String(
                        lookup_winning_file(&resolved.file_origins, &leaf.positional_path)
                            .to_owned(),
                    ),
                ),
            ];
            if let Some(env_src) =
                env_origins_for_path(&resolved.env_origins, &leaf.positional_path)
            {
                fields.push((
                    "env_origin".to_owned(),
                    ConfigValue::String(env_src.to_owned()),
                ));
            }
            ConfigValue::object(fields)
        };

        let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
        for leaf_b in &leaves_b {
            match map_a.get(leaf_b.path.as_str()) {
                None => added.push((leaf_b.path.clone(), format_side(target, leaf_b))),
                Some(leaf_a) if leaf_a.value != leaf_b.value => {
                    let mut fields = vec![
                        ("from".to_owned(), leaf_a.value.clone()),
                        ("to".to_owned(), leaf_b.value.clone()),
                    ];
                    if show_origins {
                        fields.push((
                            "from_origin".to_owned(),
                            ConfigValue::String(
                                lookup_winning_file(&active.file_origins, &leaf_a.positional_path)
                                    .to_owned(),
                            ),
                        ));
                        fields.push((
                            "to_origin".to_owned(),
                            ConfigValue::String(
                                lookup_winning_file(&target.file_origins, &leaf_b.positional_path)
                                    .to_owned(),
                            ),
                        ));
                        if let Some(env_a) =
                            env_origins_for_path(&active.env_origins, &leaf_a.positional_path)
                        {
                            fields.push((
                                "from_env_origin".to_owned(),
                                ConfigValue::String(env_a.to_owned()),
                            ));
                        }
                        if let Some(env_b) =
                            env_origins_for_path(&target.env_origins, &leaf_b.positional_path)
                        {
                            fields.push((
                                "to_env_origin".to_owned(),
                                ConfigValue::String(env_b.to_owned()),
                            ));
                        }
                    }
                    changed.push((leaf_b.path.clone(), ConfigValue::object(fields)));
                }
                Some(_) => {}
            }
        }
        for leaf_a in &leaves_a {
            if !map_b.contains_key(leaf_a.path.as_str()) {
                removed.push((leaf_a.path.clone(), format_side(active, leaf_a)));
            }
        }
        ConfigValue::object(vec![
            (
                "from_mode".to_owned(),
                ConfigValue::String(active.mode.clone()),
            ),
            (
                "to_mode".to_owned(),
                ConfigValue::String(target.mode.clone()),
            ),
            ("added".to_owned(), ConfigValue::object(added)),
            ("removed".to_owned(), ConfigValue::object(removed)),
            ("changed".to_owned(), ConfigValue::object(changed)),
        ])
    }

    fn encode_config_output(val: &ConfigValue, fmt: ConfigFormat) -> Result<ConfigOutput, String> {
        match fmt {
            ConfigFormat::Yaml => dump_yaml(val)
                .map(ConfigOutput::Text)
                .map_err(|e| e.to_string()),
            ConfigFormat::Json => Ok(ConfigOutput::Text(dump_json(val))),
            ConfigFormat::Postcard => cordis_core::codec::encode_postcard(val)
                .map(ConfigOutput::Binary)
                .map_err(|e| e.to_string()),
        }
    }

    pub fn collect_info(o: &InfoOptions) -> InfoReport {
        let penv: BTreeMap<String, String> = std::env::vars().collect();
        let env_res = load_cli_env_for_config_with_process_env(&o.config_path, &o.env, &penv);
        let (mut mode, env_files_loaded) = match &env_res {
            Ok(r) => (r.mode.clone(), loaded_env_files(&r.loaded)),
            Err(_) => (resolve_effective_mode(&o.env, &penv), Vec::new()),
        };
        let resolved = env_res.as_ref().ok().and_then(|er| {
            resolve_config_sync(
                Path::new(&o.config_path),
                er,
                o.env.env_prefix.as_deref(),
                &o.config_overrides,
            )
            .ok()
        });
        if o.env.mode.is_none()
            && let Some(ref res) = resolved
            && let Some(m) = lookup_config_key(&res.value, "mode")
                .and_then(ConfigValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            mode = m.to_owned();
        }
        let log_level = o
            .log_level
            .clone()
            .or_else(|| {
                resolved.as_ref().and_then(|res| {
                    lookup_config_key(&res.value, "log_level")
                        .or_else(|| lookup_config_key(&res.value, "logLevel"))
                        .or_else(|| lookup_config_key(&res.value, "logger.level"))
                        .and_then(ConfigValue::as_str)
                        .map(str::to_owned)
                })
            })
            .unwrap_or_else(|| "info".into());
        InfoReport {
            version: CORDIS_VERSION.into(),
            config_path: o.config_path.clone(),
            mode,
            log_level,
            wasm_policy: WASM_POLICY_STATUS.into(),
            env_files_loaded,
        }
    }

    pub fn run_check(o: &CheckOptions) -> CheckReport {
        let env = std::env::vars().collect();
        run_check_with_env_and_overrides(
            Path::new(&o.path),
            &o.extra_plugins,
            &o.env,
            &env,
            &o.config_overrides,
        )
    }

    pub fn run_check_with_env(
        path: &Path,
        extra: &[String],
        env_opts: &EnvLoadOptions,
        penv: &BTreeMap<String, String>,
    ) -> CheckReport {
        run_check_with_env_and_overrides(path, extra, env_opts, penv, &[])
    }

    pub fn run_check_with_env_and_overrides(
        path: &Path,
        extra: &[String],
        env_opts: &EnvLoadOptions,
        penv: &BTreeMap<String, String>,
        cli_overrides: &[(String, String)],
    ) -> CheckReport {
        let ps = path.to_string_lossy().into_owned();
        let (mut mode, mut diags) = (resolve_effective_mode(env_opts, penv), Vec::new());
        let env_res = load_cli_env_for_config_with_process_env(&ps, env_opts, penv);
        match &env_res {
            Ok(r) => mode = r.mode.clone(),
            Err(e) => diags.push(fdiag("env_error", &ps, e.to_string())),
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            diags.push(fdiag(
                "missing_file",
                &ps,
                format!("config file not found: {ps}"),
            ));
            return CheckReport {
                config_path: ps,
                mode,
                diagnostics: diags,
            };
        };
        let mut wasm_paths = Vec::new();
        if let Ok(ref er) = env_res {
            match resolve_config_sync(path, er, env_opts.env_prefix.as_deref(), cli_overrides) {
                Ok(resolved) => {
                    check_config_value(&resolved.value, &ps, &mut diags);
                    wasm_paths = config_wasm_paths_from_value(&resolved.value);
                }
                Err(e) => diags.push(fdiag("config_error", &ps, e)),
            }
        } else {
            let doc = parse_yaml(&content);
            diags.extend(
                doc.errors
                    .iter()
                    .map(|e| fdiag("yaml_syntax", &ps, &e.message)),
            );
            check_config_value(&doc.value, &ps, &mut diags);
            wasm_paths = config_wasm_paths_from_value(&doc.value);
        }
        let base = base_dir(path);
        for n in wasm_paths {
            let wp = resolve_rel(base, &n);
            if !wp.is_file() {
                diags.push(fdiag(
                    "missing_file",
                    &n,
                    format!("WASM plugin not found: {}", wp.display()),
                ));
            }
        }
        for ep in extra {
            if let Err(e) = validate_wasm_plugin_path(ep) {
                diags.push(fdiag("plugin_policy", ep, e.to_string()));
            } else if !Path::new(ep).is_file() {
                diags.push(fdiag(
                    "missing_file",
                    ep,
                    format!("extra WASM plugin not found: {ep}"),
                ));
            }
        }
        CheckReport {
            config_path: ps,
            mode,
            diagnostics: diags,
        }
    }

    pub fn run_config(o: &ConfigOptions) -> Result<ConfigOutput, String> {
        run_config_with_process_env(o, &std::env::vars().collect())
    }

    pub fn run_config_with_process_env(
        o: &ConfigOptions,
        penv: &BTreeMap<String, String>,
    ) -> Result<ConfigOutput, String> {
        let env_res = load_cli_env_for_config_with_process_env(&o.path, &o.env, penv)
            .map_err(|e| format!("failed to load .env files: {e}"))?;
        let active = resolve_config_sync(
            Path::new(&o.path),
            &env_res,
            o.env.env_prefix.as_deref(),
            &o.config_overrides,
        )?;

        if let Some(ref target_mode_raw) = o.diff {
            let target_mode = validate_mode_name(target_mode_raw)
                .map_err(|e| e.to_string())?
                .to_owned();
            let mut target_env_opts = o.env.clone();
            target_env_opts.mode = Some(target_mode.clone());
            let target_env =
                load_cli_env_for_config_with_process_env(&o.path, &target_env_opts, penv).map_err(
                    |e| format!("failed to load .env files for mode `{target_mode}`: {e}"),
                )?;
            let target = resolve_config_sync(
                Path::new(&o.path),
                &target_env,
                target_env_opts.env_prefix.as_deref(),
                &o.config_overrides,
            )?;
            let diff_val =
                diff_resolved_configs(&active, &target, o.key.as_deref(), o.reveal, o.origins);
            return encode_config_output(&diff_val, o.format);
        }

        let red = redact_config_value(&active.value, o.reveal);
        if o.origins {
            let mut leaves = Vec::new();
            match o.key.as_deref() {
                Some(k) => {
                    let Some((val, sem, mut pos)) = lookup_config_key_with_paths(&red, k) else {
                        return Err(format!("config key `{k}` not found"));
                    };
                    collect_diff_leaves(val, &sem, &mut pos, &mut leaves);
                }
                None => collect_diff_leaves(&red, "", &mut Vec::new(), &mut leaves),
            }
            let entries: Vec<(String, ConfigValue)> = leaves
                .into_iter()
                .map(|leaf| {
                    let origin = env_origins_for_path(&active.env_origins, &leaf.positional_path)
                        .unwrap_or_else(|| {
                            lookup_winning_file(&active.file_origins, &leaf.positional_path)
                        })
                        .to_owned();
                    (
                        leaf.path,
                        ConfigValue::object(vec![
                            ("value".to_owned(), leaf.value),
                            ("origin".to_owned(), ConfigValue::String(origin)),
                        ]),
                    )
                })
                .collect();
            return encode_config_output(&ConfigValue::object(entries), o.format);
        }

        let sel = match o.key.as_deref() {
            Some(k) => lookup_config_key(&red, k)
                .ok_or_else(|| format!("config key `{k}` not found"))?
                .clone(),
            None => red,
        };
        encode_config_output(&sel, o.format)
    }

    pub fn run_doctor(o: &DoctorOptions) -> DoctorReport {
        let (p, env) = (Path::new(&o.path), std::env::vars().collect());
        run_doctor_with_env_and_overrides(
            p,
            &o.env,
            &env,
            &o.extra_plugins,
            &o.trust_keys,
            o.allow_unsigned_wasm,
            base_dir(p),
            &o.config_overrides,
        )
    }

    pub fn run_doctor_with_env(
        cfg_path: &Path,
        env_opts: &EnvLoadOptions,
        penv: &BTreeMap<String, String>,
        extra: &[String],
        keys: &[String],
        unsigned: bool,
        base: &Path,
    ) -> DoctorReport {
        run_doctor_with_env_and_overrides(
            cfg_path,
            env_opts,
            penv,
            extra,
            keys,
            unsigned,
            base,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_doctor_with_env_and_overrides(
        cfg_path: &Path,
        env_opts: &EnvLoadOptions,
        penv: &BTreeMap<String, String>,
        extra: &[String],
        keys: &[String],
        unsigned: bool,
        base: &Path,
        cli_overrides: &[(String, String)],
    ) -> DoctorReport {
        use CheckStatus::*;
        let cs = cfg_path.to_string_lossy().into_owned();
        let env_res = load_cli_env_for_config_with_process_env(&cs, env_opts, penv);
        let mut checks = vec![build_env_doctor_check(env_res.as_ref())];
        let mut wasm_paths = extra.to_vec();
        match &env_res {
            Ok(er) => match resolve_config_sync(
                cfg_path,
                er,
                env_opts.env_prefix.as_deref(),
                cli_overrides,
            ) {
                Ok(resolved) => {
                    checks.push(dcheck(
                        "config",
                        Pass,
                        format!("resolved {cs} (mode={})", resolved.mode),
                    ));
                    wasm_paths.extend(config_wasm_paths_from_value(&resolved.value));
                }
                Err(e) => checks.push(dcheck("config", Fail, e)),
            },
            Err(_) => match std::fs::read_to_string(cfg_path) {
                Ok(raw) => {
                    let doc = parse_yaml(&raw);
                    if !doc.errors.is_empty() {
                        checks.push(dcheck("config", Fail, format_yaml_errors(&cs, &doc.errors)));
                    } else {
                        checks.push(dcheck("config", Pass, format!("parsed {cs}")));
                        wasm_paths.extend(config_wasm_paths_from_value(&doc.value));
                    }
                }
                Err(e) => checks.push(dcheck(
                    "config",
                    Fail,
                    format!("config unreadable ({cs}): {e}"),
                )),
            },
        }
        let store = (!keys.is_empty())
            .then(|| load_trust_store_from_paths(keys, Some(base)))
            .and_then(|r| {
                r.map_err(|e| checks.push(dcheck("trust-store", Fail, e)))
                    .ok()
            });
        for raw in wasm_paths {
            let res: Result<&str, String> = (|| {
                validate_wasm_plugin_path(&raw).map_err(|e| e.to_string())?;
                let p = resolve_rel(base, &raw);
                let bytes =
                    std::fs::read(&p).map_err(|_| format!("missing file {}", p.display()))?;
                validate_wasm_component_header(Some(&p), &bytes)
                    .map_err(|e| format!("invalid WASM component header: {e}"))?;
                if let Some(ref st) = store {
                    let se =
                        |e: &dyn std::fmt::Display| format!("signature verification failed: {e}");
                    let sb = std::fs::read(WasmSignatureEnvelope::sidecar_path_for(&p))
                        .map_err(|e| se(&e))?;
                    let env = WasmSignatureEnvelope::from_postcard(&sb).map_err(|e| se(&e))?;
                    st.verify_envelope(&bytes, &env, None).map_err(|e| se(&e))?;
                    Ok("valid WASM component and signature")
                } else if unsigned {
                    Ok("valid WASM component header (unsigned allowed)")
                } else {
                    Ok("valid WASM component header")
                }
            })();
            let lbl = format!("plugin:{raw}");
            checks.push(match res {
                Ok(m) => dcheck(&lbl, Pass, m),
                Err(e) => dcheck(&lbl, Fail, e),
            });
        }
        DoctorReport {
            config_path: cs,
            checks,
        }
    }

    pub fn build_dependency_graph_for_config(
        path: &Path,
    ) -> Result<DependencyGraphSnapshot, String> {
        let raw =
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let doc = parse_yaml(&raw);
        let mut es = Vec::new();
        collect_plugins(&doc.value, &mut es);
        let (mut nodes, mut edges) = (vec!["root".to_string()], Vec::new());
        for (id, name, _) in es {
            let l = id.unwrap_or(name).to_string();
            if !nodes.contains(&l) {
                nodes.push(l.clone());
            }
            edges.push(("root".to_string(), l));
        }
        Ok(DependencyGraphSnapshot { nodes, edges })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::*;
