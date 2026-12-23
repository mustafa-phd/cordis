//! Configuration validation (`check`), inspection (`config`), environment & integrity
//! diagnostics (`doctor`), runtime summary (`info`), dependency graphs, and JSON Schema export.

use std::fmt::Write as _;

use cordis_env::{EnvError, is_sensitive_key};
use cordis_include::parse_yaml;
use cordis_spec::{ConfigValue, GROUP_NAME};
use serde::Serialize;

use crate::cli::GraphFormat;
use crate::config::{extract_plugin_builds, validate_wasm_plugin_path};
use crate::env_loader::CliEnvResult;

pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
pub const REDACTED_VALUE: &str = "[REDACTED]";

macro_rules! dblk { ($($t:tt)*) => { $($t)* }; }
dblk! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "lowercase")]
    pub enum CheckStatus { Pass, Warn, Fail }
    impl CheckStatus { const fn tag(self) -> &'static str { match self { Self::Pass => "PASS", Self::Warn => "WARN", Self::Fail => "FAIL" } } }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct CheckDiagnostic { pub kind: &'static str, pub severity: CheckStatus, pub path: Option<String>, pub message: String }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct CheckReport { pub config_path: String, pub mode: String, pub diagnostics: Vec<CheckDiagnostic> }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct DoctorCheck { pub name: String, pub status: CheckStatus, pub message: String }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct DoctorReport { pub config_path: String, pub checks: Vec<DoctorCheck> }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct InfoReport { pub version: String, pub config_path: String, pub mode: String, pub log_level: String, pub wasm_policy: String, pub env_files_loaded: Vec<String> }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)] pub struct DependencyGraphSnapshot { pub nodes: Vec<String>, pub edges: Vec<(String, String)> }
    impl CheckReport { pub fn is_ok(&self) -> bool { !self.diagnostics.iter().any(|d| d.severity == CheckStatus::Fail) } }
    impl DoctorReport {
        pub fn has_failures(&self) -> bool { self.checks.iter().any(|c| c.status == CheckStatus::Fail) }
        pub fn counts(&self) -> (usize, usize, usize) { self.checks.iter().fold((0, 0, 0), |(p, w, f), c| match c.status { CheckStatus::Pass => (p + 1, w, f), CheckStatus::Warn => (p, w + 1, f), CheckStatus::Fail => (p, w, f + 1) }) }
    }
    #[derive(Debug, Clone, PartialEq, Eq)] pub enum ConfigOutput { Text(String), Binary(Vec<u8>) }
    pub type GraphOutput = ConfigOutput;
    fn fdiag(kind: &'static str, path: &str, msg: impl Into<String>) -> CheckDiagnostic { CheckDiagnostic { kind, severity: CheckStatus::Fail, path: Some(path.into()), message: msg.into() } }
    fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck { DoctorCheck { name: name.into(), status, message: msg.into() } }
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

pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
    let mut cur = v;
    for seg in key_path.split('.').filter(|s| !s.is_empty()) {
        if let ConfigValue::RawValue(i) = cur {
            cur = i;
        }
        cur = match cur {
            ConfigValue::Object(es) => &es.iter().find(|(k, _)| k == seg)?.1,
            ConfigValue::Array(xs) => xs.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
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

pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
    let doc = parse_yaml(content);
    let mut diags: Vec<_> = doc
        .errors
        .iter()
        .map(|e| fdiag("yaml_syntax", cfg_path, &e.message))
        .collect();
    if let Err(e) = extract_plugin_builds(&doc.value) {
        diags.push(fdiag("invalid_config", cfg_path, e.to_string()));
    }
    let mut entries = Vec::new();
    collect_plugins(&doc.value, &mut entries);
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
    CheckReport {
        config_path: cfg_path.into(),
        mode: mode.into(),
        diagnostics: diags,
    }
}

fn loaded_env_files(loaded: &cordis_env::LoadedEnv) -> Vec<String> {
    let mut files = Vec::new();
    for src in loaded.sources.values() {
        if let cordis_env::EnvValueSource::File { file: p, .. } = src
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
            let mut o = String::from("graph TD\n");
            for (a, b) in &s.edges {
                let _ = writeln!(o, "  {a} --> {b}");
            }
            Ok(ConfigOutput::Text(o))
        }
        GraphFormat::Postcard => postcard::to_allocvec(s)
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
                        "toolchain": { "type": "string", "enum": ["auto", "rust", "c", "cpp", "go", "python", "js", "ts"] },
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
                "populate": { "type": "boolean", "default": false, "description": "Populate loaded variables into context" },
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
    use crate::config::{EnvLoadOptions, parse_cli_config_value};
    use crate::env_loader::{load_cli_env_for_config_with_process_env, resolve_effective_mode};
    use crate::integrity::load_trust_store_from_paths;
    use cordis_env::EnvValueSource;
    use cordis_include::{
        DEFAULT_ENV_SEPARATOR, apply_patches, bind_prefixed_env, dump_yaml, interpolate_env_with,
        overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths, validate_mode_name,
    };
    use cordis_package_wasm::{
        WasmSignatureEnvelope, is_wasm_path, validate_wasm_component_header,
    };
    use cordis_spec::{PathSegment, dump_json};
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
    fn config_wasm_paths(content: &str) -> Vec<String> {
        config_wasm_paths_from_value(&parse_yaml(content).value)
    }

    struct ResolvedConfig {
        value: ConfigValue,
        mode: String,
        origins: HashMap<String, String>,
    }

    fn format_yaml_errors(file: &str, errs: &[cordis_include::YamlError]) -> String {
        errs.iter()
            .map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn format_path_segments(segs: &[PathSegment]) -> String {
        let mut out = String::new();
        for seg in segs {
            if !out.is_empty() {
                out.push('.');
            }
            match seg {
                PathSegment::Key(k) => out.push_str(k),
                PathSegment::Index(i) => {
                    let _ = write!(out, "{i}");
                }
            }
        }
        out
    }

    fn record_leaf_origins(
        v: &ConfigValue,
        prefix: &str,
        source: &str,
        out: &mut HashMap<String, String>,
    ) {
        match v {
            ConfigValue::RawValue(i) => record_leaf_origins(i, prefix, source, out),
            ConfigValue::Object(es) => {
                if es.is_empty() && !prefix.is_empty() {
                    out.insert(prefix.to_owned(), source.to_owned());
                } else {
                    for (k, val) in es {
                        let next = if prefix.is_empty() {
                            k.clone()
                        } else {
                            format!("{prefix}.{k}")
                        };
                        record_leaf_origins(val, &next, source, out);
                    }
                }
            }
            ConfigValue::Array(xs) => {
                if xs.is_empty() && !prefix.is_empty() {
                    out.insert(prefix.to_owned(), source.to_owned());
                } else {
                    for (i, val) in xs.iter().enumerate() {
                        let next = if prefix.is_empty() {
                            i.to_string()
                        } else {
                            format!("{prefix}.{i}")
                        };
                        record_leaf_origins(val, &next, source, out);
                    }
                }
            }
            _ => {
                if !prefix.is_empty() {
                    out.insert(prefix.to_owned(), source.to_owned());
                }
            }
        }
    }

    fn merge_object_with_origins(
        base: &ConfigValue,
        overlay: &ConfigValue,
        prefix: &str,
        ov_src: &str,
        origins: &mut HashMap<String, String>,
    ) -> ConfigValue {
        let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
            record_leaf_origins(overlay, prefix, ov_src, origins);
            return overlay.clone();
        };
        let mut merged = b.clone();
        for (k, v) in o {
            let next_path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            let next_val = match merged.get(k) {
                Some(ex) => merge_object_with_origins(ex, v, &next_path, ov_src, origins),
                None => {
                    record_leaf_origins(v, &next_path, ov_src, origins);
                    v.clone()
                }
            };
            merged.insert(k.clone(), next_val);
        }
        ConfigValue::Object(merged)
    }

    fn flatten_leaves(v: &ConfigValue, prefix: &str, out: &mut BTreeMap<String, ConfigValue>) {
        match v {
            ConfigValue::RawValue(i) => flatten_leaves(i, prefix, out),
            ConfigValue::Object(es) => {
                if es.is_empty() && !prefix.is_empty() {
                    out.insert(
                        prefix.to_owned(),
                        ConfigValue::object(Vec::<(String, ConfigValue)>::new()),
                    );
                } else {
                    for (k, val) in es {
                        let next = if prefix.is_empty() {
                            k.clone()
                        } else {
                            format!("{prefix}.{k}")
                        };
                        flatten_leaves(val, &next, out);
                    }
                }
            }
            ConfigValue::Array(xs) => {
                if xs.is_empty() && !prefix.is_empty() {
                    out.insert(prefix.to_owned(), ConfigValue::Array(Vec::new()));
                } else {
                    for (i, val) in xs.iter().enumerate() {
                        let next = if prefix.is_empty() {
                            i.to_string()
                        } else {
                            format!("{prefix}.{i}")
                        };
                        flatten_leaves(val, &next, out);
                    }
                }
            }
            other => {
                if !prefix.is_empty() {
                    out.insert(prefix.to_owned(), other.clone());
                }
            }
        }
    }

    fn extract_env_var_refs(s: &str) -> Vec<String> {
        let mut refs = Vec::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i + 2 < b.len() {
            if b[i] == b'$' && b[i + 1] == b'{' {
                let start = i + 2;
                let mut end = start;
                while end < b.len() && !matches!(b[end], b'}' | b':' | b'-' | b'?') {
                    end += 1;
                }
                if end > start {
                    refs.push(s[start..end].to_owned());
                }
                i = end;
            } else {
                i += 1;
            }
        }
        refs
    }

    fn record_env_origins(
        v: &ConfigValue,
        prefix: &str,
        sources: &BTreeMap<String, EnvValueSource>,
        origins: &mut HashMap<String, String>,
    ) {
        match v {
            ConfigValue::RawValue(i) => record_env_origins(i, prefix, sources, origins),
            ConfigValue::Object(es) => {
                for (k, val) in es {
                    let next = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    record_env_origins(val, &next, sources, origins);
                }
            }
            ConfigValue::Array(xs) => {
                for (i, val) in xs.iter().enumerate() {
                    let next = if prefix.is_empty() {
                        i.to_string()
                    } else {
                        format!("{prefix}.{i}")
                    };
                    record_env_origins(val, &next, sources, origins);
                }
            }
            ConfigValue::String(s) if s.contains("${") => {
                let env_srcs: Vec<String> = extract_env_var_refs(s)
                    .into_iter()
                    .filter_map(|var| {
                        sources.get(&var).map(|src| match src {
                            EnvValueSource::File { file, line } => format!("{file}:{line}"),
                            EnvValueSource::ProcessEnv => "process.env".to_owned(),
                        })
                    })
                    .collect();
                if !env_srcs.is_empty() && !prefix.is_empty() {
                    origins.insert(prefix.to_owned(), env_srcs.join(", "));
                }
            }
            _ => {}
        }
    }

    const DECL_RESERVED_FIELDS: &[&str] = &[
        "id", "name", "config", "disabled", "inject", "isolate", "when", "manifest",
    ];

    fn find_decl_index_path(
        items: &[ConfigValue],
        target_id: &str,
        prefix: &str,
    ) -> Option<String> {
        for (idx, item) in items.iter().enumerate() {
            let cur = if prefix.is_empty() {
                idx.to_string()
            } else {
                format!("{prefix}.{idx}")
            };
            if item.spec_id() == Some(target_id) {
                return Some(cur);
            }
            if let Some(members) = item.group_members()
                && let Some(found) =
                    find_decl_index_path(members, target_id, &format!("{cur}.config"))
            {
                return Some(found);
            }
        }
        None
    }

    fn find_decl_index_path_ci(
        items: &[ConfigValue],
        target_id: &str,
        prefix: &str,
    ) -> Option<String> {
        if let Some(exact) = find_decl_index_path(items, target_id, prefix) {
            return Some(exact);
        }
        for (idx, item) in items.iter().enumerate() {
            let cur = if prefix.is_empty() {
                idx.to_string()
            } else {
                format!("{prefix}.{idx}")
            };
            if item
                .spec_id()
                .is_some_and(|id| id.eq_ignore_ascii_case(target_id))
            {
                return Some(cur);
            }
            if let Some(members) = item.group_members()
                && let Some(found) =
                    find_decl_index_path_ci(members, target_id, &format!("{cur}.config"))
            {
                return Some(found);
            }
        }
        None
    }

    fn format_prefixed_env_origin(
        var_name: &str,
        sources: &BTreeMap<String, EnvValueSource>,
    ) -> String {
        let src = match sources.get(var_name) {
            Some(EnvValueSource::File { file, line }) => format!("{file}:{line}"),
            Some(EnvValueSource::ProcessEnv) | None => "process.env".to_owned(),
        };
        format!("EnvPrefixed({var_name} via {src})")
    }

    fn apply_prefixed_env_to_items(
        items: &mut [ConfigValue],
        env_map: &HashMap<String, String>,
        prefix: &str,
        sources: &BTreeMap<String, EnvValueSource>,
        root_prefix: &str,
        origins: &mut HashMap<String, String>,
    ) {
        let bound = bind_prefixed_env(items, env_map, prefix, DEFAULT_ENV_SEPARATOR);
        for (canonical, var_name) in bound {
            let origin = format_prefixed_env_origin(&var_name, sources);
            if let Some((decl_id, rest)) = canonical.split_once('.')
                && let Some(idx_path) = find_decl_index_path(items, decl_id, root_prefix)
            {
                origins.insert(format!("{idx_path}.{rest}"), origin);
            } else {
                origins.insert(canonical, origin);
            }
        }
    }

    fn set_nested_with_origin(
        root: &mut ConfigValue,
        segments: &[&str],
        value: ConfigValue,
        base_prefix: &str,
        source: &str,
        origins: &mut HashMap<String, String>,
    ) {
        if segments.is_empty() {
            return;
        }
        let mut cur = root;
        let mut path = base_prefix.to_owned();
        for (idx, seg) in segments.iter().enumerate() {
            if let ConfigValue::RawValue(inner) = cur {
                cur = inner;
            }
            if idx + 1 == segments.len() {
                match cur {
                    ConfigValue::Object(obj) => {
                        let key = if obj.contains_key(seg) {
                            (*seg).to_owned()
                        } else {
                            obj.iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case(seg))
                                .map_or_else(|| (*seg).to_owned(), |(k, _)| k.clone())
                        };
                        if !path.is_empty() {
                            path.push('.');
                        }
                        path.push_str(&key);
                        record_leaf_origins(&value, &path, source, origins);
                        obj.insert(key, value);
                    }
                    ConfigValue::Array(xs) => {
                        if let Ok(i) = seg.parse::<usize>()
                            && i < xs.len()
                        {
                            if !path.is_empty() {
                                path.push('.');
                            }
                            let _ = write!(path, "{i}");
                            record_leaf_origins(&value, &path, source, origins);
                            xs[i] = value;
                        }
                    }
                    _ => {}
                }
                return;
            }
            match cur {
                ConfigValue::Object(obj) => {
                    let key = if obj.contains_key(seg) {
                        (*seg).to_owned()
                    } else {
                        obj.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(seg))
                            .map_or_else(|| (*seg).to_owned(), |(k, _)| k.clone())
                    };
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(&key);
                    if !obj.contains_key(&key) {
                        obj.insert(
                            key.clone(),
                            ConfigValue::Object(cordis_spec::ConfigObject::new()),
                        );
                    }
                    let Some(next) = obj.get_mut(&key) else {
                        return;
                    };
                    cur = next;
                }
                ConfigValue::Array(xs) => {
                    let Ok(i) = seg.parse::<usize>() else {
                        return;
                    };
                    let Some(next) = xs.get_mut(i) else {
                        return;
                    };
                    if !path.is_empty() {
                        path.push('.');
                    }
                    let _ = write!(path, "{i}");
                    cur = next;
                }
                _ => return,
            }
        }
    }

    fn resolve_index_path_mut<'a>(
        mut cur: &'a mut ConfigValue,
        idx_path: &str,
    ) -> Option<&'a mut ConfigValue> {
        for pseg in idx_path.split('.') {
            cur = match cur {
                ConfigValue::Array(xs) => xs.get_mut(pseg.parse::<usize>().ok()?)?,
                ConfigValue::Object(o) => o.get_mut(pseg)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    fn apply_cli_overrides_with_origins(
        value: &mut ConfigValue,
        overrides: &[(String, String)],
        origins: &mut HashMap<String, String>,
    ) {
        for (raw_key, raw_val) in overrides {
            let segs: Vec<&str> = raw_key
                .split('.')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if segs.is_empty() {
                continue;
            }
            let parsed = parse_cli_config_value(raw_val);
            match value {
                ConfigValue::Array(items) if segs.len() >= 2 => {
                    let idx_path = if let Ok(i) = segs[0].parse::<usize>()
                        && i < items.len()
                    {
                        Some(i.to_string())
                    } else {
                        find_decl_index_path_ci(items, segs[0], "")
                    };
                    let Some(idx_path) = idx_path else {
                        continue;
                    };
                    let Some(target) = resolve_index_path_mut(value, &idx_path) else {
                        continue;
                    };
                    let first = segs[1];
                    let is_reserved_or_existing = DECL_RESERVED_FIELDS
                        .iter()
                        .any(|f| f.eq_ignore_ascii_case(first))
                        || target
                            .as_object_ref()
                            .is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)));
                    if !is_reserved_or_existing {
                        let mut full = Vec::with_capacity(segs.len());
                        full.push("config");
                        full.extend_from_slice(&segs[1..]);
                        set_nested_with_origin(target, &full, parsed, &idx_path, "cli", origins);
                    } else {
                        set_nested_with_origin(
                            target,
                            &segs[1..],
                            parsed,
                            &idx_path,
                            "cli",
                            origins,
                        );
                    }
                }
                _ => {
                    set_nested_with_origin(value, &segs, parsed, "", "cli", origins);
                }
            }
        }
    }

    fn resolve_config_sync(
        cfg_path: &Path,
        env_res: &CliEnvResult,
        env_prefix: Option<&str>,
        cli_overrides: &[(String, String)],
    ) -> Result<ResolvedConfig, String> {
        let mode = validate_mode_name(&env_res.mode)
            .map_err(|e| e.to_string())?
            .to_owned();
        let cs = cfg_path.to_string_lossy().into_owned();
        let raw = std::fs::read_to_string(cfg_path).map_err(|e| format!("read {cs}: {e}"))?;
        let doc = parse_yaml(&raw);
        if !doc.errors.is_empty() {
            return Err(format_yaml_errors(&cs, &doc.errors));
        }

        let mut origins: HashMap<String, String> = HashMap::new();
        record_leaf_origins(&doc.value, "", "base", &mut origins);

        let ov_paths = resolve_overlay_paths(&cs, Some(&mode)).map_err(|e| e.to_string())?;
        let mut merged = doc.value;
        for ov_path in ov_paths.into_iter().flatten() {
            let p = Path::new(&ov_path);
            if !p.exists() {
                continue;
            }
            let ov_raw =
                std::fs::read_to_string(p).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
            match &merged {
                ConfigValue::Array(cur_items) => {
                    let layer = parse_overlay_yaml(&ov_path, &ov_raw)
                        .map_err(|errs| format_yaml_errors(&ov_path, &errs))?;
                    let mut before = BTreeMap::new();
                    flatten_leaves(&merged, "", &mut before);
                    let patches = overlay_layers_to_patches(cur_items, &[layer.as_slice()]);
                    let next_items = apply_patches(cur_items, &patches).data;
                    merged = ConfigValue::Array(next_items);
                    let mut after = BTreeMap::new();
                    flatten_leaves(&merged, "", &mut after);
                    for (k, v) in after {
                        if before.get(&k) != Some(&v) {
                            origins.insert(k, ov_path.clone());
                        }
                    }
                }
                ConfigValue::Object(_) => {
                    let ov_doc = parse_yaml(&ov_raw);
                    if !ov_doc.errors.is_empty() {
                        return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
                    }
                    merged = merge_object_with_origins(
                        &merged,
                        &ov_doc.value,
                        "",
                        &ov_path,
                        &mut origins,
                    );
                }
                _ => {
                    let ov_doc = parse_yaml(&ov_raw);
                    if !ov_doc.errors.is_empty() {
                        return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
                    }
                    record_leaf_origins(&ov_doc.value, "", &ov_path, &mut origins);
                    merged = ov_doc.value;
                }
            }
        }

        record_env_origins(&merged, "", &env_res.loaded.sources, &mut origins);
        let interp = interpolate_env_with(&merged, env_res.loaded.env.as_map(), &[]);
        if !interp.issues.is_empty() {
            let msg = interp
                .issues
                .iter()
                .map(|iss| {
                    let loc = iss.location.as_ref().map_or_else(
                        || format!("{cs}:1:1"),
                        |l| {
                            let fname = if l.filename.is_empty() {
                                cs.as_str()
                            } else {
                                l.filename.as_str()
                            };
                            format!("{fname}:{}:{}", l.line, l.column)
                        },
                    );
                    let kp = format_path_segments(&iss.path);
                    if kp.is_empty() {
                        format!("{loc}: {}", iss.message)
                    } else {
                        format!("{loc} ({kp}): {}", iss.message)
                    }
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(msg);
        }

        let mut resolved_value = interp.value;
        if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty()) {
            let env_hash: HashMap<String, String> = env_res
                .loaded
                .env
                .as_map()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            match &mut resolved_value {
                ConfigValue::Array(items) => {
                    apply_prefixed_env_to_items(
                        items,
                        &env_hash,
                        prefix,
                        &env_res.loaded.sources,
                        "",
                        &mut origins,
                    );
                }
                ConfigValue::Object(obj) => {
                    if let Some(ConfigValue::Array(items)) = obj.get_mut("plugins") {
                        apply_prefixed_env_to_items(
                            items,
                            &env_hash,
                            prefix,
                            &env_res.loaded.sources,
                            "plugins",
                            &mut origins,
                        );
                    }
                }
                _ => {}
            }
        }
        if !cli_overrides.is_empty() {
            apply_cli_overrides_with_origins(&mut resolved_value, cli_overrides, &mut origins);
        }

        Ok(ResolvedConfig {
            value: resolved_value,
            mode,
            origins,
        })
    }

    fn encode_config_output(val: &ConfigValue, fmt: ConfigFormat) -> Result<ConfigOutput, String> {
        match fmt {
            ConfigFormat::Yaml => Ok(ConfigOutput::Text(dump_yaml(val))),
            ConfigFormat::Json => Ok(ConfigOutput::Text(dump_json(val))),
            ConfigFormat::Postcard => postcard::to_allocvec(val)
                .map(ConfigOutput::Binary)
                .map_err(|e| e.to_string()),
        }
    }

    pub fn collect_info(o: &InfoOptions) -> InfoReport {
        let penv: BTreeMap<String, String> = std::env::vars().collect();
        let (mode, env_files_loaded) =
            match load_cli_env_for_config_with_process_env(&o.config_path, &o.env, &penv) {
                Ok(r) => (r.mode, loaded_env_files(&r.loaded)),
                Err(_) => (resolve_effective_mode(&o.env, &penv), Vec::new()),
            };
        InfoReport {
            version: CORDIS_VERSION.into(),
            config_path: o.config_path.clone(),
            mode,
            log_level: o.log_level.as_deref().unwrap_or("info").into(),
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
        let effective_content = if !cli_overrides.is_empty()
            && let Ok(ref er) = env_res
            && let Ok(resolved) =
                resolve_config_sync(path, er, env_opts.env_prefix.as_deref(), cli_overrides)
        {
            dump_yaml(&resolved.value)
        } else {
            content
        };
        diags.append(&mut check_yaml_content(&effective_content, &ps, &mode).diagnostics);
        let base = base_dir(path);
        for n in config_wasm_paths(&effective_content) {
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

            let red_active = redact_config_value(&active.value, o.reveal);
            let red_target = redact_config_value(&target.value, o.reveal);
            let (sel_active, sel_target) = match o.key.as_deref() {
                Some(k) => (
                    lookup_config_key(&red_active, k)
                        .cloned()
                        .unwrap_or(ConfigValue::Null),
                    lookup_config_key(&red_target, k)
                        .cloned()
                        .unwrap_or(ConfigValue::Null),
                ),
                None => (red_active, red_target),
            };
            let (mut flat_a, mut flat_b) = (BTreeMap::new(), BTreeMap::new());
            let pfx = o.key.as_deref().unwrap_or("");
            flatten_leaves(&sel_active, pfx, &mut flat_a);
            flatten_leaves(&sel_target, pfx, &mut flat_b);
            let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
            for (k, vb) in &flat_b {
                match flat_a.get(k) {
                    None => added.push((k.clone(), vb.clone())),
                    Some(va) if va != vb => changed.push((
                        k.clone(),
                        ConfigValue::object(vec![
                            ("from".to_owned(), va.clone()),
                            ("to".to_owned(), vb.clone()),
                        ]),
                    )),
                    Some(_) => {}
                }
            }
            for (k, va) in &flat_a {
                if !flat_b.contains_key(k) {
                    removed.push((k.clone(), va.clone()));
                }
            }
            let diff_val = ConfigValue::object(vec![
                ("from_mode".to_owned(), ConfigValue::String(active.mode)),
                ("to_mode".to_owned(), ConfigValue::String(target.mode)),
                ("added".to_owned(), ConfigValue::object(added)),
                ("removed".to_owned(), ConfigValue::object(removed)),
                ("changed".to_owned(), ConfigValue::object(changed)),
            ]);
            return encode_config_output(&diff_val, o.format);
        }

        let red = redact_config_value(&active.value, o.reveal);
        if o.origins {
            let mut flat = BTreeMap::new();
            flatten_leaves(&red, "", &mut flat);
            let entries: Vec<(String, ConfigValue)> = if let Some(ref k) = o.key {
                let pfx = format!("{k}.");
                let matched: Vec<_> = flat
                    .into_iter()
                    .filter(|(path, _)| path == k || path.starts_with(&pfx))
                    .map(|(path, val)| {
                        let origin = active
                            .origins
                            .get(&path)
                            .cloned()
                            .unwrap_or_else(|| "base".to_owned());
                        (
                            path,
                            ConfigValue::object(vec![
                                ("value".to_owned(), val),
                                ("origin".to_owned(), ConfigValue::String(origin)),
                            ]),
                        )
                    })
                    .collect();
                if matched.is_empty() {
                    return Err(format!("config key `{k}` not found"));
                }
                matched
            } else {
                flat.into_iter()
                    .map(|(path, val)| {
                        let origin = active
                            .origins
                            .get(&path)
                            .cloned()
                            .unwrap_or_else(|| "base".to_owned());
                        (
                            path,
                            ConfigValue::object(vec![
                                ("value".to_owned(), val),
                                ("origin".to_owned(), ConfigValue::String(origin)),
                            ]),
                        )
                    })
                    .collect()
            };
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
