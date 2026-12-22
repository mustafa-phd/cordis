//! Configuration validation (`check`), inspection (`config`), environment & integrity
//! diagnostics (`doctor`), runtime summary (`info`), dependency graphs, and JSON Schema export.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use cordis_env::{EnvError, is_sensitive_key};
use cordis_include::{dump_yaml, parse_yaml};
use cordis_package_wasm::is_wasm_path;
use cordis_spec::{ConfigValue, GROUP_NAME, dump_json};
use serde::Serialize;

use crate::cli::{
    CheckOptions, ConfigFormat, ConfigOptions, DoctorOptions, GraphFormat, InfoOptions,
};
use crate::config::{EnvLoadOptions, extract_plugin_builds, validate_wasm_plugin_path};
use crate::env_loader::{CliEnvResult, resolve_effective_mode};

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
    let (title, desc) = match service {
        None => ("cordis.yml", "Cordis application configuration schema"),
        Some("@cordisjs/server" | "server") => (
            "@cordisjs/server",
            "Cordis HTTP server service configuration",
        ),
        Some("@cordisjs/http" | "http") => {
            ("@cordisjs/http", "Cordis HTTP client service configuration")
        }
        Some("@cordisjs/env" | "env") => {
            ("@cordisjs/env", "Cordis environment service configuration")
        }
        Some("@cordisjs/template" | "template") => (
            "@cordisjs/template",
            "Cordis template service configuration",
        ),
        Some(s) => return Err(format!("unknown service `{s}` for schema export")),
    };
    Ok(format!(
        "{{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"{title}\",\n  \"description\": \"{desc}\",\n  \"type\": \"object\"\n}}\n"
    ))
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use crate::cli::CORDIS_VERSION;
    use crate::env_loader::load_cli_env_for_config_with_process_env;
    use crate::integrity::load_trust_store_from_paths;
    use cordis_package_wasm::{WasmSignatureEnvelope, validate_wasm_component_header};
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
    fn config_wasm_paths(content: &str) -> Vec<String> {
        let doc = parse_yaml(content);
        let mut es = Vec::new();
        collect_plugins(&doc.value, &mut es);
        es.into_iter()
            .map(|(_, n, _)| n)
            .filter(|n| is_wasm_path(n))
            .map(String::from)
            .collect()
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
        run_check_with_env(Path::new(&o.path), &o.extra_plugins, &o.env, &env)
    }

    pub fn run_check_with_env(
        path: &Path,
        extra: &[String],
        env_opts: &EnvLoadOptions,
        penv: &BTreeMap<String, String>,
    ) -> CheckReport {
        let ps = path.to_string_lossy().into_owned();
        let (mut mode, mut diags) = (resolve_effective_mode(env_opts, penv), Vec::new());
        match load_cli_env_for_config_with_process_env(&ps, env_opts, penv) {
            Ok(r) => mode = r.mode,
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
        diags.append(&mut check_yaml_content(&content, &ps, &mode).diagnostics);
        let base = base_dir(path);
        for n in config_wasm_paths(&content) {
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
        load_cli_env_for_config_with_process_env(&o.path, &o.env, penv)
            .map_err(|e| format!("failed to load .env files: {e}"))?;
        let raw = std::fs::read_to_string(&o.path).map_err(|e| format!("read {}: {e}", o.path))?;
        let red = redact_config_value(&parse_yaml(&raw).value, o.reveal);
        let sel = match o.key.as_deref() {
            Some(k) => lookup_config_key(&red, k)
                .ok_or_else(|| format!("config key `{k}` not found"))?
                .clone(),
            None => red,
        };
        match o.format {
            ConfigFormat::Yaml => Ok(ConfigOutput::Text(dump_yaml(&sel))),
            ConfigFormat::Json => Ok(ConfigOutput::Text(dump_json(&sel))),
            ConfigFormat::Postcard => postcard::to_allocvec(&sel)
                .map(ConfigOutput::Binary)
                .map_err(|e| e.to_string()),
        }
    }

    pub fn run_doctor(o: &DoctorOptions) -> DoctorReport {
        let (p, env) = (Path::new(&o.path), std::env::vars().collect());
        run_doctor_with_env(
            p,
            &o.env,
            &env,
            &o.extra_plugins,
            &o.trust_keys,
            o.allow_unsigned_wasm,
            base_dir(p),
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
        use CheckStatus::*;
        let cs = cfg_path.to_string_lossy().into_owned();
        let env_res = load_cli_env_for_config_with_process_env(&cs, env_opts, penv);
        let mut checks = vec![build_env_doctor_check(env_res.as_ref())];
        let mut wasm_paths = extra.to_vec();
        match std::fs::read_to_string(cfg_path) {
            Ok(raw) => {
                checks.push(dcheck("config", Pass, format!("parsed {cs}")));
                wasm_paths.extend(config_wasm_paths(&raw));
            }
            Err(e) => checks.push(dcheck(
                "config",
                Fail,
                format!("config unreadable ({cs}): {e}"),
            )),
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
