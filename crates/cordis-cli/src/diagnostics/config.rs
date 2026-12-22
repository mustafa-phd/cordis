use std::collections::{BTreeMap, HashMap};

use cordis_env::EnvValueSource;
use cordis_include::dump_yaml;
use cordis_spec::{ConfigValue, PathSegment, encode_wire};
use serde::{Deserialize, Serialize};

use super::check::{ConfigLayerSource, ResolvedConfig, format_config_path};
use crate::cli::{ConfigFormat, ConfigOptions};

// ---------------------------------------------------------------------------
// `cordis config`
// ---------------------------------------------------------------------------

/// Placeholder string substituted for sensitive values unless `--show-secrets` is set.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Rendered configuration output produced by `cordis config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigOutput {
    /// UTF-8 text output (`yaml` or `json`).
    Text(String),
    /// Binary `postcard` output encoded via `cordis_spec::encode_wire`.
    Binary(Vec<u8>),
}

/// Environment variable provenance attached to an interpolated configuration value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEnvOrigin {
    pub var: String,
    pub source: String,
}

/// Single resolved configuration entry with its winning layer and environment provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigOriginEntry {
    pub path: String,
    pub value: ConfigValue,
    pub origin: String,
    pub env_sources: Vec<ConfigEnvOrigin>,
}

/// Structured report emitted by `cordis config --show-origin` (for JSON and postcard output).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigOriginReport {
    pub config_path: String,
    pub mode: String,
    pub layers: Vec<String>,
    pub entries: Vec<ConfigOriginEntry>,
}

/// Classification of a single configuration difference between two modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigDiffKind {
    /// Key path is present only in the target (`--diff`) mode.
    Added,
    /// Key path is present only in the base mode.
    Removed,
    /// Key path is present in both modes with different resolved values.
    Changed,
}

impl ConfigDiffKind {
    /// Returns the canonical lowercase label for this diff kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
        }
    }
}

/// Winning overlay file layer and environment provenance for one side of a diff entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffOrigin {
    pub origin: String,
    pub env_sources: Vec<ConfigEnvOrigin>,
}

/// Single flattened leaf difference between a base mode and a target (`--diff`) mode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigDiffEntry {
    pub path: String,
    pub kind: ConfigDiffKind,
    pub base_value: Option<ConfigValue>,
    pub target_value: Option<ConfigValue>,
    pub base_origin: Option<ConfigDiffOrigin>,
    pub target_origin: Option<ConfigDiffOrigin>,
}

/// Structured diff report emitted by `cordis config --diff <mode>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigDiffReport {
    pub config_path: String,
    pub base_mode: String,
    pub target_mode: String,
    pub base_layers: Vec<String>,
    pub target_layers: Vec<String>,
    pub entries: Vec<ConfigDiffEntry>,
}

/// Extracts all referenced environment variable names from a pre-interpolation template string
/// (`${VAR}`, `${VAR:-default}`, `${VAR:?message}`) in a single O(N) byte scan with zero regex.
///
/// Escaped literals (`$${...}`) are skipped.
pub fn extract_referenced_env_vars(template: &str) -> Vec<&str> {
    let bytes = template.as_bytes();
    let mut vars = Vec::new();
    let mut i = 0;

    while i + 2 < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        // Skip escaped literal `$${...}`.
        if bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
            i += 3;
            continue;
        }
        if bytes[i + 1] == b'{' {
            let name_start = i + 2;
            let mut j = name_start;
            while j < bytes.len() && !matches!(bytes[j], b'}' | b':' | b'-' | b'?') {
                j += 1;
            }
            if j > name_start && j < bytes.len() {
                let candidate = &template[name_start..j];
                if !candidate.is_empty() && !vars.contains(&candidate) {
                    vars.push(candidate);
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }

    vars
}

/// Redacts sensitive values in `value` as `[REDACTED]` in a single O(N) pass.
///
/// When `show_secrets` is `false`, a value is redacted if either:
/// - Its enclosing object key matches [`cordis_env::is_sensitive_key`], or
/// - It is a string whose pre-interpolation template (`before_env`) referenced any
///   environment variable matching [`cordis_env::is_sensitive_key`].
pub fn redact_config_value(
    value: &ConfigValue,
    before_env: Option<&ConfigValue>,
    show_secrets: bool,
) -> ConfigValue {
    if show_secrets {
        return value.clone();
    }
    redact_node(value, before_env)
}

fn redact_node(value: &ConfigValue, before_env: Option<&ConfigValue>) -> ConfigValue {
    match value {
        ConfigValue::String(_) => {
            if let Some(ConfigValue::String(tpl)) = before_env
                && extract_referenced_env_vars(tpl)
                    .into_iter()
                    .any(cordis_env::is_sensitive_key)
            {
                return ConfigValue::String(REDACTED_VALUE.to_string());
            }
            value.clone()
        }
        ConfigValue::Array(items) => {
            let before_items = before_env.and_then(|v| match v {
                ConfigValue::Array(arr) => Some(arr.as_slice()),
                ConfigValue::RawValue(inner) => match inner.as_ref() {
                    ConfigValue::Array(arr) => Some(arr.as_slice()),
                    _ => None,
                },
                _ => None,
            });
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let before_item = before_items.and_then(|arr| arr.get(idx));
                out.push(redact_node(item, before_item));
            }
            ConfigValue::Array(out)
        }
        ConfigValue::Object(entries) => {
            let before_obj = before_env.and_then(|v| match v {
                ConfigValue::Object(obj) => Some(obj),
                ConfigValue::RawValue(inner) => match inner.as_ref() {
                    ConfigValue::Object(obj) => Some(obj),
                    _ => None,
                },
                _ => None,
            });
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries.iter() {
                if cordis_env::is_sensitive_key(k) {
                    out.push((k.clone(), ConfigValue::String(REDACTED_VALUE.to_string())));
                } else {
                    let before_val = before_obj.and_then(|obj| obj.get(k));
                    out.push((k.clone(), redact_node(v, before_val)));
                }
            }
            ConfigValue::object(out)
        }
        ConfigValue::RawValue(inner) => {
            // RawValue strings are never env-interpolated, but nested sensitive object keys are still redacted.
            ConfigValue::RawValue(Box::new(redact_node(inner, None)))
        }
        ConfigValue::Null
        | ConfigValue::Bool(_)
        | ConfigValue::Int(_)
        | ConfigValue::Float(_)
        | ConfigValue::JsExpr(_)
        | ConfigValue::Opaque(_) => value.clone(),
    }
}

/// Looks up a dot-separated key path (e.g. `server.port`, `server.config.port`, or `0.config.port`)
/// inside `root` in O(depth) time with zero regular expressions.
///
/// Returns the matched value along with its canonical [`PathSegment`] path from the root.
pub fn lookup_config_key<'a>(
    root: &'a ConfigValue,
    key_path: &str,
) -> Result<(&'a ConfigValue, Vec<PathSegment>), String> {
    let trimmed = key_path.trim();
    if trimmed.is_empty() {
        return Err("key path cannot be empty".to_string());
    }

    let mut current = root;
    let mut canonical_path = Vec::new();

    for segment in trimmed.split('.') {
        if segment.is_empty() {
            return Err(format!("invalid key path \"{key_path}\": empty segment"));
        }

        while let ConfigValue::RawValue(inner) = current {
            current = inner.as_ref();
        }

        match current {
            ConfigValue::Object(obj) => {
                if let Some(next) = obj.get(segment) {
                    canonical_path.push(PathSegment::Key(segment.to_string()));
                    current = next;
                } else if let Some(ConfigValue::Object(cfg)) = obj.get("config")
                    && let Some(next) = cfg.get(segment)
                {
                    canonical_path.push(PathSegment::Key("config".to_string()));
                    canonical_path.push(PathSegment::Key(segment.to_string()));
                    current = next;
                } else {
                    return Err(format!(
                        "key path \"{key_path}\" not found (missing key \"{segment}\")"
                    ));
                }
            }
            ConfigValue::Array(items) => {
                if let Ok(idx) = segment.parse::<usize>() {
                    if let Some(next) = items.get(idx) {
                        canonical_path.push(PathSegment::Index(idx));
                        current = next;
                        continue;
                    }
                    return Err(format!(
                        "key path \"{key_path}\" not found (array index {idx} out of bounds)"
                    ));
                }

                // Match Cordis spec entry by `id` first, then by `name`.
                let found = items
                    .iter()
                    .enumerate()
                    .find(|(_, item)| item.spec_id() == Some(segment))
                    .or_else(|| {
                        items
                            .iter()
                            .enumerate()
                            .find(|(_, item)| item.spec_name() == Some(segment))
                    });

                if let Some((idx, next)) = found {
                    canonical_path.push(PathSegment::Index(idx));
                    current = next;
                } else {
                    return Err(format!(
                        "key path \"{key_path}\" not found (no array entry matching \"{segment}\")"
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "key path \"{key_path}\" not found (cannot traverse into {} at \"{segment}\")",
                    current.kind()
                ));
            }
        }
    }

    Ok((current, canonical_path))
}

fn get_by_canonical_path<'a>(
    root: &'a ConfigValue,
    path: &[PathSegment],
) -> Option<&'a ConfigValue> {
    let mut current = root;
    for seg in path {
        while let ConfigValue::RawValue(inner) = current {
            current = inner.as_ref();
        }
        match (current, seg) {
            (ConfigValue::Object(obj), PathSegment::Key(k)) => {
                current = obj.get(k)?;
            }
            (ConfigValue::Array(items), PathSegment::Index(i)) => {
                current = items.get(*i)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn record_layer_origins(
    value: &ConfigValue,
    path: &mut Vec<PathSegment>,
    layer_path: &str,
    origins: &mut HashMap<Vec<PathSegment>, String>,
) {
    origins.insert(path.clone(), layer_path.to_string());
    match value {
        ConfigValue::RawValue(inner) => {
            record_layer_origins(inner, path, layer_path, origins);
        }
        ConfigValue::Object(entries) => {
            for (k, v) in entries.iter() {
                path.push(PathSegment::Key(k.clone()));
                record_layer_origins(v, path, layer_path, origins);
                path.pop();
            }
        }
        ConfigValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                path.push(PathSegment::Index(idx));
                record_layer_origins(item, path, layer_path, origins);
                path.pop();
            }
        }
        _ => {}
    }
}

fn build_file_origin_map(
    merged_root: &ConfigValue,
    layers: &[ConfigLayerSource],
) -> HashMap<Vec<PathSegment>, String> {
    let mut origins = HashMap::new();

    // Build an O(1) index from spec `id` -> merged array index when root is an array.
    let mut merged_id_index: HashMap<&str, usize> = HashMap::new();
    if let ConfigValue::Array(merged_items) = merged_root {
        for (idx, item) in merged_items.iter().enumerate() {
            if let Some(id) = item.spec_id() {
                merged_id_index.insert(id, idx);
            }
        }
    }

    for layer in layers {
        match (&merged_root, &layer.value) {
            (ConfigValue::Array(_), ConfigValue::Array(layer_items)) => {
                origins.insert(Vec::new(), layer.path.clone());
                for (pos, item) in layer_items.iter().enumerate() {
                    let target_idx = item
                        .spec_id()
                        .and_then(|id| merged_id_index.get(id).copied())
                        .unwrap_or(pos);
                    let mut path = vec![PathSegment::Index(target_idx)];
                    record_layer_origins(item, &mut path, &layer.path, &mut origins);
                }
            }
            _ => {
                let mut path = Vec::new();
                record_layer_origins(&layer.value, &mut path, &layer.path, &mut origins);
            }
        }
    }

    origins
}

fn lookup_winning_file<'a>(
    origins: &'a HashMap<Vec<PathSegment>, String>,
    path: &[PathSegment],
    fallback: &'a str,
) -> &'a str {
    for len in (0..=path.len()).rev() {
        if let Some(file) = origins.get(&path[..len]) {
            return file.as_str();
        }
    }
    fallback
}

fn env_origins_for_path(
    merged_before_env: &ConfigValue,
    path: &[PathSegment],
    env_sources: &BTreeMap<String, EnvValueSource>,
) -> Vec<ConfigEnvOrigin> {
    let Some(ConfigValue::String(tpl)) = get_by_canonical_path(merged_before_env, path) else {
        return Vec::new();
    };
    let vars = extract_referenced_env_vars(tpl);
    let mut out = Vec::with_capacity(vars.len());
    for var in vars {
        let source = env_sources
            .get(var)
            .map(ToString::to_string)
            .unwrap_or_else(|| "default".to_string());
        out.push(ConfigEnvOrigin {
            var: var.to_string(),
            source,
        });
    }
    out
}

fn collect_origin_entries(
    value: &ConfigValue,
    path: &mut Vec<PathSegment>,
    merged_before_env: &ConfigValue,
    file_origins: &HashMap<Vec<PathSegment>, String>,
    env_sources: &BTreeMap<String, EnvValueSource>,
    fallback_file: &str,
    out: &mut Vec<ConfigOriginEntry>,
) {
    match value {
        ConfigValue::RawValue(inner) => {
            collect_origin_entries(
                inner,
                path,
                merged_before_env,
                file_origins,
                env_sources,
                fallback_file,
                out,
            );
        }
        ConfigValue::Object(entries) if !entries.is_empty() => {
            for (k, v) in entries.iter() {
                path.push(PathSegment::Key(k.clone()));
                collect_origin_entries(
                    v,
                    path,
                    merged_before_env,
                    file_origins,
                    env_sources,
                    fallback_file,
                    out,
                );
                path.pop();
            }
        }
        ConfigValue::Array(items) if !items.is_empty() => {
            for (idx, item) in items.iter().enumerate() {
                path.push(PathSegment::Index(idx));
                collect_origin_entries(
                    item,
                    path,
                    merged_before_env,
                    file_origins,
                    env_sources,
                    fallback_file,
                    out,
                );
                path.pop();
            }
        }
        _ => {
            let origin = lookup_winning_file(file_origins, path, fallback_file).to_string();
            let env_list = env_origins_for_path(merged_before_env, path, env_sources);
            out.push(ConfigOriginEntry {
                path: format_config_path(path),
                value: value.clone(),
                origin,
                env_sources: env_list,
            });
        }
    }
}

/// Zero-copy `serde::Serialize` adapter that renders [`ConfigValue`] as standard JSON
/// (plain objects, arrays, strings, numbers, booleans, null) via `sonic-rs`.
#[cfg(not(target_arch = "wasm32"))]
struct JsonConfigValue<'a>(&'a ConfigValue);

#[cfg(not(target_arch = "wasm32"))]
impl Serialize for JsonConfigValue<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::{SerializeMap, SerializeSeq};

        match self.0 {
            ConfigValue::Null => serializer.serialize_unit(),
            ConfigValue::Bool(b) => serializer.serialize_bool(*b),
            ConfigValue::Int(i) => serializer.serialize_i64(*i),
            ConfigValue::Float(f) => {
                if f.is_finite() {
                    serializer.serialize_f64(*f)
                } else {
                    serializer.serialize_unit()
                }
            }
            ConfigValue::String(s) => serializer.serialize_str(s),
            ConfigValue::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&JsonConfigValue(item))?;
                }
                seq.end()
            }
            ConfigValue::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries.iter() {
                    map.serialize_entry(k, &JsonConfigValue(v))?;
                }
                map.end()
            }
            ConfigValue::RawValue(inner) => JsonConfigValue(inner).serialize(serializer),
            ConfigValue::JsExpr(expr) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("__jsExpr", expr)?;
                map.end()
            }
            ConfigValue::Opaque(id) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("__opaque", id)?;
                map.end()
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Serialize)]
struct JsonOriginEntry<'a> {
    path: &'a str,
    value: JsonConfigValue<'a>,
    origin: &'a str,
    env_sources: &'a [ConfigEnvOrigin],
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Serialize)]
struct JsonOriginReport<'a> {
    config_path: &'a str,
    mode: &'a str,
    layers: &'a [String],
    entries: Vec<JsonOriginEntry<'a>>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Serialize)]
struct JsonDiffEntry<'a> {
    path: &'a str,
    kind: ConfigDiffKind,
    base_value: Option<JsonConfigValue<'a>>,
    target_value: Option<JsonConfigValue<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_origin: Option<&'a ConfigDiffOrigin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_origin: Option<&'a ConfigDiffOrigin>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Serialize)]
struct JsonDiffReport<'a> {
    config_path: &'a str,
    base_mode: &'a str,
    target_mode: &'a str,
    base_layers: &'a [String],
    target_layers: &'a [String],
    entries: Vec<JsonDiffEntry<'a>>,
}

fn format_origin_annotation(origin: &str, env_sources: &[ConfigEnvOrigin]) -> String {
    if env_sources.is_empty() {
        origin.to_string()
    } else {
        let env_desc: Vec<String> = env_sources
            .iter()
            .map(|e| format!("{} from {}", e.var, e.source))
            .collect();
        format!("{origin} (env: {})", env_desc.join(", "))
    }
}

fn format_diff_line(
    prefix: char,
    path: &str,
    value: &ConfigValue,
    origin: Option<&ConfigDiffOrigin>,
    lines: &mut Vec<String>,
) {
    let rendered_val = dump_yaml(value).trim_end().to_string();
    let origin_note = origin.map(|o| format_origin_annotation(&o.origin, &o.env_sources));
    if rendered_val.contains('\n') {
        if let Some(note) = origin_note {
            lines.push(format!("# origin: {note}"));
        }
        lines.push(format!("{prefix} {path}: {rendered_val}"));
    } else if let Some(note) = origin_note {
        lines.push(format!("{prefix} {path}: {rendered_val}  # origin: {note}"));
    } else {
        lines.push(format!("{prefix} {path}: {rendered_val}"));
    }
}

fn format_diff_yaml(report: &ConfigDiffReport) -> String {
    let mut lines = Vec::with_capacity(report.entries.len() * 2 + 5);
    lines.push(format!("# config: {}", report.config_path));
    lines.push(format!(
        "# diff: {} -> {}",
        report.base_mode, report.target_mode
    ));
    if !report.base_layers.is_empty() {
        lines.push(format!(
            "# base_layers: {}",
            report.base_layers.join(" -> ")
        ));
    }
    if !report.target_layers.is_empty() {
        lines.push(format!(
            "# target_layers: {}",
            report.target_layers.join(" -> ")
        ));
    }
    if report.entries.is_empty() {
        lines.push("# no differences".to_string());
        return lines.join("\n");
    }
    for entry in &report.entries {
        match entry.kind {
            ConfigDiffKind::Added => {
                if let Some(target_val) = entry.target_value.as_ref() {
                    format_diff_line(
                        '+',
                        &entry.path,
                        target_val,
                        entry.target_origin.as_ref(),
                        &mut lines,
                    );
                }
            }
            ConfigDiffKind::Removed => {
                if let Some(base_val) = entry.base_value.as_ref() {
                    format_diff_line(
                        '-',
                        &entry.path,
                        base_val,
                        entry.base_origin.as_ref(),
                        &mut lines,
                    );
                }
            }
            ConfigDiffKind::Changed => {
                if let Some(base_val) = entry.base_value.as_ref() {
                    format_diff_line(
                        '-',
                        &entry.path,
                        base_val,
                        entry.base_origin.as_ref(),
                        &mut lines,
                    );
                }
                if let Some(target_val) = entry.target_value.as_ref() {
                    format_diff_line(
                        '+',
                        &entry.path,
                        target_val,
                        entry.target_origin.as_ref(),
                        &mut lines,
                    );
                }
            }
        }
    }
    lines.join("\n")
}

struct FlattenedLeaf {
    path: String,
    value: ConfigValue,
    origin: Option<ConfigDiffOrigin>,
}

fn collect_diff_leaves(
    value: &ConfigValue,
    path: &mut Vec<PathSegment>,
    merged_before_env: &ConfigValue,
    file_origins: Option<&HashMap<Vec<PathSegment>, String>>,
    env_sources: &BTreeMap<String, EnvValueSource>,
    fallback_file: &str,
    out: &mut Vec<FlattenedLeaf>,
) {
    match value {
        ConfigValue::RawValue(inner) => {
            collect_diff_leaves(
                inner,
                path,
                merged_before_env,
                file_origins,
                env_sources,
                fallback_file,
                out,
            );
        }
        ConfigValue::Object(entries) if !entries.is_empty() => {
            for (k, v) in entries.iter() {
                path.push(PathSegment::Key(k.clone()));
                collect_diff_leaves(
                    v,
                    path,
                    merged_before_env,
                    file_origins,
                    env_sources,
                    fallback_file,
                    out,
                );
                path.pop();
            }
        }
        ConfigValue::Array(items) if !items.is_empty() => {
            for (idx, item) in items.iter().enumerate() {
                path.push(PathSegment::Index(idx));
                collect_diff_leaves(
                    item,
                    path,
                    merged_before_env,
                    file_origins,
                    env_sources,
                    fallback_file,
                    out,
                );
                path.pop();
            }
        }
        _ => {
            let origin = file_origins.map(|origins| ConfigDiffOrigin {
                origin: lookup_winning_file(origins, path, fallback_file).to_string(),
                env_sources: env_origins_for_path(merged_before_env, path, env_sources),
            });
            out.push(FlattenedLeaf {
                path: format_config_path(path),
                value: value.clone(),
                origin,
            });
        }
    }
}

fn check_interpolation_issues(resolved: &ResolvedConfig, mode: &str) -> Result<(), String> {
    if !resolved.interpolation_issues.is_empty() {
        let msgs: Vec<String> = resolved
            .interpolation_issues
            .iter()
            .map(|issue| format!("{}: {}", format_config_path(&issue.path), issue.message))
            .collect();
        return Err(format!(
            "environment interpolation failed for mode \"{mode}\": {}",
            msgs.join("; ")
        ));
    }
    Ok(())
}

/// Computes a deterministic diff report between two resolved configurations.
///
/// Both modes are redacted via [`redact_config_value`] before computing equality so
/// differing secret values never leak plaintext unless `options.show_secrets` is `true`.
/// When `options.key` is set and exists in only one mode, its leaves are reported as
/// added or removed instead of failing.
pub fn diff_resolved_configs(
    base_resolved: &ResolvedConfig,
    base_mode: &str,
    base_env_sources: &BTreeMap<String, EnvValueSource>,
    target_resolved: &ResolvedConfig,
    target_mode: &str,
    target_env_sources: &BTreeMap<String, EnvValueSource>,
    options: &ConfigOptions,
) -> Result<ConfigDiffReport, String> {
    check_interpolation_issues(base_resolved, base_mode)?;
    check_interpolation_issues(target_resolved, target_mode)?;

    let redacted_base = redact_config_value(
        &base_resolved.value,
        Some(&base_resolved.merged_before_env),
        options.show_secrets,
    );
    let redacted_target = redact_config_value(
        &target_resolved.value,
        Some(&target_resolved.merged_before_env),
        options.show_secrets,
    );

    let (base_target, target_target) = match options.key.as_deref() {
        Some(key_path) => {
            let base_lookup = lookup_config_key(&redacted_base, key_path);
            let target_lookup = lookup_config_key(&redacted_target, key_path);
            match (base_lookup, target_lookup) {
                (Ok(b), Ok(t)) => (Some(b), Some(t)),
                (Ok(b), Err(_)) => (Some(b), None),
                (Err(_), Ok(t)) => (None, Some(t)),
                (Err(err), Err(_)) => return Err(err),
            }
        }
        None => (
            Some((&redacted_base, Vec::new())),
            Some((&redacted_target, Vec::new())),
        ),
    };

    let base_file_origins = options
        .show_origin
        .then(|| build_file_origin_map(&base_resolved.merged_before_env, &base_resolved.layers));
    let target_file_origins = options.show_origin.then(|| {
        build_file_origin_map(&target_resolved.merged_before_env, &target_resolved.layers)
    });

    let mut base_leaves = Vec::new();
    if let Some((val, mut path_buf)) = base_target {
        collect_diff_leaves(
            val,
            &mut path_buf,
            &base_resolved.merged_before_env,
            base_file_origins.as_ref(),
            base_env_sources,
            &base_resolved.config_path,
            &mut base_leaves,
        );
    }

    let mut target_leaves = Vec::new();
    if let Some((val, mut path_buf)) = target_target {
        collect_diff_leaves(
            val,
            &mut path_buf,
            &target_resolved.merged_before_env,
            target_file_origins.as_ref(),
            target_env_sources,
            &target_resolved.config_path,
            &mut target_leaves,
        );
    }

    let mut target_index: HashMap<&str, usize> = HashMap::with_capacity(target_leaves.len());
    for (idx, leaf) in target_leaves.iter().enumerate() {
        target_index.insert(leaf.path.as_str(), idx);
    }

    let mut matched_target = vec![false; target_leaves.len()];
    let mut entries = Vec::new();

    for base_leaf in &base_leaves {
        if let Some(&t_idx) = target_index.get(base_leaf.path.as_str()) {
            matched_target[t_idx] = true;
            let target_leaf = &target_leaves[t_idx];
            if base_leaf.value != target_leaf.value {
                entries.push(ConfigDiffEntry {
                    path: base_leaf.path.clone(),
                    kind: ConfigDiffKind::Changed,
                    base_value: Some(base_leaf.value.clone()),
                    target_value: Some(target_leaf.value.clone()),
                    base_origin: base_leaf.origin.clone(),
                    target_origin: target_leaf.origin.clone(),
                });
            }
        } else {
            entries.push(ConfigDiffEntry {
                path: base_leaf.path.clone(),
                kind: ConfigDiffKind::Removed,
                base_value: Some(base_leaf.value.clone()),
                target_value: None,
                base_origin: base_leaf.origin.clone(),
                target_origin: None,
            });
        }
    }

    for (idx, target_leaf) in target_leaves.into_iter().enumerate() {
        if !matched_target[idx] {
            entries.push(ConfigDiffEntry {
                path: target_leaf.path,
                kind: ConfigDiffKind::Added,
                base_value: None,
                target_value: Some(target_leaf.value),
                base_origin: None,
                target_origin: target_leaf.origin,
            });
        }
    }

    Ok(ConfigDiffReport {
        config_path: base_resolved.config_path.clone(),
        base_mode: base_mode.to_string(),
        target_mode: target_mode.to_string(),
        base_layers: base_resolved
            .layers
            .iter()
            .map(|l| l.path.clone())
            .collect(),
        target_layers: target_resolved
            .layers
            .iter()
            .map(|l| l.path.clone())
            .collect(),
        entries,
    })
}

/// Formats a configuration diff between two resolved modes according to [`ConfigOptions`].
pub fn format_config_diff(
    base_resolved: &ResolvedConfig,
    base_mode: &str,
    base_env_sources: &BTreeMap<String, EnvValueSource>,
    target_resolved: &ResolvedConfig,
    target_mode: &str,
    target_env_sources: &BTreeMap<String, EnvValueSource>,
    options: &ConfigOptions,
) -> Result<ConfigOutput, String> {
    let report = diff_resolved_configs(
        base_resolved,
        base_mode,
        base_env_sources,
        target_resolved,
        target_mode,
        target_env_sources,
        options,
    )?;

    match options.format {
        ConfigFormat::Yaml => Ok(ConfigOutput::Text(format_diff_yaml(&report))),
        ConfigFormat::Json => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let json_report = JsonDiffReport {
                    config_path: &report.config_path,
                    base_mode: &report.base_mode,
                    target_mode: &report.target_mode,
                    base_layers: &report.base_layers,
                    target_layers: &report.target_layers,
                    entries: report
                        .entries
                        .iter()
                        .map(|e| JsonDiffEntry {
                            path: &e.path,
                            kind: e.kind,
                            base_value: e.base_value.as_ref().map(JsonConfigValue),
                            target_value: e.target_value.as_ref().map(JsonConfigValue),
                            base_origin: e.base_origin.as_ref(),
                            target_origin: e.target_origin.as_ref(),
                        })
                        .collect(),
                };
                sonic_rs::to_string(&json_report)
                    .map(ConfigOutput::Text)
                    .map_err(|err| format!("failed to serialize config diff report as JSON: {err}"))
            }
            #[cfg(target_arch = "wasm32")]
            {
                Err("JSON config diff serialization is unavailable on wasm32 targets".to_string())
            }
        }
        ConfigFormat::Postcard => encode_wire(&report)
            .map(ConfigOutput::Binary)
            .map_err(|err| format!("failed to encode config diff report as postcard: {err}")),
    }
}

fn format_origin_yaml(report: &ConfigOriginReport) -> String {
    let mut lines = Vec::with_capacity(report.entries.len() + 2);
    lines.push(format!(
        "# config: {} (mode: {})",
        report.config_path, report.mode
    ));
    if !report.layers.is_empty() {
        lines.push(format!("# layers: {}", report.layers.join(" -> ")));
    }
    for entry in &report.entries {
        let rendered_val = dump_yaml(&entry.value).trim_end().to_string();
        let origin_note = if entry.env_sources.is_empty() {
            entry.origin.clone()
        } else {
            let env_desc: Vec<String> = entry
                .env_sources
                .iter()
                .map(|e| format!("{} from {}", e.var, e.source))
                .collect();
            format!("{} (env: {})", entry.origin, env_desc.join(", "))
        };
        if rendered_val.contains('\n') {
            lines.push(format!("# origin: {origin_note}"));
            lines.push(format!("{}: {}", entry.path, rendered_val));
        } else {
            lines.push(format!(
                "{}: {}  # origin: {}",
                entry.path, rendered_val, origin_note
            ));
        }
    }
    lines.join("\n")
}

/// Formats a resolved configuration according to [`ConfigOptions`].
pub fn format_resolved_config(
    resolved: &ResolvedConfig,
    mode: &str,
    env_sources: &BTreeMap<String, EnvValueSource>,
    options: &ConfigOptions,
) -> Result<ConfigOutput, String> {
    if !resolved.interpolation_issues.is_empty() {
        let msgs: Vec<String> = resolved
            .interpolation_issues
            .iter()
            .map(|issue| format!("{}: {}", format_config_path(&issue.path), issue.message))
            .collect();
        return Err(format!(
            "environment interpolation failed: {}",
            msgs.join("; ")
        ));
    }

    let redacted_root = redact_config_value(
        &resolved.value,
        Some(&resolved.merged_before_env),
        options.show_secrets,
    );

    let (target_value, target_path) = match options.key.as_deref() {
        Some(key_path) => lookup_config_key(&redacted_root, key_path)?,
        None => (&redacted_root, Vec::new()),
    };

    if !options.show_origin {
        return match options.format {
            ConfigFormat::Yaml => Ok(ConfigOutput::Text(dump_yaml(target_value))),
            ConfigFormat::Json => {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    sonic_rs::to_string(&JsonConfigValue(target_value))
                        .map(ConfigOutput::Text)
                        .map_err(|err| format!("failed to serialize config as JSON: {err}"))
                }
                #[cfg(target_arch = "wasm32")]
                {
                    Ok(ConfigOutput::Text(cordis_spec::dump_json(target_value)))
                }
            }
            ConfigFormat::Postcard => encode_wire(target_value)
                .map(ConfigOutput::Binary)
                .map_err(|err| format!("failed to encode config as postcard: {err}")),
        };
    }

    let file_origins = build_file_origin_map(&resolved.merged_before_env, &resolved.layers);
    let mut entries = Vec::new();
    let mut path_buf = target_path;
    collect_origin_entries(
        target_value,
        &mut path_buf,
        &resolved.merged_before_env,
        &file_origins,
        env_sources,
        &resolved.config_path,
        &mut entries,
    );

    let report = ConfigOriginReport {
        config_path: resolved.config_path.clone(),
        mode: mode.to_string(),
        layers: resolved.layers.iter().map(|l| l.path.clone()).collect(),
        entries,
    };

    match options.format {
        ConfigFormat::Yaml => Ok(ConfigOutput::Text(format_origin_yaml(&report))),
        ConfigFormat::Json => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let json_report = JsonOriginReport {
                    config_path: &report.config_path,
                    mode: &report.mode,
                    layers: &report.layers,
                    entries: report
                        .entries
                        .iter()
                        .map(|e| JsonOriginEntry {
                            path: &e.path,
                            value: JsonConfigValue(&e.value),
                            origin: &e.origin,
                            env_sources: &e.env_sources,
                        })
                        .collect(),
                };
                sonic_rs::to_string(&json_report)
                    .map(ConfigOutput::Text)
                    .map_err(|err| {
                        format!("failed to serialize config origin report as JSON: {err}")
                    })
            }
            #[cfg(target_arch = "wasm32")]
            {
                Err("JSON config origin serialization is unavailable on wasm32 targets".to_string())
            }
        }
        ConfigFormat::Postcard => encode_wire(&report)
            .map(ConfigOutput::Binary)
            .map_err(|err| format!("failed to encode config origin report as postcard: {err}")),
    }
}

/// Runs `cordis config` against a file on disk using the current process environment.
pub fn run_config(options: &ConfigOptions) -> Result<ConfigOutput, String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let process_env: BTreeMap<String, String> = std::env::vars().collect();
        run_config_with_process_env(options, &process_env)
    }

    #[cfg(target_arch = "wasm32")]
    {
        let _ = options;
        Err("filesystem config inspection is unavailable on wasm32 targets".to_string())
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_mode_for_config(
    config_path: &str,
    env_options: &crate::config::EnvLoadOptions,
    process_env: &BTreeMap<String, String>,
) -> Result<(crate::env_loader::CliEnvResult, ResolvedConfig), String> {
    let env_res = crate::env_loader::load_cli_env_for_config_with_process_env(
        config_path,
        env_options,
        process_env,
    )
    .map_err(|err| format!("failed to load .env files: {err}"))?;

    crate::env_loader::report_env_parse_warnings(&env_res.loaded.diagnostics);

    let resolved = super::check::resolve_config_file_with_mode(
        std::path::Path::new(config_path),
        Some(env_res.mode.as_str()),
        env_res.loaded.env.as_map(),
    )
    .map_err(|diagnostics| {
        diagnostics
            .into_iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;

    Ok((env_res, resolved))
}

/// Runs `cordis config` against a file on disk using an explicit `process_env` map
/// (useful for deterministic tests without mutating process-global environment variables).
#[cfg(not(target_arch = "wasm32"))]
pub fn run_config_with_process_env(
    options: &ConfigOptions,
    process_env: &BTreeMap<String, String>,
) -> Result<ConfigOutput, String> {
    let (base_env, base_resolved) =
        resolve_mode_for_config(&options.path, &options.env, process_env)?;

    if let Some(raw_diff_mode) = options.diff.as_deref() {
        let diff_mode = raw_diff_mode.trim();
        if diff_mode.is_empty() {
            return Err("--diff requires a non-empty target mode name".to_string());
        }
        let target_env_opts = crate::config::EnvLoadOptions {
            mode: Some(diff_mode.to_string()),
            env_files: options.env.env_files.clone(),
            no_env: options.env.no_env,
        };
        let (target_env, target_resolved) =
            resolve_mode_for_config(&options.path, &target_env_opts, process_env)?;
        return format_config_diff(
            &base_resolved,
            &base_env.mode,
            &base_env.loaded.sources,
            &target_resolved,
            &target_env.mode,
            &target_env.loaded.sources,
            options,
        );
    }

    format_resolved_config(
        &base_resolved,
        &base_env.mode,
        &base_env.loaded.sources,
        options,
    )
}
