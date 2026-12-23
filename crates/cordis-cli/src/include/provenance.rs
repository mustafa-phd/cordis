use std::collections::HashMap;
use std::fmt::Write as _;

use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};
use serde::{Deserialize, Serialize};

use super::patch::PatchOptions;

/// Default key-segment separator for prefixed environment variable bindings.
pub const DEFAULT_ENV_SEPARATOR: &str = "__";

/// Precedence ranks for provenance layers (higher value wins).
pub const PRECEDENCE_BASE: u16 = 0;
pub const PRECEDENCE_OVERLAY_BASE: u16 = 1;
pub const PRECEDENCE_PATCH: u16 = 100;
pub const PRECEDENCE_ENV_INTERPOLATION: u16 = 200;
pub const PRECEDENCE_ENV_PREFIXED: u16 = 300;

pub const DECL_RESERVED_FIELDS: &[&str] = &[
    "id", "name", "config", "disabled", "inject", "isolate", "when", "manifest",
];

/// Identifies the configuration layer that supplied a resolved value.
///
/// Raw environment variable values are intentionally never stored here to
/// prevent secret leakage in diagnostics or serialized snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceSource {
    BaseFile { path: String },
    OverlayFile { path: String, layer: usize },
    Patch { index: usize },
    EnvInterpolation { vars: Vec<String> },
    EnvPrefixed { var: String },
}

/// Per-key provenance metadata for a resolved configuration path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueProvenance {
    pub source: ProvenanceSource,
    pub precedence: u16,
}

impl ValueProvenance {
    pub fn new(source: ProvenanceSource, precedence: u16) -> Self {
        Self { source, precedence }
    }
}

/// Deterministic, `postcard`-serializable snapshot of all tracked provenance entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceSnapshot {
    pub entries: Vec<(String, ValueProvenance)>,
}

pub(crate) type ProvenanceMap = HashMap<String, ValueProvenance>;

pub(crate) fn snapshot_provenance(map: &ProvenanceMap) -> ProvenanceSnapshot {
    let mut entries: Vec<(String, ValueProvenance)> =
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    ProvenanceSnapshot { entries }
}

fn record_value_paths(
    prefix: &str,
    val: &ConfigValue,
    prov: &ValueProvenance,
    out: &mut ProvenanceMap,
) {
    match val {
        ConfigValue::Object(obj) => {
            if obj.is_empty() {
                out.insert(prefix.to_owned(), prov.clone());
                return;
            }
            for (k, v) in obj {
                let child = format!("{prefix}.{k}");
                record_value_paths(&child, v, prov, out);
            }
        }
        ConfigValue::Array(items) => {
            out.insert(prefix.to_owned(), prov.clone());
            for (idx, item) in items.iter().enumerate() {
                let child = format!("{prefix}.{idx}");
                record_value_paths(&child, item, prov, out);
            }
        }
        ConfigValue::RawValue(inner) => record_value_paths(prefix, inner, prov, out),
        _ => {
            out.insert(prefix.to_owned(), prov.clone());
        }
    }
}

pub(crate) fn record_decls_provenance(
    decls: &[ConfigValue],
    prov: &ValueProvenance,
    out: &mut ProvenanceMap,
) {
    for decl in decls {
        if let Some(id) = decl.spec_id()
            && let Some(fields) = decl.as_object()
        {
            for (k, v) in fields {
                if k == "id" {
                    continue;
                }
                let path = format!("{id}.{k}");
                record_value_paths(&path, v, prov, out);
            }
        }
        if let Some(members) = decl.group_members() {
            record_decls_provenance(members, prov, out);
        }
    }
}

pub(crate) fn record_patches_provenance(patches: &[PatchOptions], out: &mut ProvenanceMap) {
    for (index, patch) in patches.iter().enumerate() {
        let prov = ValueProvenance::new(ProvenanceSource::Patch { index }, PRECEDENCE_PATCH);
        if let Some(ref ins) = patch.insert {
            record_decls_provenance(ins, &prov, out);
            continue;
        }
        let Some(ref id) = patch.id else { continue };
        for (k, v) in &patch.overrides {
            if k == "id" {
                continue;
            }
            let path = format!("{id}.{k}");
            record_value_paths(&path, v, &prov, out);
        }
    }
}

/// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
///
/// Empty strings remain `ConfigValue::String("")`, non-finite float spellings
/// (`inf`, `NaN`) remain strings, and overflowing integers fall back to strings.
pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
    match raw {
        "" => ConfigValue::String(String::new()),
        "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
        "true" | "True" | "TRUE" => ConfigValue::Bool(true),
        "false" | "False" | "FALSE" => ConfigValue::Bool(false),
        _ => {
            if let Ok(n) = raw.parse::<i64>() {
                return ConfigValue::Int(n);
            }
            if raw.contains(['.', 'e', 'E'])
                && let Ok(f) = raw.parse::<f64>()
                && f.is_finite()
            {
                return ConfigValue::Float(f);
            }
            ConfigValue::String(raw.to_owned())
        }
    }
}

fn has_exact_decl(items: &[ConfigValue], target: &str) -> bool {
    items.iter().any(|item| {
        item.spec_id() == Some(target)
            || item
                .group_members()
                .is_some_and(|m| has_exact_decl(m, target))
    })
}

fn find_decl_mut<'a>(items: &'a mut [ConfigValue], target: &str) -> Option<&'a mut ConfigValue> {
    let exact = has_exact_decl(items, target);
    find_decl_mut_mode(items, target, exact)
}

fn find_decl_mut_mode<'a>(
    items: &'a mut [ConfigValue],
    target: &str,
    exact: bool,
) -> Option<&'a mut ConfigValue> {
    for item in items {
        let matched = item.spec_id().is_some_and(|id| {
            if exact {
                id == target
            } else {
                id.eq_ignore_ascii_case(target)
            }
        });
        if matched {
            return Some(item);
        }
        if let Some(found) = item
            .group_members_mut()
            .and_then(|m| find_decl_mut_mode(m, target, exact))
        {
            return Some(found);
        }
    }
    None
}

fn resolve_obj_key(obj: &ConfigObject, seg: &str) -> String {
    if obj.contains_key(seg) {
        return seg.to_owned();
    }
    for (k, _) in obj {
        if k.eq_ignore_ascii_case(seg) {
            return k.clone();
        }
    }
    seg.to_ascii_lowercase()
}

fn set_nested_path(
    root: &mut ConfigValue,
    segments: &[&str],
    value: ConfigValue,
) -> Option<Vec<String>> {
    if segments.is_empty() {
        return None;
    }
    let mut resolved_keys = Vec::with_capacity(segments.len());
    let mut cur = root;
    for (idx, seg) in segments.iter().enumerate() {
        let obj = cur.as_object_mut()?;
        let key = resolve_obj_key(obj, seg);
        resolved_keys.push(key.clone());
        if idx + 1 == segments.len() {
            obj.insert(key, value);
            return Some(resolved_keys);
        }
        if !obj.contains_key(&key) {
            obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
        }
        cur = obj.get_mut(&key)?;
        cur.as_object_mut()?;
    }
    None
}

/// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
/// and binds coerced scalar values into matching declarations in `items`.
///
/// Returns the list of `(canonical_path, env_var_name)` bindings applied.
/// Malformed keys, empty segments, unknown declaration IDs, and type conflicts
/// are skipped gracefully without mutating unrelated state.
pub fn bind_prefixed_env(
    items: &mut [ConfigValue],
    env: &HashMap<String, String>,
    prefix: &str,
    separator: &str,
) -> Vec<(String, String)> {
    if prefix.is_empty() || env.is_empty() || items.is_empty() {
        return Vec::new();
    }
    let sep = if separator.is_empty() {
        DEFAULT_ENV_SEPARATOR
    } else {
        separator
    };
    let prefix_has_sep = prefix.ends_with(sep);

    // Single linear pass to collect matching variables.
    let mut matches: Vec<(&str, &str, &str)> = Vec::new();
    for (k, v) in env {
        let Some(after_prefix) = k.strip_prefix(prefix) else {
            continue;
        };
        let rest = if prefix_has_sep {
            after_prefix
        } else {
            let Some(stripped) = after_prefix.strip_prefix(sep) else {
                continue;
            };
            stripped
        };
        if rest.is_empty() || rest.contains('\0') {
            continue;
        }
        matches.push((k.as_str(), rest, v.as_str()));
    }
    if matches.is_empty() {
        return Vec::new();
    }
    // Sort deterministically by env variable name so conflict resolution is reproducible.
    matches.sort_unstable_by_key(|(k, _, _)| *k);

    let mut applied = Vec::with_capacity(matches.len());
    for (env_var, rest, raw_val) in matches {
        let segments: Vec<&str> = rest.split(sep).collect();
        if segments.len() < 2 || segments.iter().any(|s| s.is_empty()) {
            continue;
        }
        if segments[1].eq_ignore_ascii_case("id") {
            continue;
        }
        let Some(decl) = find_decl_mut(items, segments[0]) else {
            continue;
        };
        let Some(decl_id) = decl.spec_id().map(str::to_owned) else {
            continue;
        };

        let first = segments[1];
        let is_reserved_or_existing = DECL_RESERVED_FIELDS
            .iter()
            .any(|f| f.eq_ignore_ascii_case(first))
            || decl
                .as_object_ref()
                .is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)));

        let coerced = coerce_env_scalar(raw_val);
        let bound_keys = if !is_reserved_or_existing
            && decl
                .get("config")
                .and_then(ConfigValue::as_object_ref)
                .is_some()
        {
            let mut path_segs = Vec::with_capacity(segments.len());
            path_segs.push("config");
            path_segs.extend_from_slice(&segments[1..]);
            set_nested_path(decl, &path_segs, coerced)
        } else {
            set_nested_path(decl, &segments[1..], coerced)
        };

        if let Some(keys) = bound_keys {
            let mut canonical = String::with_capacity(decl_id.len() + rest.len() + 2);
            canonical.push_str(&decl_id);
            for key in keys {
                canonical.push('.');
                canonical.push_str(&key);
            }
            applied.push((canonical, env_var.to_owned()));
        }
    }
    applied
}

pub(crate) fn unwrap_raw(mut v: &ConfigValue) -> &ConfigValue {
    while let ConfigValue::RawValue(inner) = v {
        v = inner;
    }
    v
}

fn is_reserved_or_existing_field(decl: &ConfigValue, first: &str) -> bool {
    DECL_RESERVED_FIELDS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(first))
        || decl
            .as_object_ref()
            .is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)))
}

fn resolve_key_preserve_case(obj: &ConfigObject, seg: &str) -> String {
    if obj.contains_key(seg) {
        seg.to_owned()
    } else {
        obj.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(seg))
            .map_or_else(|| seg.to_owned(), |(k, _)| k.clone())
    }
}

fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
    let mut counts = HashMap::with_capacity(xs.len());
    for item in xs {
        if let Some(id) = unwrap_raw(item).spec_id() {
            *counts.entry(id).or_insert(0) += 1;
        }
    }
    counts
}

fn array_semantic_segment(
    item: &ConfigValue,
    idx: usize,
    len: usize,
    counts: &HashMap<&str, usize>,
) -> String {
    if let Some(id) = unwrap_raw(item).spec_id()
        && counts.get(id) == Some(&1)
        && !id
            .parse::<usize>()
            .is_ok_and(|n| n < len && n != idx && n.to_string() == id)
    {
        return id.to_owned();
    }
    idx.to_string()
}

fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
    if let Some(found) = xs
        .iter()
        .enumerate()
        .find(|(_, item)| unwrap_raw(item).spec_id() == Some(seg))
    {
        return Some(found);
    }
    if let Some(found) = xs
        .iter()
        .enumerate()
        .find(|(_, item)| unwrap_raw(item).spec_name() == Some(seg))
    {
        return Some(found);
    }
    let idx = seg.parse::<usize>().ok()?;
    xs.get(idx).map(|item| (idx, item))
}

pub fn lookup_config_key_with_paths<'a>(
    v: &'a ConfigValue,
    key_path: &str,
) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
    let mut cur = v;
    let mut semantic_prefix = String::new();
    let mut pos_path = Vec::new();
    let push_sem = |prefix: &mut String, seg: &str| {
        if !prefix.is_empty() {
            prefix.push('.');
        }
        prefix.push_str(seg);
    };
    for seg in key_path.split('.').filter(|s| !s.is_empty()) {
        cur = unwrap_raw(cur);
        match cur {
            ConfigValue::Object(es) => {
                if let Some((_, val)) = es.iter().find(|(k, _)| k == seg) {
                    push_sem(&mut semantic_prefix, seg);
                    pos_path.push(PathSegment::Key(seg.to_owned()));
                    cur = val;
                } else if cur.spec_name().is_some()
                    && let Some((_, cfg_val)) = es.iter().find(|(k, _)| k == "config")
                    && let ConfigValue::Object(cfg_es) = unwrap_raw(cfg_val)
                    && let Some((_, val)) = cfg_es.iter().find(|(k, _)| k == seg)
                {
                    push_sem(&mut semantic_prefix, "config");
                    pos_path.push(PathSegment::Key("config".to_owned()));
                    push_sem(&mut semantic_prefix, seg);
                    pos_path.push(PathSegment::Key(seg.to_owned()));
                    cur = val;
                } else {
                    return None;
                }
            }
            ConfigValue::Array(xs) => {
                let (idx, item) = find_array_element(xs, seg)?;
                let counts = array_spec_id_counts(xs);
                let sem = array_semantic_segment(item, idx, xs.len(), &counts);
                push_sem(&mut semantic_prefix, &sem);
                pos_path.push(PathSegment::Index(idx));
                cur = item;
            }
            _ => return None,
        }
    }
    Some((cur, semantic_prefix, pos_path))
}

pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
    lookup_config_key_with_paths(v, key_path).map(|(val, _, _)| val)
}

pub struct DiffLeaf {
    pub path: String,
    pub positional_path: Vec<PathSegment>,
    pub value: ConfigValue,
}

pub fn collect_diff_leaves(
    v: &ConfigValue,
    semantic_prefix: &str,
    pos_path: &mut Vec<PathSegment>,
    out: &mut Vec<DiffLeaf>,
) {
    match v {
        ConfigValue::RawValue(i) => collect_diff_leaves(i, semantic_prefix, pos_path, out),
        ConfigValue::Object(es) => {
            if es.is_empty() && !semantic_prefix.is_empty() {
                out.push(DiffLeaf {
                    path: semantic_prefix.to_owned(),
                    positional_path: pos_path.clone(),
                    value: ConfigValue::object(Vec::<(String, ConfigValue)>::new()),
                });
            } else {
                for (k, val) in es {
                    let next = if semantic_prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{semantic_prefix}.{k}")
                    };
                    pos_path.push(PathSegment::Key(k.clone()));
                    collect_diff_leaves(val, &next, pos_path, out);
                    pos_path.pop();
                }
            }
        }
        ConfigValue::Array(xs) => {
            if xs.is_empty() && !semantic_prefix.is_empty() {
                out.push(DiffLeaf {
                    path: semantic_prefix.to_owned(),
                    positional_path: pos_path.clone(),
                    value: ConfigValue::Array(Vec::new()),
                });
            } else {
                let counts = array_spec_id_counts(xs);
                for (i, val) in xs.iter().enumerate() {
                    let seg = array_semantic_segment(val, i, xs.len(), &counts);
                    let next = if semantic_prefix.is_empty() {
                        seg
                    } else {
                        format!("{semantic_prefix}.{seg}")
                    };
                    pos_path.push(PathSegment::Index(i));
                    collect_diff_leaves(val, &next, pos_path, out);
                    pos_path.pop();
                }
            }
        }
        other => {
            if !semantic_prefix.is_empty() {
                out.push(DiffLeaf {
                    path: semantic_prefix.to_owned(),
                    positional_path: pos_path.clone(),
                    value: other.clone(),
                });
            }
        }
    }
}

pub fn format_yaml_errors(file: &str, errs: &[super::yaml::YamlError]) -> String {
    errs.iter()
        .map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(not(target_arch = "wasm32"))]
mod sync_resolver {
    use std::collections::{BTreeMap, HashMap};
    use std::path::Path;

    use super::*;
    use crate::config::parse_cli_config_value;
    use crate::env::EnvValueSource;
    use crate::env_loader::CliEnvResult;
    use crate::include::{
        apply_patches, interpolate_env_with, overlay_layers_to_patches, parse_overlay_yaml,
        parse_yaml, resolve_overlay_paths, validate_mode_name,
    };

    pub struct ResolvedConfig {
        pub value: ConfigValue,
        pub mode: String,
        pub file_origins: HashMap<Vec<PathSegment>, String>,
        pub env_origins: HashMap<Vec<PathSegment>, String>,
    }

    pub fn lookup_winning_file<'a>(
        file_origins: &'a HashMap<Vec<PathSegment>, String>,
        pos_path: &[PathSegment],
    ) -> &'a str {
        file_origins.get(pos_path).map_or("base", String::as_str)
    }

    pub fn env_origins_for_path<'a>(
        env_origins: &'a HashMap<Vec<PathSegment>, String>,
        pos_path: &[PathSegment],
    ) -> Option<&'a str> {
        env_origins.get(pos_path).map(String::as_str)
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
        pos_path: &mut Vec<PathSegment>,
        source: &str,
        out: &mut HashMap<Vec<PathSegment>, String>,
    ) {
        match v {
            ConfigValue::RawValue(i) => record_leaf_origins(i, pos_path, source, out),
            ConfigValue::Object(es) => {
                if es.is_empty() && !pos_path.is_empty() {
                    out.insert(pos_path.clone(), source.to_owned());
                } else {
                    for (k, val) in es {
                        pos_path.push(PathSegment::Key(k.clone()));
                        record_leaf_origins(val, pos_path, source, out);
                        pos_path.pop();
                    }
                }
            }
            ConfigValue::Array(xs) => {
                if xs.is_empty() && !pos_path.is_empty() {
                    out.insert(pos_path.clone(), source.to_owned());
                } else {
                    for (i, val) in xs.iter().enumerate() {
                        pos_path.push(PathSegment::Index(i));
                        record_leaf_origins(val, pos_path, source, out);
                        pos_path.pop();
                    }
                }
            }
            _ => {
                if !pos_path.is_empty() {
                    out.insert(pos_path.clone(), source.to_owned());
                }
            }
        }
    }

    fn merge_object_with_origins(
        base: &ConfigValue,
        overlay: &ConfigValue,
        pos_path: &mut Vec<PathSegment>,
        ov_src: &str,
        origins: &mut HashMap<Vec<PathSegment>, String>,
    ) -> ConfigValue {
        let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
            record_leaf_origins(overlay, pos_path, ov_src, origins);
            return overlay.clone();
        };
        let mut merged = b.clone();
        for (k, v) in o {
            pos_path.push(PathSegment::Key(k.clone()));
            let next_val = match merged.get(k) {
                Some(ex) => merge_object_with_origins(ex, v, pos_path, ov_src, origins),
                None => {
                    record_leaf_origins(v, pos_path, ov_src, origins);
                    v.clone()
                }
            };
            pos_path.pop();
            merged.insert(k.clone(), next_val);
        }
        ConfigValue::Object(merged)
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
        pos_path: &mut Vec<PathSegment>,
        sources: &BTreeMap<String, EnvValueSource>,
        origins: &mut HashMap<Vec<PathSegment>, String>,
    ) {
        match v {
            ConfigValue::RawValue(i) => record_env_origins(i, pos_path, sources, origins),
            ConfigValue::Object(es) => {
                for (k, val) in es {
                    pos_path.push(PathSegment::Key(k.clone()));
                    record_env_origins(val, pos_path, sources, origins);
                    pos_path.pop();
                }
            }
            ConfigValue::Array(xs) => {
                for (i, val) in xs.iter().enumerate() {
                    pos_path.push(PathSegment::Index(i));
                    record_env_origins(val, pos_path, sources, origins);
                    pos_path.pop();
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
                if !env_srcs.is_empty() && !pos_path.is_empty() {
                    origins.insert(pos_path.clone(), env_srcs.join(", "));
                }
            }
            _ => {}
        }
    }

    fn find_decl_pos_path_mode(
        items: &[ConfigValue],
        target_id: &str,
        prefix: &[PathSegment],
        exact: bool,
    ) -> Option<Vec<PathSegment>> {
        for (idx, item) in items.iter().enumerate() {
            let mut cur = prefix.to_vec();
            cur.push(PathSegment::Index(idx));
            let unwrapped = unwrap_raw(item);
            let matched = unwrapped.spec_id().is_some_and(|id| {
                if exact {
                    id == target_id
                } else {
                    id.eq_ignore_ascii_case(target_id)
                }
            });
            if matched {
                return Some(cur);
            }
            if let Some(members) = unwrapped.group_members() {
                cur.push(PathSegment::Key("config".to_owned()));
                if let Some(found) = find_decl_pos_path_mode(members, target_id, &cur, exact) {
                    return Some(found);
                }
            }
        }
        None
    }

    fn find_decl_pos_path_ci(
        items: &[ConfigValue],
        target_id: &str,
        prefix: &[PathSegment],
    ) -> Option<Vec<PathSegment>> {
        find_decl_pos_path_mode(items, target_id, prefix, true)
            .or_else(|| find_decl_pos_path_mode(items, target_id, prefix, false))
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
        root_prefix: &[PathSegment],
        env_origins: &mut HashMap<Vec<PathSegment>, String>,
    ) {
        let bound = bind_prefixed_env(items, env_map, prefix, DEFAULT_ENV_SEPARATOR);
        for (canonical, var_name) in bound {
            let origin = format_prefixed_env_origin(&var_name, sources);
            if let Some((decl_id, rest)) = canonical.split_once('.')
                && let Some(mut pos_path) =
                    find_decl_pos_path_mode(items, decl_id, root_prefix, true)
            {
                for seg in rest.split('.').filter(|s| !s.is_empty()) {
                    pos_path.push(PathSegment::Key(seg.to_owned()));
                }
                env_origins.insert(pos_path, origin);
            } else {
                let mut fallback = root_prefix.to_vec();
                for seg in canonical.split('.').filter(|s| !s.is_empty()) {
                    fallback.push(PathSegment::Key(seg.to_owned()));
                }
                env_origins.insert(fallback, origin);
            }
        }
    }

    type OriginMap = HashMap<Vec<PathSegment>, String>;

    fn set_nested_with_origin(
        root: &mut ConfigValue,
        segments: &[&str],
        value: ConfigValue,
        base_pos: &[PathSegment],
        source: &str,
        mut origins: Option<(&mut OriginMap, &mut OriginMap)>,
    ) -> bool {
        if segments.is_empty() {
            return false;
        }
        let mut cur = root;
        let mut pos_path = base_pos.to_vec();
        for (idx, seg) in segments.iter().enumerate() {
            if let ConfigValue::RawValue(inner) = cur {
                cur = inner;
            }
            if idx + 1 == segments.len() {
                match cur {
                    ConfigValue::Object(obj) => {
                        let key = resolve_key_preserve_case(obj, seg);
                        pos_path.push(PathSegment::Key(key.clone()));
                        if let Some((file_o, env_o)) = origins.as_mut() {
                            file_o.retain(|p, _| !p.starts_with(&pos_path));
                            env_o.retain(|p, _| !p.starts_with(&pos_path));
                            record_leaf_origins(&value, &mut pos_path, source, file_o);
                        }
                        obj.insert(key, value);
                        return true;
                    }
                    ConfigValue::Array(xs) => {
                        if let Ok(i) = seg.parse::<usize>()
                            && i < xs.len()
                        {
                            pos_path.push(PathSegment::Index(i));
                            if let Some((file_o, env_o)) = origins.as_mut() {
                                file_o.retain(|p, _| !p.starts_with(&pos_path));
                                env_o.retain(|p, _| !p.starts_with(&pos_path));
                                record_leaf_origins(&value, &mut pos_path, source, file_o);
                            }
                            xs[i] = value;
                            return true;
                        }
                    }
                    _ => {}
                }
                return false;
            }
            match cur {
                ConfigValue::Object(obj) => {
                    let key = resolve_key_preserve_case(obj, seg);
                    pos_path.push(PathSegment::Key(key.clone()));
                    if !obj.contains_key(&key) {
                        obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
                    }
                    let Some(next) = obj.get_mut(&key) else {
                        return false;
                    };
                    cur = next;
                }
                ConfigValue::Array(xs) => {
                    let Ok(i) = seg.parse::<usize>() else {
                        return false;
                    };
                    let Some(next) = xs.get_mut(i) else {
                        return false;
                    };
                    pos_path.push(PathSegment::Index(i));
                    cur = next;
                }
                _ => return false,
            }
        }
        false
    }

    fn resolve_pos_path_mut<'a>(
        mut cur: &'a mut ConfigValue,
        pos_path: &[PathSegment],
    ) -> Option<&'a mut ConfigValue> {
        for seg in pos_path {
            if let ConfigValue::RawValue(inner) = cur {
                cur = inner;
            }
            cur = match (cur, seg) {
                (ConfigValue::Array(xs), PathSegment::Index(i)) => xs.get_mut(*i)?,
                (ConfigValue::Object(o), PathSegment::Key(k)) => o.get_mut(k)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    fn apply_cli_overrides_with_origins(
        value: &mut ConfigValue,
        overrides: &[(String, String)],
        file_origins: &mut HashMap<Vec<PathSegment>, String>,
        env_origins: &mut HashMap<Vec<PathSegment>, String>,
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
                    let pos_path = if let Ok(i) = segs[0].parse::<usize>()
                        && i < items.len()
                    {
                        Some(vec![PathSegment::Index(i)])
                    } else {
                        find_decl_pos_path_ci(items, segs[0], &[])
                    };
                    let Some(pos_path) = pos_path else { continue };
                    let Some(target) = resolve_pos_path_mut(value, &pos_path) else {
                        continue;
                    };
                    if !is_reserved_or_existing_field(target, segs[1]) {
                        let mut full = Vec::with_capacity(segs.len());
                        full.push("config");
                        full.extend_from_slice(&segs[1..]);
                        set_nested_with_origin(
                            target,
                            &full,
                            parsed,
                            &pos_path,
                            "cli",
                            Some((file_origins, env_origins)),
                        );
                    } else {
                        set_nested_with_origin(
                            target,
                            &segs[1..],
                            parsed,
                            &pos_path,
                            "cli",
                            Some((file_origins, env_origins)),
                        );
                    }
                }
                _ => {
                    set_nested_with_origin(
                        value,
                        &segs,
                        parsed,
                        &[],
                        "cli",
                        Some((file_origins, env_origins)),
                    );
                }
            }
        }
    }

    pub fn build_cli_config_override_patches(
        cfg_path: &Path,
        mode: Option<&str>,
        config_overrides: &[(String, String)],
    ) -> Vec<PatchOptions> {
        if config_overrides.is_empty() {
            return Vec::new();
        }
        let cs = cfg_path.to_string_lossy().into_owned();
        let Ok(raw) = std::fs::read_to_string(cfg_path) else {
            return Vec::new();
        };
        let ConfigValue::Array(mut items) = parse_yaml(&raw).value else {
            return Vec::new();
        };
        if let Ok(ov_paths) = resolve_overlay_paths(&cs, mode) {
            for ov_path in ov_paths.into_iter().flatten() {
                if let Ok(ov_raw) = std::fs::read_to_string(&ov_path)
                    && let Ok(layer) = parse_overlay_yaml(&ov_path, &ov_raw)
                {
                    let ov_patches = overlay_layers_to_patches(&items, &[layer.as_slice()]);
                    items = apply_patches(&items, &ov_patches).data;
                }
            }
        }

        let mut dirty: Vec<(String, String)> = Vec::new();
        for (raw_key, raw_val) in config_overrides {
            let segs: Vec<&str> = raw_key
                .split('.')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
                continue;
            }
            let decl = if let Ok(idx) = segs[0].parse::<usize>() {
                items.get_mut(idx)
            } else {
                find_decl_mut(&mut items, segs[0])
            };
            let Some(decl) = decl else { continue };
            let Some(decl_id) = decl.spec_id().map(str::to_owned) else {
                continue;
            };
            let first = segs[1];
            let parsed_val = parse_cli_config_value(raw_val);
            let top_field = if !is_reserved_or_existing_field(decl, first) {
                let mut path = Vec::with_capacity(segs.len());
                path.push("config");
                path.extend_from_slice(&segs[1..]);
                set_nested_with_origin(decl, &path, parsed_val, &[], "", None)
                    .then(|| "config".to_owned())
            } else if set_nested_with_origin(decl, &segs[1..], parsed_val, &[], "", None) {
                Some(
                    decl.as_object_ref()
                        .map_or_else(|| first.to_owned(), |o| resolve_key_preserve_case(o, first)),
                )
            } else {
                None
            };
            if let Some(tf) = top_field
                && !dirty.iter().any(|(id, f)| id == &decl_id && f == &tf)
            {
                dirty.push((decl_id, tf));
            }
        }

        let mut patches: Vec<PatchOptions> = Vec::new();
        for (decl_id, field) in dirty {
            let Some(decl) = find_decl_mut(&mut items, &decl_id) else {
                continue;
            };
            let Some(val) = decl.get(&field).cloned() else {
                continue;
            };
            if let Some(existing) = patches
                .iter_mut()
                .find(|p| p.id.as_deref() == Some(decl_id.as_str()))
            {
                existing.set_override(field, val);
            } else {
                let mut patch = PatchOptions {
                    id: Some(decl_id),
                    ..Default::default()
                };
                patch.set_override(field, val);
                patches.push(patch);
            }
        }
        patches
    }

    pub fn resolve_config_sync(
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

        let mut file_origins: HashMap<Vec<PathSegment>, String> = HashMap::new();
        record_leaf_origins(&doc.value, &mut Vec::new(), "base", &mut file_origins);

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
                    let mut before = Vec::new();
                    collect_diff_leaves(&merged, "", &mut Vec::new(), &mut before);
                    let before_map: HashMap<&str, &DiffLeaf> = before
                        .iter()
                        .map(|leaf| (leaf.path.as_str(), leaf))
                        .collect();
                    let prev_origins = std::mem::take(&mut file_origins);
                    let patches = overlay_layers_to_patches(cur_items, &[layer.as_slice()]);
                    let next_items = apply_patches(cur_items, &patches).data;
                    merged = ConfigValue::Array(next_items);
                    let mut after = Vec::new();
                    collect_diff_leaves(&merged, "", &mut Vec::new(), &mut after);
                    for leaf in after {
                        let origin = match before_map.get(leaf.path.as_str()) {
                            Some(prev) if prev.value == leaf.value => prev_origins
                                .get(&prev.positional_path)
                                .cloned()
                                .unwrap_or_else(|| "base".to_owned()),
                            _ => ov_path.clone(),
                        };
                        file_origins.insert(leaf.positional_path, origin);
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
                        &mut Vec::new(),
                        &ov_path,
                        &mut file_origins,
                    );
                }
                _ => {
                    let ov_doc = parse_yaml(&ov_raw);
                    if !ov_doc.errors.is_empty() {
                        return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
                    }
                    file_origins.clear();
                    record_leaf_origins(
                        &ov_doc.value,
                        &mut Vec::new(),
                        &ov_path,
                        &mut file_origins,
                    );
                    merged = ov_doc.value;
                }
            }
        }

        let mut env_origins: HashMap<Vec<PathSegment>, String> = HashMap::new();
        record_env_origins(
            &merged,
            &mut Vec::new(),
            &env_res.loaded.sources,
            &mut env_origins,
        );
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
                        &[],
                        &mut env_origins,
                    );
                }
                ConfigValue::Object(obj) => {
                    if let Some(ConfigValue::Array(items)) = obj.get_mut("plugins") {
                        apply_prefixed_env_to_items(
                            items,
                            &env_hash,
                            prefix,
                            &env_res.loaded.sources,
                            &[PathSegment::Key("plugins".to_owned())],
                            &mut env_origins,
                        );
                    }
                }
                _ => {}
            }
        }
        if !cli_overrides.is_empty() {
            apply_cli_overrides_with_origins(
                &mut resolved_value,
                cli_overrides,
                &mut file_origins,
                &mut env_origins,
            );
        }

        Ok(ResolvedConfig {
            value: resolved_value,
            mode,
            file_origins,
            env_origins,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use sync_resolver::{
    ResolvedConfig, build_cli_config_override_patches, env_origins_for_path, lookup_winning_file,
    resolve_config_sync,
};
