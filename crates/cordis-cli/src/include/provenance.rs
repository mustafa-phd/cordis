use std::collections::HashMap;

use cordis_spec::value::{ConfigObject, ConfigValue};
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

const DECL_RESERVED_FIELDS: &[&str] = &[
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
