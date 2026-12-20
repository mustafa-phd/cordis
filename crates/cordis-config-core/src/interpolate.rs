use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::value::{ConfigValue, PathSegment, SourceLocation};

/// A single interpolation error with the failing variable key, config path, and optional source location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpolationIssue {
    pub key: String,
    pub path: Vec<PathSegment>,
    pub message: String,
    pub location: Option<SourceLocation>,
}

/// Response returned by [`interpolate_env`], containing the interpolated value tree and any
/// aggregated interpolation errors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterpolateEnvResponse {
    pub value: ConfigValue,
    pub issues: Vec<InterpolationIssue>,
}

/// Declaratively interpolates `${VAR}`, `${VAR:-default}`, `${VAR:?message}`, and `$${LITERAL}`
/// across all `ConfigValue::String` nodes in `value`, recursing into `Array` and `Object` while
/// skipping `ConfigValue::RawValue` and leaving `ConfigValue::JsExpr` untouched.
///
/// Missing or failing variables are aggregated into `issues` with their config path and without
/// ever including secret environment values in error messages.
pub fn interpolate_env(
    value: &ConfigValue,
    env: &BTreeMap<String, String>,
    base_path: &[PathSegment],
) -> InterpolateEnvResponse {
    let mut path = base_path.to_vec();
    let mut issues = Vec::new();
    let out = interpolate_node(value, env, &mut path, &mut issues);
    InterpolateEnvResponse { value: out, issues }
}

fn interpolate_node(
    value: &ConfigValue,
    env: &BTreeMap<String, String>,
    path: &mut Vec<PathSegment>,
    issues: &mut Vec<InterpolationIssue>,
) -> ConfigValue {
    match value {
        ConfigValue::String(s) => {
            if !s.as_bytes().contains(&b'$') {
                return ConfigValue::String(s.clone());
            }
            let rendered = interpolate_string(s, env, path, issues);
            ConfigValue::String(rendered)
        }
        ConfigValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                path.push(PathSegment::Index(idx));
                out.push(interpolate_node(item, env, path, issues));
                path.pop();
            }
            ConfigValue::Array(out)
        }
        ConfigValue::Object(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                path.push(PathSegment::Key(k.clone()));
                let interpolated = interpolate_node(v, env, path, issues);
                path.pop();
                out.push((k.clone(), interpolated));
            }
            ConfigValue::Object(out)
        }
        // RawValue is explicitly skipped (no interpolation on any nested strings).
        ConfigValue::RawValue(_) => value.clone(),
        // JsExpr and all primitive/opaque variants are left untouched.
        ConfigValue::Null
        | ConfigValue::Bool(_)
        | ConfigValue::Int(_)
        | ConfigValue::Float(_)
        | ConfigValue::JsExpr(_)
        | ConfigValue::Opaque(_) => value.clone(),
    }
}

fn interpolate_string(
    input: &str,
    env: &BTreeMap<String, String>,
    path: &[PathSegment],
    issues: &mut Vec<InterpolationIssue>,
) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] != b'$' {
            let start = i;
            i += 1;
            while i < len && bytes[i] != b'$' {
                i += 1;
            }
            out.push_str(&input[start..i]);
            continue;
        }

        // Escaped literal: `$${...}` -> `${...}` without interpolation.
        if i + 2 < len && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
            out.push_str("${");
            i += 3;
            continue;
        }

        // Braced expression: `${VAR}`, `${VAR:-default}`, `${VAR:?message}`.
        if i + 1 < len && bytes[i + 1] == b'{' {
            if let Some(close) = find_matching_brace(bytes, i + 2) {
                let expr = &input[i + 2..close];
                if let Some(resolved) = resolve_braced_expr(expr, env, path, issues) {
                    out.push_str(&resolved);
                    i = close + 1;
                    continue;
                }
            }
        }

        out.push('$');
        i += 1;
    }

    out
}

/// Finds the matching `}` for an opening `${`, tracking nested `${...}` expressions.
fn find_matching_brace(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_valid_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Resolves a `${...}` body. Returns `None` if the syntax is not a valid variable reference
/// (in which case the caller preserves the literal text).
fn resolve_braced_expr(
    expr: &str,
    env: &BTreeMap<String, String>,
    path: &[PathSegment],
    issues: &mut Vec<InterpolationIssue>,
) -> Option<String> {
    let bytes = expr.as_bytes();
    let mut op_pos: Option<(usize, u8)> = None;
    for idx in 0..bytes.len() {
        if bytes[idx] == b':' && idx + 1 < bytes.len() {
            let next = bytes[idx + 1];
            if next == b'-' || next == b'?' {
                op_pos = Some((idx, next));
                break;
            }
        }
    }

    match op_pos {
        Some((pos, b'-')) => {
            let var_name = &expr[..pos];
            if !is_valid_var_name(var_name) {
                return None;
            }
            let default_raw = &expr[pos + 2..];
            match env.get(var_name) {
                Some(val) if !val.is_empty() => Some(val.clone()),
                _ => {
                    if default_raw.as_bytes().contains(&b'$') {
                        Some(interpolate_string(default_raw, env, path, issues))
                    } else {
                        Some(default_raw.to_string())
                    }
                }
            }
        }
        Some((pos, b'?')) => {
            let var_name = &expr[..pos];
            if !is_valid_var_name(var_name) {
                return None;
            }
            let custom_msg = &expr[pos + 2..];
            match env.get(var_name) {
                Some(val) if !val.is_empty() => Some(val.clone()),
                _ => {
                    let message = if custom_msg.is_empty() {
                        format!("missing or empty required environment variable {var_name}")
                    } else {
                        format!("missing required environment variable {var_name}: {custom_msg}")
                    };
                    issues.push(InterpolationIssue {
                        key: var_name.to_string(),
                        path: path.to_vec(),
                        message,
                        location: None,
                    });
                    Some(String::new())
                }
            }
        }
        None => {
            if !is_valid_var_name(expr) {
                return None;
            }
            match env.get(expr) {
                Some(val) => Some(val.clone()),
                None => {
                    issues.push(InterpolationIssue {
                        key: expr.to_string(),
                        path: path.to_vec(),
                        message: format!("missing environment variable {expr}"),
                        location: None,
                    });
                    Some(String::new())
                }
            }
        }
        _ => None,
    }
}
