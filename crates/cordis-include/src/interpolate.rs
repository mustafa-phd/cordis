use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use cordis_spec::value::{ConfigValue, PathSegment, SourceLocation};

/// Maximum recursion depth allowed while interpolating environment variables across
/// nested `ConfigValue` trees and nested `${VAR:-default}` fallback expressions.
pub const MAX_INTERPOLATION_DEPTH: usize = 64;

const DEPTH_LIMIT_MESSAGE: &str = "interpolation recursion depth limit exceeded";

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

/// Abstraction over key-value environment maps for environment variable interpolation.
pub trait EnvLookup {
    /// Looks up the value of an environment variable by `key`.
    fn get_var(&self, key: &str) -> Option<&str>;
}

impl EnvLookup for BTreeMap<String, String> {
    #[inline]
    fn get_var(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl EnvLookup for HashMap<String, String> {
    #[inline]
    fn get_var(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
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
    interpolate_env_with(value, env, base_path)
}

/// Declaratively interpolates `${VAR}`, `${VAR:-default}`, `${VAR:?message}`, and `$${LITERAL}`
/// using O(1) `HashMap` lookups while preserving the same semantics as [`interpolate_env`].
pub fn interpolate_env_map(
    value: &ConfigValue,
    env: &HashMap<String, String>,
    base_path: &[PathSegment],
) -> InterpolateEnvResponse {
    interpolate_env_with(value, env, base_path)
}

/// Generic environment interpolation over any [`EnvLookup`] map.
pub fn interpolate_env_with<E: EnvLookup>(
    value: &ConfigValue,
    env: &E,
    base_path: &[PathSegment],
) -> InterpolateEnvResponse {
    let mut path = base_path.to_vec();
    let mut issues = Vec::new();
    let out = interpolate_node(value, env, &mut path, &mut issues, 0);
    InterpolateEnvResponse { value: out, issues }
}

/// Interpolates a top-level slice of declaration `ConfigValue` items directly without
/// cloning into a temporary `ConfigValue::Array`, matching `interpolate_env(&ConfigValue::Array(..), ..)`
/// path indices (`$[0]...`) and recursion depth semantics.
pub(crate) fn interpolate_env_items<E: EnvLookup>(
    items: &[ConfigValue],
    env: &E,
    base_path: &[PathSegment],
) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
    let mut path = base_path.to_vec();
    let mut issues = Vec::new();
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        path.push(PathSegment::Index(idx));
        out.push(interpolate_node(item, env, &mut path, &mut issues, 1));
        path.pop();
    }
    (out, issues)
}

fn push_depth_limit_issue(key: String, path: &[PathSegment], issues: &mut Vec<InterpolationIssue>) {
    issues.push(InterpolationIssue {
        key,
        path: path.to_vec(),
        message: DEPTH_LIMIT_MESSAGE.to_string(),
        location: None,
    });
}

fn interpolate_node<E: EnvLookup>(
    value: &ConfigValue,
    env: &E,
    path: &mut Vec<PathSegment>,
    issues: &mut Vec<InterpolationIssue>,
    depth: usize,
) -> ConfigValue {
    if depth >= MAX_INTERPOLATION_DEPTH {
        push_depth_limit_issue(String::new(), path, issues);
        return ConfigValue::Null;
    }

    match value {
        ConfigValue::String(s) => {
            if !s.as_bytes().contains(&b'$') {
                return ConfigValue::String(s.clone());
            }
            let rendered = interpolate_string(s, env, path, issues, depth);
            ConfigValue::String(rendered)
        }
        ConfigValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                path.push(PathSegment::Index(idx));
                out.push(interpolate_node(item, env, path, issues, depth + 1));
                path.pop();
            }
            ConfigValue::Array(out)
        }
        ConfigValue::Object(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                path.push(PathSegment::Key(k.clone()));
                let interpolated = interpolate_node(v, env, path, issues, depth + 1);
                path.pop();
                out.push((k.clone(), interpolated));
            }
            ConfigValue::object(out)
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

/// Precomputes matching `}` positions for `${` openings in a single O(N) pass so
/// deeply nested or unclosed `${...` sequences never trigger quadratic rescanning.
fn build_brace_matches(bytes: &[u8]) -> HashMap<usize, usize> {
    let mut stack: Vec<usize> = Vec::new();
    let mut matches: HashMap<usize, usize> = HashMap::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            stack.push(i);
            i += 2;
            continue;
        }
        if bytes[i] == b'}'
            && let Some(open) = stack.pop()
        {
            matches.insert(open, i);
        }
        i += 1;
    }
    matches
}

struct StringInterpolator<'a, E: EnvLookup> {
    input: &'a str,
    brace_matches: HashMap<usize, usize>,
    env: &'a E,
    path: &'a [PathSegment],
    issues: &'a mut Vec<InterpolationIssue>,
}

impl<'a, E: EnvLookup> StringInterpolator<'a, E> {
    fn interpolate_range(&mut self, start: usize, end: usize, depth: usize) -> String {
        if depth >= MAX_INTERPOLATION_DEPTH {
            push_depth_limit_issue(String::new(), self.path, self.issues);
            return String::new();
        }

        let bytes = self.input.as_bytes();
        let mut out = String::with_capacity(end.saturating_sub(start));
        let mut i = start;

        while i < end {
            if bytes[i] != b'$' {
                let chunk_start = i;
                i += 1;
                while i < end && bytes[i] != b'$' {
                    i += 1;
                }
                out.push_str(&self.input[chunk_start..i]);
                continue;
            }

            // Escaped literal: `$${...}` -> `${...}` without interpolation.
            if i + 2 < end && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
                out.push_str("${");
                i += 3;
                continue;
            }

            // Braced expression: `${VAR}`, `${VAR:-default}`, `${VAR:?message}`.
            if i + 1 < end
                && bytes[i + 1] == b'{'
                && let Some(&close) = self.brace_matches.get(&i)
                && close < end
                && let Some(resolved) = self.resolve_braced_expr(i + 2, close, depth)
            {
                out.push_str(&resolved);
                i = close + 1;
                continue;
            }

            out.push('$');
            i += 1;
        }

        out
    }

    /// Resolves a `${...}` body. Returns `None` if the syntax is not a valid variable reference
    /// (in which case the caller preserves the literal text).
    fn resolve_braced_expr(
        &mut self,
        expr_start: usize,
        expr_end: usize,
        depth: usize,
    ) -> Option<String> {
        let expr = &self.input[expr_start..expr_end];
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
                let default_start = expr_start + pos + 2;
                let default_raw = &self.input[default_start..expr_end];
                match self.env.get_var(var_name) {
                    Some(val) if !val.is_empty() => Some(val.to_owned()),
                    _ => {
                        if default_raw.as_bytes().contains(&b'$') {
                            if depth + 1 >= MAX_INTERPOLATION_DEPTH {
                                push_depth_limit_issue(
                                    var_name.to_string(),
                                    self.path,
                                    self.issues,
                                );
                                return Some(String::new());
                            }
                            Some(self.interpolate_range(default_start, expr_end, depth + 1))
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
                match self.env.get_var(var_name) {
                    Some(val) if !val.is_empty() => Some(val.to_owned()),
                    _ => {
                        let message = if custom_msg.is_empty() {
                            format!("missing or empty required environment variable {var_name}")
                        } else {
                            format!(
                                "missing required environment variable {var_name}: {custom_msg}"
                            )
                        };
                        self.issues.push(InterpolationIssue {
                            key: var_name.to_string(),
                            path: self.path.to_vec(),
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
                match self.env.get_var(expr) {
                    Some(val) => Some(val.to_owned()),
                    None => {
                        self.issues.push(InterpolationIssue {
                            key: expr.to_string(),
                            path: self.path.to_vec(),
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
}

fn interpolate_string<E: EnvLookup>(
    input: &str,
    env: &E,
    path: &[PathSegment],
    issues: &mut Vec<InterpolationIssue>,
    depth: usize,
) -> String {
    if depth >= MAX_INTERPOLATION_DEPTH {
        push_depth_limit_issue(String::new(), path, issues);
        return String::new();
    }
    let mut interpolator = StringInterpolator {
        input,
        brace_matches: build_brace_matches(input.as_bytes()),
        env,
        path,
        issues,
    };
    interpolator.interpolate_range(0, input.len(), depth)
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
