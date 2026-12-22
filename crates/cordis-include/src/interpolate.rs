use std::collections::{BTreeMap, HashMap};

use crate::SourceLocation;
use cordis_spec::value::{ConfigValue, PathSegment};
use serde::{Deserialize, Serialize};

pub const MAX_INTERPOLATION_DEPTH: usize = 64;
const DEPTH_LIMIT_MESSAGE: &str = "interpolation recursion depth limit exceeded";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpolationIssue {
    pub key: String,
    pub path: Vec<PathSegment>,
    pub message: String,
    pub location: Option<SourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterpolateEnvResponse {
    pub value: ConfigValue,
    pub issues: Vec<InterpolationIssue>,
}

pub trait EnvLookup {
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

pub fn interpolate_env(
    value: &ConfigValue,
    env: &BTreeMap<String, String>,
    base_path: &[PathSegment],
) -> InterpolateEnvResponse {
    interpolate_env_with(value, env, base_path)
}

pub fn interpolate_env_map(
    value: &ConfigValue,
    env: &HashMap<String, String>,
    base_path: &[PathSegment],
) -> InterpolateEnvResponse {
    interpolate_env_with(value, env, base_path)
}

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

fn push_issue(
    issues: &mut Vec<InterpolationIssue>,
    key: String,
    path: &[PathSegment],
    message: String,
) {
    issues.push(InterpolationIssue {
        key,
        path: path.to_vec(),
        message,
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
        push_issue(issues, String::new(), path, DEPTH_LIMIT_MESSAGE.to_owned());
        return ConfigValue::Null;
    }
    match value {
        ConfigValue::String(s) if s.as_bytes().contains(&b'$') => {
            let mut interp = StringInterpolator {
                input: s,
                brace_matches: build_brace_matches(s.as_bytes()),
                env,
                path,
                issues,
            };
            ConfigValue::String(interp.interpolate_range(0, s.len(), depth))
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
                let val = interpolate_node(v, env, path, issues, depth + 1);
                path.pop();
                out.push((k.clone(), val));
            }
            ConfigValue::object(out)
        }
        _ => value.clone(),
    }
}

fn build_brace_matches(bytes: &[u8]) -> HashMap<usize, usize> {
    let mut stack = Vec::new();
    let mut matches = HashMap::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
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

impl<E: EnvLookup> StringInterpolator<'_, E> {
    fn interpolate_range(&mut self, start: usize, end: usize, depth: usize) -> String {
        if depth >= MAX_INTERPOLATION_DEPTH {
            push_issue(
                self.issues,
                String::new(),
                self.path,
                DEPTH_LIMIT_MESSAGE.to_owned(),
            );
            return String::new();
        }
        let bytes = self.input.as_bytes();
        let mut out = String::with_capacity(end.saturating_sub(start));
        let mut i = start;
        while i < end {
            if bytes[i] != b'$' {
                let s = i;
                while i < end && bytes[i] != b'$' {
                    i += 1;
                }
                out.push_str(&self.input[s..i]);
                continue;
            }
            if i + 2 < end && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
                out.push_str("${");
                i += 3;
                continue;
            }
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

    fn resolve_braced_expr(
        &mut self,
        expr_start: usize,
        expr_end: usize,
        depth: usize,
    ) -> Option<String> {
        let expr = &self.input[expr_start..expr_end];
        let bytes = expr.as_bytes();
        let op_pos = bytes
            .windows(2)
            .position(|w| w[0] == b':' && (w[1] == b'-' || w[1] == b'?'))
            .map(|p| (p, bytes[p + 1]));

        match op_pos {
            Some((pos, b'-')) => {
                let var = &expr[..pos];
                if !is_valid_var_name(var) {
                    return None;
                }
                let def_start = expr_start + pos + 2;
                let def_raw = &self.input[def_start..expr_end];
                match self.env.get_var(var) {
                    Some(v) if !v.is_empty() => Some(v.to_owned()),
                    _ if def_raw.as_bytes().contains(&b'$') => {
                        if depth + 1 >= MAX_INTERPOLATION_DEPTH {
                            push_issue(
                                self.issues,
                                var.to_owned(),
                                self.path,
                                DEPTH_LIMIT_MESSAGE.to_owned(),
                            );
                            return Some(String::new());
                        }
                        Some(self.interpolate_range(def_start, expr_end, depth + 1))
                    }
                    _ => Some(def_raw.to_owned()),
                }
            }
            Some((pos, b'?')) => {
                let var = &expr[..pos];
                if !is_valid_var_name(var) {
                    return None;
                }
                match self.env.get_var(var) {
                    Some(v) if !v.is_empty() => Some(v.to_owned()),
                    _ => {
                        let custom = &expr[pos + 2..];
                        let msg = if custom.is_empty() {
                            format!("missing or empty required environment variable {var}")
                        } else {
                            format!("missing required environment variable {var}: {custom}")
                        };
                        push_issue(self.issues, var.to_owned(), self.path, msg);
                        Some(String::new())
                    }
                }
            }
            None => {
                if !is_valid_var_name(expr) {
                    return None;
                }
                match self.env.get_var(expr) {
                    Some(v) => Some(v.to_owned()),
                    None => {
                        push_issue(
                            self.issues,
                            expr.to_owned(),
                            self.path,
                            format!("missing environment variable {expr}"),
                        );
                        Some(String::new())
                    }
                }
            }
            _ => None,
        }
    }
}

fn is_valid_var_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}
