use std::collections::{BTreeMap, HashMap};

use crate::SourceLocation;
use cordis_spec::value::{ConfigValue, PathSegment};
use serde::{Deserialize, Serialize};

pub const MAX_INTERPOLATION_DEPTH: usize = 64;
const DEPTH_MSG: &str = "interpolation recursion depth limit exceeded";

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
    fn get_var(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}
impl EnvLookup for HashMap<String, String> {
    fn get_var(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

pub fn interpolate_env(
    v: &ConfigValue,
    env: &BTreeMap<String, String>,
    base: &[PathSegment],
) -> InterpolateEnvResponse {
    interpolate_env_with(v, env, base)
}
pub fn interpolate_env_with<E: EnvLookup>(
    v: &ConfigValue,
    env: &E,
    base: &[PathSegment],
) -> InterpolateEnvResponse {
    let (mut path, mut issues) = (base.to_vec(), Vec::new());
    let value = walk(v, env, &mut path, &mut issues, 0);
    InterpolateEnvResponse { value, issues }
}
pub(crate) fn interpolate_env_items<E: EnvLookup>(
    items: &[ConfigValue],
    env: &E,
    base: &[PathSegment],
) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
    let r = interpolate_env_with(&ConfigValue::Array(items.to_vec()), env, base);
    match r.value {
        ConfigValue::Array(out) => (out, r.issues),
        _ => (Vec::new(), r.issues),
    }
}

fn push_issue(
    issues: &mut Vec<InterpolationIssue>,
    key: &str,
    path: &[PathSegment],
    msg: impl Into<String>,
) {
    issues.push(InterpolationIssue {
        key: key.to_owned(),
        path: path.to_vec(),
        message: msg.into(),
        location: None,
    });
}

fn walk<E: EnvLookup>(
    v: &ConfigValue,
    env: &E,
    path: &mut Vec<PathSegment>,
    issues: &mut Vec<InterpolationIssue>,
    depth: usize,
) -> ConfigValue {
    if depth >= MAX_INTERPOLATION_DEPTH {
        push_issue(issues, "", path, DEPTH_MSG);
        return ConfigValue::Null;
    }
    match v {
        ConfigValue::String(s) if s.as_bytes().contains(&b'$') => {
            let (mut braces, mut st, bytes, mut i) = (HashMap::new(), Vec::new(), s.as_bytes(), 0);
            while i < bytes.len() {
                if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
                    st.push(i);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'}'
                    && let Some(open) = st.pop()
                {
                    braces.insert(open, i);
                }
                i += 1;
            }
            let mut interp = Interp {
                input: s,
                braces,
                env,
                path,
                issues,
            };
            ConfigValue::String(interp.run(0, s.len(), depth))
        }
        ConfigValue::Array(items) => ConfigValue::Array(
            items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    path.push(PathSegment::Index(idx));
                    let val = walk(item, env, path, issues, depth + 1);
                    path.pop();
                    val
                })
                .collect(),
        ),
        ConfigValue::Object(entries) => ConfigValue::object(
            entries
                .iter()
                .map(|(k, v)| {
                    path.push(PathSegment::Key(k.clone()));
                    let val = walk(v, env, path, issues, depth + 1);
                    path.pop();
                    (k.clone(), val)
                })
                .collect::<Vec<_>>(),
        ),
        _ => v.clone(),
    }
}

struct Interp<'a, E: EnvLookup> {
    input: &'a str,
    braces: HashMap<usize, usize>,
    env: &'a E,
    path: &'a [PathSegment],
    issues: &'a mut Vec<InterpolationIssue>,
}

impl<E: EnvLookup> Interp<'_, E> {
    fn run(&mut self, start: usize, end: usize, depth: usize) -> String {
        if depth >= MAX_INTERPOLATION_DEPTH {
            push_issue(self.issues, "", self.path, DEPTH_MSG);
            return String::new();
        }
        let bytes = self.input.as_bytes();
        let (mut out, mut i) = (String::with_capacity(end.saturating_sub(start)), start);
        while i < end {
            if bytes[i] != b'$' {
                let s = i;
                while i < end && bytes[i] != b'$' {
                    i += 1;
                }
                out.push_str(&self.input[s..i]);
            } else if i + 2 < end && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
                out.push_str("${");
                i += 3;
            } else if i + 1 < end
                && bytes[i + 1] == b'{'
                && let Some(&close) = self.braces.get(&i)
                && close < end
                && let Some(resolved) = self.resolve(i + 2, close, depth)
            {
                out.push_str(&resolved);
                i = close + 1;
            } else {
                out.push('$');
                i += 1;
            }
        }
        out
    }

    fn resolve(&mut self, start: usize, end: usize, depth: usize) -> Option<String> {
        let expr = &self.input[start..end];
        let b = expr.as_bytes();
        let op = b
            .windows(2)
            .position(|w| w[0] == b':' && (w[1] == b'-' || w[1] == b'?'))
            .map(|p| (p, b[p + 1]));
        match op {
            Some((pos, kind)) if is_var(&expr[..pos]) => {
                let var = &expr[..pos];
                if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
                    return Some(v.to_owned());
                }
                if kind == b'-' {
                    let def_raw = &self.input[start + pos + 2..end];
                    if def_raw.as_bytes().contains(&b'$') {
                        Some(self.run(start + pos + 2, end, depth + 1))
                    } else {
                        Some(def_raw.to_owned())
                    }
                } else {
                    let custom = &expr[pos + 2..];
                    let msg = if custom.is_empty() {
                        format!("missing or empty required environment variable {var}")
                    } else {
                        format!("missing required environment variable {var}: {custom}")
                    };
                    push_issue(self.issues, var, self.path, msg);
                    Some(String::new())
                }
            }
            None if is_var(expr) => match self.env.get_var(expr) {
                Some(v) => Some(v.to_owned()),
                None => {
                    let msg = format!("missing environment variable {expr}");
                    push_issue(self.issues, expr, self.path, msg);
                    Some(String::new())
                }
            },
            _ => None,
        }
    }
}

fn is_var(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}
