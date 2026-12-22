//! O(1) radix-tree router, route parameters, JSON Schema validation, and OpenAPI 3.1.

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;

use cordis_core::{ValidationError, ValidationIssue};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[cfg(not(target_arch = "wasm32"))]
use crate::http::decode_percent_lenient;
use crate::http::{JsonValue, to_json_vec};
use crate::protocol::{RouteDescriptor, RouteKind, RoutePatternDescriptor};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutePath(String);
impl RoutePath {
    pub fn new(raw: impl AsRef<str>) -> Self {
        let mut s = raw.as_ref().trim().to_owned();
        if !s.starts_with('/') {
            s.insert(0, '/');
        }
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        Self(s)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl From<&str> for RoutePath {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}
impl From<String> for RoutePath {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
    pub named: BTreeMap<String, String>,
    pub wildcard: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct RadixNode {
    stat: HashMap<String, RadixNode>,
    param: Option<Box<RadixNode>>,
    wc: Vec<u64>,
    ids: Vec<u64>,
}
#[cfg(not(target_arch = "wasm32"))]
impl RadixNode {
    fn is_empty(&self) -> bool {
        self.stat.is_empty() && self.param.is_none() && self.wc.is_empty() && self.ids.is_empty()
    }
    fn insert(&mut self, segs: &[&str], id: u64) {
        let Some((&h, rest)) = segs.split_first() else {
            self.ids.push(id);
            return;
        };
        if h.starts_with('*') {
            self.wc.push(id);
        } else if h.starts_with(':') {
            self.param.get_or_insert_with(Box::default).insert(rest, id);
        } else {
            self.stat.entry(h.to_owned()).or_default().insert(rest, id);
        }
    }
    fn remove(&mut self, segs: &[&str], id: u64) -> bool {
        let Some((&h, rest)) = segs.split_first() else {
            self.ids.retain(|&r| r != id);
            return self.is_empty();
        };
        if h.starts_with('*') {
            self.wc.retain(|&r| r != id);
        } else if h.starts_with(':') {
            if let Some(c) = &mut self.param
                && c.remove(rest, id)
            {
                self.param = None;
            }
        } else if let Some(c) = self.stat.get_mut(h)
            && c.remove(rest, id)
        {
            self.stat.remove(h);
        }
        self.is_empty()
    }
    fn match_into(
        &self,
        segs: &[&str],
        captured: &mut Vec<String>,
        out: &mut Vec<(u64, Vec<String>, Option<String>)>,
    ) {
        let Some((&h, rest)) = segs.split_first() else {
            out.extend(self.ids.iter().map(|&id| (id, captured.clone(), None)));
            if !self.wc.is_empty() {
                out.extend(
                    self.wc
                        .iter()
                        .map(|&id| (id, captured.clone(), Some(String::new()))),
                );
            }
            return;
        };
        if let Some(c) = self.stat.get(h) {
            c.match_into(rest, captured, out);
        }
        if let Some(ref c) = self.param {
            captured.push(decode_percent_lenient(h));
            c.match_into(rest, captured, out);
            captured.pop();
        }
        if !self.wc.is_empty() {
            let val = decode_percent_lenient(&segs.join("/"));
            out.extend(
                self.wc
                    .iter()
                    .map(|&id| (id, captured.clone(), Some(val.clone()))),
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct RouteMeta {
    pattern: String,
    param_names: Vec<String>,
    wildcard_name: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct RouteIndex {
    radix: RadixNode,
    routes: HashMap<u64, RouteMeta>,
}
#[cfg(not(target_arch = "wasm32"))]
impl RouteIndex {
    fn segs(norm: &str) -> Vec<&str> {
        norm.trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    }
    pub fn insert(&mut self, id: u64, pattern: &str) {
        let norm = RoutePath::new(pattern).0;
        let segs = Self::segs(&norm);
        let mut param_names = Vec::new();
        let mut wildcard_name = None;
        for &seg in &segs {
            if let Some(w) = seg.strip_prefix('*') {
                if !w.is_empty() {
                    wildcard_name = Some(w.to_owned());
                }
                break;
            } else if let Some(p) = seg.strip_prefix(':') {
                param_names.push(p.to_owned());
            }
        }
        self.radix.insert(&segs, id);
        self.routes.insert(
            id,
            RouteMeta {
                pattern: norm,
                param_names,
                wildcard_name,
            },
        );
    }
    pub fn remove(&mut self, id: u64) {
        if let Some(meta) = self.routes.remove(&id) {
            let _ = self.radix.remove(&Self::segs(&meta.pattern), id);
        }
    }
    pub fn match_all(&self, path: &str) -> Vec<(u64, RouteParams)> {
        let norm = RoutePath::new(path).0;
        let mut raw = Vec::new();
        let mut captured = Vec::new();
        self.radix
            .match_into(&Self::segs(&norm), &mut captured, &mut raw);
        raw.sort_by_key(|(id, _, _)| *id);
        raw.into_iter()
            .filter_map(|(id, vals, wc)| {
                let meta = self.routes.get(&id)?;
                let mut params = RouteParams::default();
                for (name, val) in meta.param_names.iter().zip(vals) {
                    params.named.insert(name.clone(), val);
                }
                if let Some(wc_val) = wc {
                    if let Some(ref wc_name) = meta.wildcard_name {
                        params.named.insert(wc_name.clone(), wc_val.clone());
                    }
                    params.wildcard = Some(wc_val);
                }
                Some((id, params))
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    Any,
    Boolean,
    String {
        min_length: Option<usize>,
        max_length: Option<usize>,
        enum_values: Option<Vec<String>>,
    },
    Number {
        integer: bool,
        minimum: Option<f64>,
        maximum: Option<f64>,
    },
    Array(Box<SchemaType>),
    Object {
        properties: BTreeMap<String, SchemaType>,
        required: Vec<String>,
        additional_properties: bool,
    },
}

fn issue(issues: &mut Vec<ValidationIssue>, p: &str, msg: &str) {
    let path = (!p.is_empty()).then(|| vec![p.to_owned()]);
    issues.push(ValidationIssue::with_path(msg, path.unwrap_or_default()));
}

impl SchemaType {
    pub fn validate(&self, val: &JsonValue, path: &str, issues: &mut Vec<ValidationIssue>) {
        let mut check = |cond: bool, p: &str, msg: &str| {
            if cond {
                issue(issues, p, msg);
            }
        };
        match self {
            Self::Any => {}
            Self::Boolean => check(!val.is_boolean(), path, "expected boolean"),
            Self::String {
                min_length,
                max_length,
                enum_values,
            } => {
                let Some(s) = val.as_str() else {
                    return issue(issues, path, "expected string");
                };
                let len = s.chars().count();
                check(min_length.is_some_and(|m| len < m), path, "below minimum");
                check(max_length.is_some_and(|m| len > m), path, "above maximum");
                check(
                    enum_values
                        .as_ref()
                        .is_some_and(|vs| !vs.iter().any(|v| v == s)),
                    path,
                    "value not in enum",
                );
            }
            Self::Number {
                integer,
                minimum,
                maximum,
            } => {
                let n = if *integer {
                    val.as_i64().map(|n| n as f64)
                } else {
                    val.as_f64()
                };
                let Some(n) = n else {
                    return issue(
                        issues,
                        path,
                        if *integer {
                            "expected integer"
                        } else {
                            "expected number"
                        },
                    );
                };
                check(minimum.is_some_and(|m| n < m), path, "below minimum");
                check(maximum.is_some_and(|m| n > m), path, "above maximum");
            }
            Self::Array(items) => match val.as_array() {
                Some(arr) => arr
                    .iter()
                    .enumerate()
                    .for_each(|(i, it)| items.validate(it, &format!("{path}[{i}]"), issues)),
                None => issue(issues, path, "expected array"),
            },
            Self::Object {
                properties,
                required,
                additional_properties,
            } => {
                let Some(obj) = val.as_object() else {
                    return issue(issues, path, "expected object");
                };
                for req in required
                    .iter()
                    .filter(|req| !obj.iter().any(|(k, _)| k == req.as_str()))
                {
                    issue(
                        issues,
                        &format!("{path}.{req}"),
                        "missing required property",
                    );
                }
                for (k, v) in obj.iter() {
                    if let Some(ps) = properties.get(k) {
                        ps.validate(v, &format!("{path}.{k}"), issues);
                    } else if !*additional_properties {
                        issue(
                            issues,
                            &format!("{path}.{k}"),
                            "additional property not allowed",
                        );
                    }
                }
            }
        }
    }
    fn to_openapi(&self) -> JsonValue {
        match self {
            Self::Any => json!({}),
            Self::Boolean => json!({ "type": "boolean" }),
            Self::String { .. } => json!({ "type": "string" }),
            Self::Number { integer, .. } => {
                json!({ "type": if *integer { "integer" } else { "number" } })
            }
            Self::Array(i) => json!({ "type": "array", "items": i.to_openapi() }),
            Self::Object {
                properties,
                required,
                ..
            } => {
                let props: BTreeMap<_, _> = properties
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.to_openapi()))
                    .collect();
                json!({ "type": "object", "properties": props, "required": required })
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteSchema {
    pub summary: Option<String>,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub hidden: bool,
    pub body: Option<SchemaType>,
}
impl RouteSchema {
    pub fn validate_body(&self, bytes: &[u8]) -> Result<(), ValidationError> {
        let Some(ref schema) = self.body else {
            return Ok(());
        };
        let val: JsonValue = crate::http::from_json_slice(bytes).map_err(|e| {
            ValidationError::new(vec![ValidationIssue::with_path(e, vec!["body".into()])])
        })?;
        let mut issues = Vec::new();
        schema.validate(&val, "body", &mut issues);
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::new(issues))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiInfo {
    pub title: String,
    pub version: String,
}

pub fn build_openapi_document_bytes(
    info: &OpenApiInfo,
    routes: &[RouteDescriptor],
) -> Result<Vec<u8>, String> {
    let mut paths: BTreeMap<String, BTreeMap<String, JsonValue>> = BTreeMap::new();
    for r in routes {
        let RouteKind::Http { ref method } = r.kind else {
            continue;
        };
        let schema = r.options.schema.as_ref();
        if schema.is_some_and(|s| s.hidden) {
            continue;
        }
        let RoutePatternDescriptor::Pattern {
            ref full_pattern, ..
        } = r.pattern;
        let p: String = full_pattern
            .split('/')
            .map(|s| {
                s.strip_prefix(':')
                    .map(|n| format!("{{{n}}}"))
                    .or_else(|| {
                        s.strip_prefix('*')
                            .map(|w| format!("{{{}}}", if w.is_empty() { "wildcard" } else { w }))
                    })
                    .unwrap_or_else(|| s.to_owned())
            })
            .collect::<Vec<_>>()
            .join("/");
        let mut op = BTreeMap::from([("responses", json!({ "200": { "description": "OK" } }))]);
        if let Some(s) = schema {
            for (k, v) in [("summary", &s.summary), ("description", &s.description)] {
                if let Some(v) = v {
                    op.insert(k, json!(v));
                }
            }
            if !s.tags.is_empty() {
                op.insert("tags", json!(s.tags));
            }
            if let Some(ref b) = s.body {
                op.insert(
                    "requestBody",
                    json!({ "content": { "application/json": { "schema": b.to_openapi() } } }),
                );
            }
        }
        paths
            .entry(if p.is_empty() { "/".into() } else { p })
            .or_default()
            .insert(
                if method == "all" {
                    "get".into()
                } else {
                    method.clone()
                },
                json!(op),
            );
    }
    to_json_vec(&json!({ "openapi": "3.1.0", "info": info, "paths": paths }))
}
