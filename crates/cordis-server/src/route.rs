//! O(1) radix-tree router, route parameters, JSON Schema validation, and OpenAPI 3.1.

#[cfg(not(target_arch = "wasm32"))]
use crate::http::decode_percent_lenient;
use crate::http::{JsonValue, to_json_vec};
use crate::protocol::{RouteDescriptor, RouteKind, RoutePatternDescriptor};
use cordis_core::{ValidationError, ValidationIssue};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutePath(String);
impl RoutePath {
    pub fn new(raw: impl AsRef<str>) -> Self {
        let t = raw.as_ref().trim().trim_matches('/');
        Self(if t.is_empty() {
            "/".into()
        } else {
            format!("/{t}")
        })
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
impl RouteParams {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.named.get(key).map(String::as_str)
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct RadixNode {
    stat: HashMap<String, RadixNode>,
    param: Option<Box<RadixNode>>,
    wc: HashSet<u64>,
    ids: HashSet<u64>,
}
#[cfg(not(target_arch = "wasm32"))]
impl RadixNode {
    fn empty(&self) -> bool {
        self.stat.is_empty() && self.param.is_none() && self.wc.is_empty() && self.ids.is_empty()
    }
    fn insert(&mut self, segs: &[&str], id: u64) {
        let Some((&h, rest)) = segs.split_first() else {
            self.ids.insert(id);
            return;
        };
        if h.starts_with('*') {
            self.wc.insert(id);
        } else if h.starts_with(':') {
            self.param.get_or_insert_with(Box::default).insert(rest, id);
        } else {
            self.stat.entry(h.to_owned()).or_default().insert(rest, id);
        }
    }
    fn remove(&mut self, segs: &[&str], id: u64) -> bool {
        let Some((&h, rest)) = segs.split_first() else {
            self.ids.remove(&id);
            return self.empty();
        };
        if h.starts_with('*') {
            self.wc.remove(&id);
        } else if h.starts_with(':') {
            if self.param.as_mut().is_some_and(|c| c.remove(rest, id)) {
                self.param = None;
            }
        } else if self.stat.get_mut(h).is_some_and(|c| c.remove(rest, id)) {
            self.stat.remove(h);
        }
        self.empty()
    }
    fn match_into(
        &self,
        segs: &[&str],
        cap: &mut Vec<String>,
        out: &mut Vec<(u64, Vec<String>, Option<String>)>,
    ) {
        let Some((&h, rest)) = segs.split_first() else {
            for &id in &self.ids {
                out.push((id, cap.clone(), None));
            }
            for &id in &self.wc {
                out.push((id, cap.clone(), Some(String::new())));
            }
            return;
        };
        if let Some(c) = self.stat.get(h) {
            c.match_into(rest, cap, out);
        }
        if let Some(ref c) = self.param {
            cap.push(decode_percent_lenient(h));
            c.match_into(rest, cap, out);
            cap.pop();
        }
        if !self.wc.is_empty() {
            let v = decode_percent_lenient(&segs.join("/"));
            for &id in &self.wc {
                out.push((id, cap.clone(), Some(v.clone())));
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct RouteIndex {
    radix: RadixNode,
    routes: HashMap<u64, (String, Vec<String>, Option<String>)>,
}
#[cfg(not(target_arch = "wasm32"))]
impl RouteIndex {
    fn segs(norm: &str) -> Vec<&str> {
        norm.split('/').filter(|s| !s.is_empty()).collect()
    }
    pub fn insert(&mut self, id: u64, pattern: &str) {
        let norm = RoutePath::new(pattern).0;
        let segs = Self::segs(&norm);
        let (mut params, mut wc) = (Vec::new(), None);
        for &s in &segs {
            if let Some(w) = s.strip_prefix('*') {
                wc = (!w.is_empty()).then(|| w.to_owned());
                break;
            }
            if let Some(p) = s.strip_prefix(':') {
                params.push(p.to_owned());
            }
        }
        self.radix.insert(&segs, id);
        self.routes.insert(id, (norm, params, wc));
    }
    pub fn remove(&mut self, id: u64) {
        if let Some((pat, _, _)) = self.routes.remove(&id) {
            self.radix.remove(&Self::segs(&pat), id);
        }
    }
    pub fn match_all(&self, path: &str) -> Vec<(u64, RouteParams)> {
        let (norm, mut raw, mut cap) = (RoutePath::new(path).0, Vec::new(), Vec::new());
        self.radix
            .match_into(&Self::segs(&norm), &mut cap, &mut raw);
        raw.sort_by_key(|x| x.0);
        raw.into_iter()
            .filter_map(|(id, vals, wc)| {
                let (_, pnames, wname) = self.routes.get(&id)?;
                let mut named: BTreeMap<_, _> = pnames.iter().cloned().zip(vals).collect();
                if let (Some(wn), Some(wv)) = (wname, &wc) {
                    named.insert(wn.clone(), wv.clone());
                }
                Some((
                    id,
                    RouteParams {
                        named,
                        wildcard: wc,
                    },
                ))
            })
            .collect()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct PrefixNode {
    children: HashMap<String, PrefixNode>,
    ids: BTreeSet<u64>,
}
#[cfg(not(target_arch = "wasm32"))]
impl PrefixNode {
    fn empty(&self) -> bool {
        self.children.is_empty() && self.ids.is_empty()
    }
    fn insert(&mut self, segs: &[&str], id: u64) {
        match segs.split_first() {
            Some((&h, rest)) => self
                .children
                .entry(h.to_owned())
                .or_default()
                .insert(rest, id),
            None => _ = self.ids.insert(id),
        }
    }
    fn remove(&mut self, segs: &[String], id: u64) -> bool {
        match segs.split_first() {
            Some((h, rest)) => {
                if self.children.get_mut(h).is_some_and(|c| c.remove(rest, id)) {
                    self.children.remove(h);
                }
            }
            None => _ = self.ids.remove(&id),
        }
        self.empty()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct PrefixIndex {
    root: PrefixNode,
    entries: HashMap<u64, Vec<String>>,
}
#[cfg(not(target_arch = "wasm32"))]
impl PrefixIndex {
    pub fn insert(&mut self, id: u64, prefix: &str) {
        let norm = RoutePath::new(prefix).0;
        let segs = RouteIndex::segs(&norm);
        self.root.insert(&segs, id);
        self.entries
            .insert(id, segs.into_iter().map(str::to_owned).collect());
    }
    pub fn remove(&mut self, id: u64) {
        if let Some(segs) = self.entries.remove(&id) {
            self.root.remove(&segs, id);
        }
    }
    pub fn match_longest_first(&self, path: &str) -> Vec<u64> {
        let norm = RoutePath::new(path).0;
        let mut chain = Vec::new();
        let mut node = &self.root;
        chain.push(&node.ids);
        for seg in RouteIndex::segs(&norm) {
            let Some(next) = node.children.get(seg) else {
                break;
            };
            node = next;
            chain.push(&node.ids);
        }
        let mut out = Vec::new();
        for ids in chain.into_iter().rev() {
            out.extend(ids.iter().rev().copied());
        }
        out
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

fn push_err(out: &mut Vec<ValidationIssue>, p: &str, msg: &str) {
    out.push(ValidationIssue::with_path(
        msg,
        (!p.is_empty()).then(|| p.to_owned()).into_iter().collect(),
    ));
}

impl SchemaType {
    pub fn validate(&self, val: &JsonValue, p: &str, out: &mut Vec<ValidationIssue>) {
        match self {
            Self::Any => {}
            Self::Boolean if !val.is_boolean() => push_err(out, p, "expected boolean"),
            Self::Boolean => {}
            Self::String {
                min_length,
                max_length,
                enum_values,
            } => {
                let Some(s) = val.as_str() else {
                    return push_err(out, p, "expected string");
                };
                let n = s.chars().count();
                if min_length.is_some_and(|m| n < m) {
                    push_err(out, p, "below minimum");
                }
                if max_length.is_some_and(|m| n > m) {
                    push_err(out, p, "above maximum");
                }
                if enum_values
                    .as_ref()
                    .is_some_and(|vs| !vs.iter().any(|v| v == s))
                {
                    push_err(out, p, "value not in enum");
                }
            }
            Self::Number {
                integer,
                minimum,
                maximum,
            } => {
                let n = if *integer {
                    val.as_i64().map(|x| x as f64)
                } else {
                    val.as_f64()
                };
                let Some(n) = n else {
                    return push_err(
                        out,
                        p,
                        if *integer {
                            "expected integer"
                        } else {
                            "expected number"
                        },
                    );
                };
                if minimum.is_some_and(|m| n < m) {
                    push_err(out, p, "below minimum");
                }
                if maximum.is_some_and(|m| n > m) {
                    push_err(out, p, "above maximum");
                }
            }
            Self::Array(items) => match val.as_array() {
                Some(a) => a
                    .iter()
                    .enumerate()
                    .for_each(|(i, x)| items.validate(x, &format!("{p}[{i}]"), out)),
                None => push_err(out, p, "expected array"),
            },
            Self::Object {
                properties,
                required,
                additional_properties,
            } => {
                let Some(obj) = val.as_object() else {
                    return push_err(out, p, "expected object");
                };
                for r in required.iter().filter(|r| !obj.contains_key(r.as_str())) {
                    push_err(out, &format!("{p}.{r}"), "missing required property");
                }
                for (k, v) in obj {
                    if let Some(ps) = properties.get(k) {
                        ps.validate(v, &format!("{p}.{k}"), out);
                    } else if !*additional_properties {
                        push_err(out, &format!("{p}.{k}"), "additional property not allowed");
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
        let RouteKind::Http { ref method } = r.kind;
        let schema = r.options.schema.as_ref();
        if schema.is_some_and(|s| s.hidden) {
            continue;
        }
        let RoutePatternDescriptor::Pattern {
            ref full_pattern, ..
        } = r.pattern;
        let p = full_pattern
            .split('/')
            .map(|s| {
                if let Some(n) = s.strip_prefix(':') {
                    format!("{{{n}}}")
                } else if let Some(w) = s.strip_prefix('*') {
                    format!("{{{}}}", if w.is_empty() { "wildcard" } else { w })
                } else {
                    s.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        let mut op = BTreeMap::from([("responses", json!({ "200": { "description": "OK" } }))]);
        if let Some(s) = schema {
            if let Some(ref v) = s.summary {
                op.insert("summary", json!(v));
            }
            if let Some(ref v) = s.description {
                op.insert("description", json!(v));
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
        let m = if method == "all" { "get" } else { method };
        paths
            .entry(if p.is_empty() { "/".into() } else { p })
            .or_default()
            .insert(m.to_owned(), json!(op));
    }
    to_json_vec(&json!({ "openapi": "3.1.0", "info": info, "paths": paths }))
}
