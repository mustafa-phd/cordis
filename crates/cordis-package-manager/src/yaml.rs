//! Lightweight YAML 1.2 (and JSON) value parser built on `saphyr-parser`.

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use saphyr_parser::{Event, Parser, ScalarStyle};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

use crate::json;

/// Maximum number of YAML nodes (including alias expansions) allowed per document.
pub const MAX_YAML_NODES: usize = 262_144;

/// Maximum container nesting depth allowed when parsing a YAML document.
pub const MAX_YAML_DEPTH: usize = 128;

/// Ordered YAML mapping backed by a `Vec` for insertion-order iteration and a
/// `HashMap` index for O(1) key lookup and duplicate-key overwrite.
#[derive(Debug, Clone, Default)]
pub struct YamlMap {
    entries: Vec<(String, YamlValue)>,
    index: HashMap<String, usize>,
}

impl YamlMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> &[(String, YamlValue)] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&YamlValue> {
        self.index.get(key).map(|&idx| &self.entries[idx].1)
    }

    /// Insert or overwrite `key` in place at its original index in O(1) amortized time.
    /// Returns `(entry_index, replaced_existing)`.
    pub fn insert(&mut self, key: String, value: YamlValue) -> (usize, bool) {
        if let Some(&idx) = self.index.get(&key) {
            self.entries[idx].1 = value;
            (idx, true)
        } else {
            let idx = self.entries.len();
            self.index.insert(key.clone(), idx);
            self.entries.push((key, value));
            (idx, false)
        }
    }
}

impl PartialEq for YamlMap {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

/// Parsed YAML value preserving mapping key order.
#[derive(Debug, Clone, PartialEq)]
pub enum YamlValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Seq(Vec<YamlValue>),
    Map(YamlMap),
}

impl YamlValue {
    pub fn as_map(&self) -> Option<&[(String, YamlValue)]> {
        match self {
            Self::Map(map) => Some(map.entries()),
            _ => None,
        }
    }

    pub fn as_seq(&self) -> Option<&[YamlValue]> {
        match self {
            Self::Seq(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_usize(&self) -> Option<usize> {
        match self {
            Self::Int(i) if *i >= 0 => usize::try_from(*i).ok(),
            Self::Float(f) if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 => Some(*f as usize),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&YamlValue> {
        match self {
            Self::Map(map) => map.get(key),
            _ => None,
        }
    }

    /// Formats this YAML value as compact RFC 8259 JSON without `serde_json`.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_compact_json(&mut out);
        out
    }

    fn write_compact_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Self::Float(f) => {
                if !f.is_finite() {
                    out.push_str("null");
                } else {
                    let s = f.to_string();
                    out.push_str(&s);
                    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                        out.push_str(".0");
                    }
                }
            }
            Self::String(s) => json::write_escaped_string(s, out),
            Self::Seq(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact_json(out);
                }
                out.push(']');
            }
            Self::Map(map) => {
                out.push('{');
                for (i, (k, v)) in map.entries().iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    json::write_escaped_string(k, out);
                    out.push(':');
                    v.write_compact_json(out);
                }
                out.push('}');
            }
        }
    }

    fn into_key_string(self) -> String {
        match self {
            Self::String(s) => s,
            Self::Int(i) => i.to_string(),
            Self::Float(f) => f.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Null => "null".to_string(),
            other => other.to_json_string(),
        }
    }
}

impl Serialize for YamlValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Int(i) => serializer.serialize_i64(*i),
            Self::Float(f) => {
                if !f.is_finite() {
                    serializer.serialize_unit()
                } else {
                    serializer.serialize_f64(*f)
                }
            }
            Self::String(s) => serializer.serialize_str(s),
            Self::Seq(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Map(map) => {
                let mut ser_map = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map.entries() {
                    ser_map.serialize_entry(k, v)?;
                }
                ser_map.end()
            }
        }
    }
}

/// Error returned when parsing YAML fails.
#[derive(Debug, Clone)]
pub struct YamlParseError(pub String);

impl fmt::Display for YamlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "YAML parse error: {}", self.0)
    }
}

impl std::error::Error for YamlParseError {}

enum Frame {
    Seq {
        items: Vec<YamlValue>,
        anchor: usize,
        node_count: usize,
    },
    Map {
        map: YamlMap,
        entry_nodes: Vec<usize>,
        pending_key: Option<String>,
        anchor: usize,
        node_count: usize,
    },
}

fn charge_nodes(
    total_nodes: &mut usize,
    count: usize,
    max_nodes: usize,
) -> Result<(), YamlParseError> {
    let next = total_nodes.checked_add(count).ok_or_else(|| {
        YamlParseError(format!(
            "YAML document exceeds maximum node limit ({max_nodes})"
        ))
    })?;
    if next > max_nodes {
        return Err(YamlParseError(format!(
            "YAML document exceeds maximum node limit ({max_nodes})"
        )));
    }
    *total_nodes = next;
    Ok(())
}

fn parse_plain_scalar(raw: &str) -> YamlValue {
    match raw {
        "" | "~" | "null" | "Null" | "NULL" => YamlValue::Null,
        "true" | "True" | "TRUE" => YamlValue::Bool(true),
        "false" | "False" | "FALSE" => YamlValue::Bool(false),
        _ => {
            if let Ok(i) = raw.parse::<i64>() {
                return YamlValue::Int(i);
            }
            if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                if let Ok(i) = i64::from_str_radix(hex, 16) {
                    return YamlValue::Int(i);
                }
            }
            if let Some(oct) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
                if let Ok(i) = i64::from_str_radix(oct, 8) {
                    return YamlValue::Int(i);
                }
            }
            if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                if let Ok(f) = raw.parse::<f64>() {
                    if f.is_finite() {
                        return YamlValue::Float(f);
                    }
                }
            }
            YamlValue::String(raw.to_string())
        }
    }
}

fn push_value(
    value: YamlValue,
    val_nodes: usize,
    stack: &mut [Frame],
    root: &mut Option<YamlValue>,
) -> Result<(), YamlParseError> {
    if let Some(frame) = stack.last_mut() {
        match frame {
            Frame::Seq {
                items, node_count, ..
            } => {
                items.push(value);
                *node_count = node_count.saturating_add(val_nodes);
            }
            Frame::Map {
                map,
                entry_nodes,
                pending_key,
                node_count,
                ..
            } => {
                if let Some(key) = pending_key.take() {
                    let (idx, replaced) = map.insert(key, value);
                    if replaced {
                        let prev = entry_nodes[idx];
                        *node_count = node_count.saturating_sub(prev).saturating_add(val_nodes);
                        entry_nodes[idx] = val_nodes;
                    } else {
                        entry_nodes.push(val_nodes);
                        *node_count = node_count.saturating_add(val_nodes);
                    }
                } else {
                    *pending_key = Some(value.into_key_string());
                }
            }
        }
    } else {
        *root = Some(value);
    }
    Ok(())
}

/// Parse a YAML 1.2 (or JSON) document into a [`YamlValue`].
/// Returns `YamlValue::Null` for an empty document.
pub fn parse_yaml(content: &str) -> Result<YamlValue, YamlParseError> {
    parse_yaml_with_limits(content, MAX_YAML_NODES, MAX_YAML_DEPTH)
}

/// Parse a YAML 1.2 (or JSON) document into a [`YamlValue`] with explicit node
/// and nesting depth limits.
pub fn parse_yaml_with_limits(
    content: &str,
    max_nodes: usize,
    max_depth: usize,
) -> Result<YamlValue, YamlParseError> {
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<YamlValue> = None;
    let mut anchors: HashMap<usize, (YamlValue, usize)> = HashMap::new();
    let mut total_nodes: usize = 0;

    let mut parser = Parser::new_from_str(content);
    for item in parser.by_ref() {
        let (event, _span) = item.map_err(|err| YamlParseError(err.info().to_string()))?;
        match event {
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart(_)
            | Event::DocumentEnd => {}
            Event::Alias(anchor_id) => {
                let (value, count) = match anchors.get(&anchor_id) {
                    Some((anchored, count)) => {
                        charge_nodes(&mut total_nodes, *count, max_nodes)?;
                        (anchored.clone(), *count)
                    }
                    None => {
                        charge_nodes(&mut total_nodes, 1, max_nodes)?;
                        (YamlValue::Null, 1)
                    }
                };
                push_value(value, count, &mut stack, &mut root)?;
            }
            Event::Scalar(text, style, anchor_id, tag) => {
                charge_nodes(&mut total_nodes, 1, max_nodes)?;
                let raw = text.into_owned();
                let is_str_tag = tag
                    .as_deref()
                    .is_some_and(|t| t.suffix == "str" && t.handle == "tag:yaml.org,2002:");
                let value = if is_str_tag || style != ScalarStyle::Plain {
                    YamlValue::String(raw)
                } else {
                    parse_plain_scalar(&raw)
                };
                if anchor_id != 0 {
                    anchors.insert(anchor_id, (value.clone(), 1));
                }
                push_value(value, 1, &mut stack, &mut root)?;
            }
            Event::SequenceStart(anchor_id, _tag) => {
                if stack.len() >= max_depth {
                    return Err(YamlParseError(format!(
                        "YAML document exceeds maximum nesting depth ({max_depth})"
                    )));
                }
                charge_nodes(&mut total_nodes, 1, max_nodes)?;
                stack.push(Frame::Seq {
                    items: Vec::new(),
                    anchor: anchor_id,
                    node_count: 1,
                });
            }
            Event::SequenceEnd => {
                let Some(Frame::Seq {
                    items,
                    anchor,
                    node_count,
                }) = stack.pop()
                else {
                    return Err(YamlParseError("unexpected SequenceEnd".into()));
                };
                let value = YamlValue::Seq(items);
                if anchor != 0 {
                    anchors.insert(anchor, (value.clone(), node_count));
                }
                push_value(value, node_count, &mut stack, &mut root)?;
            }
            Event::MappingStart(anchor_id, _tag) => {
                if stack.len() >= max_depth {
                    return Err(YamlParseError(format!(
                        "YAML document exceeds maximum nesting depth ({max_depth})"
                    )));
                }
                charge_nodes(&mut total_nodes, 1, max_nodes)?;
                stack.push(Frame::Map {
                    map: YamlMap::new(),
                    entry_nodes: Vec::new(),
                    pending_key: None,
                    anchor: anchor_id,
                    node_count: 1,
                });
            }
            Event::MappingEnd => {
                let Some(Frame::Map {
                    map,
                    anchor,
                    node_count,
                    ..
                }) = stack.pop()
                else {
                    return Err(YamlParseError("unexpected MappingEnd".into()));
                };
                let value = YamlValue::Map(map);
                if anchor != 0 {
                    anchors.insert(anchor, (value.clone(), node_count));
                }
                push_value(value, node_count, &mut stack, &mut root)?;
            }
        }
    }

    Ok(root.unwrap_or(YamlValue::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_and_json_documents() {
        let doc = parse_yaml(
            "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\nincluded:\n  optionalDependencies: false\nhoistPattern:\n  - '*'\n",
        )
        .unwrap();
        assert_eq!(
            doc.get("packageManager").and_then(YamlValue::as_str),
            Some("pnpm@10.33.0")
        );
        assert_eq!(
            doc.get("virtualStoreDirMaxLength")
                .and_then(YamlValue::as_usize),
            Some(120)
        );
        assert_eq!(
            doc.get("included")
                .and_then(|v| v.get("optionalDependencies"))
                .and_then(YamlValue::as_bool),
            Some(false)
        );

        let json = parse_yaml(r#"{"packageManager":"pnpm@11.0.0","virtualStoreDirMaxLength":120}"#)
            .unwrap();
        assert_eq!(
            json.get("packageManager").and_then(YamlValue::as_str),
            Some("pnpm@11.0.0")
        );
    }

    #[test]
    fn rejects_yaml_alias_bomb() {
        let mut bomb = String::from("a: &a [\"x\", \"x\"]\n");
        for i in 1..18u8 {
            let prev = (b'a' + i - 1) as char;
            let curr = (b'a' + i) as char;
            bomb.push_str(&format!("{curr}: &{curr} [*{prev}, *{prev}]\n"));
        }
        let err = parse_yaml(&bomb).unwrap_err();
        assert!(err.0.contains("maximum node limit"), "got: {}", err.0);
    }

    #[test]
    fn rejects_excessive_nesting_depth() {
        let depth = MAX_YAML_DEPTH + 1;
        let mut deep_seq = String::with_capacity(depth * 2 + 1);
        for _ in 0..depth {
            deep_seq.push('[');
        }
        deep_seq.push('1');
        for _ in 0..depth {
            deep_seq.push(']');
        }
        let err = parse_yaml(&deep_seq).unwrap_err();
        assert!(err.0.contains("maximum nesting depth"), "got: {}", err.0);

        let mut deep_map = String::new();
        for _ in 0..depth {
            deep_map.push_str("{a: ");
        }
        deep_map.push('1');
        for _ in 0..depth {
            deep_map.push('}');
        }
        let err = parse_yaml(&deep_map).unwrap_err();
        assert!(err.0.contains("maximum nesting depth"), "got: {}", err.0);
    }

    #[test]
    fn parses_legitimate_small_aliases_and_anchored_maps() {
        let doc = parse_yaml(
            "defaults: &defs\n  registry: https://registry.npmjs.org\n  integrity: sha512-abc\npkgA:\n  meta: *defs\n  version: 1.0.0\npkgB:\n  meta: *defs\n  version: 2.0.0\n",
        )
        .unwrap();

        let meta_a = doc.get("pkgA").and_then(|v| v.get("meta")).unwrap();
        let meta_b = doc.get("pkgB").and_then(|v| v.get("meta")).unwrap();
        assert_eq!(meta_a, meta_b);
        assert_eq!(
            meta_a.get("registry").and_then(YamlValue::as_str),
            Some("https://registry.npmjs.org")
        );
        assert_eq!(
            meta_b.get("integrity").and_then(YamlValue::as_str),
            Some("sha512-abc")
        );
        let keys: Vec<&str> = meta_b
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(keys, vec!["registry", "integrity"]);
    }

    #[test]
    fn preserves_duplicate_key_overwrite_order_and_serialization() {
        let doc = parse_yaml("first: 1\nsecond: 2\nthird: 3\nfirst: 10\n").unwrap();
        let entries = doc.as_map().unwrap();
        let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["first", "second", "third"]);
        assert_eq!(doc.get("first").and_then(YamlValue::as_usize), Some(10));
        assert_eq!(doc.get("second").and_then(YamlValue::as_usize), Some(2));
        assert_eq!(doc.get("third").and_then(YamlValue::as_usize), Some(3));
        assert_eq!(doc.to_json_string(), r#"{"first":10,"second":2,"third":3}"#);

        // Anchored map with duplicate key overwrite preserves accurate node count and order.
        let anchored = parse_yaml("base: &b\n  k: [1, 2, 3, 4]\n  k: 99\ncopy: *b\n").unwrap();
        assert_eq!(
            anchored
                .get("copy")
                .and_then(|v| v.get("k"))
                .and_then(YamlValue::as_usize),
            Some(99)
        );
    }

    #[test]
    fn parses_and_looks_up_large_map_efficiently() {
        const COUNT: usize = 5_000;
        let mut yaml = String::with_capacity(COUNT * 32);
        for i in 0..COUNT {
            let _ = writeln!(yaml, "pkg-{i:05}: {i}");
        }
        let doc = parse_yaml(&yaml).unwrap();
        assert_eq!(doc.as_map().unwrap().len(), COUNT);
        for i in 0..COUNT {
            let key = format!("pkg-{i:05}");
            assert_eq!(doc.get(&key).and_then(YamlValue::as_usize), Some(i));
        }
        assert!(doc.get("missing-pkg").is_none());
    }
}
