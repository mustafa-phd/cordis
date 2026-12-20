//! Lightweight YAML 1.2 (and JSON) value parser built on `saphyr-parser`.

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use saphyr_parser::{Event, Parser, ScalarStyle};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

use crate::json;

/// Parsed YAML value preserving mapping key order.
#[derive(Debug, Clone, PartialEq)]
pub enum YamlValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Seq(Vec<YamlValue>),
    Map(Vec<(String, YamlValue)>),
}

impl YamlValue {
    pub fn as_map(&self) -> Option<&[(String, YamlValue)]> {
        match self {
            Self::Map(entries) => Some(entries),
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
        self.as_map()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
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
            Self::Map(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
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
            Self::Map(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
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
    },
    Map {
        entries: Vec<(String, YamlValue)>,
        pending_key: Option<String>,
        anchor: usize,
    },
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
    stack: &mut [Frame],
    root: &mut Option<YamlValue>,
) -> Result<(), YamlParseError> {
    if let Some(frame) = stack.last_mut() {
        match frame {
            Frame::Seq { items, .. } => items.push(value),
            Frame::Map {
                entries,
                pending_key,
                ..
            } => {
                if let Some(key) = pending_key.take() {
                    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
                        *existing = value;
                    } else {
                        entries.push((key, value));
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
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<YamlValue> = None;
    let mut anchors: HashMap<usize, YamlValue> = HashMap::new();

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
                let value = anchors.get(&anchor_id).cloned().unwrap_or(YamlValue::Null);
                push_value(value, &mut stack, &mut root)?;
            }
            Event::Scalar(text, style, anchor_id, tag) => {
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
                    anchors.insert(anchor_id, value.clone());
                }
                push_value(value, &mut stack, &mut root)?;
            }
            Event::SequenceStart(anchor_id, _tag) => {
                stack.push(Frame::Seq {
                    items: Vec::new(),
                    anchor: anchor_id,
                });
            }
            Event::SequenceEnd => {
                let Some(Frame::Seq { items, anchor }) = stack.pop() else {
                    return Err(YamlParseError("unexpected SequenceEnd".into()));
                };
                let value = YamlValue::Seq(items);
                if anchor != 0 {
                    anchors.insert(anchor, value.clone());
                }
                push_value(value, &mut stack, &mut root)?;
            }
            Event::MappingStart(anchor_id, _tag) => {
                stack.push(Frame::Map {
                    entries: Vec::new(),
                    pending_key: None,
                    anchor: anchor_id,
                });
            }
            Event::MappingEnd => {
                let Some(Frame::Map {
                    entries, anchor, ..
                }) = stack.pop()
                else {
                    return Err(YamlParseError("unexpected MappingEnd".into()));
                };
                let value = YamlValue::Map(entries);
                if anchor != 0 {
                    anchors.insert(anchor, value.clone());
                }
                push_value(value, &mut stack, &mut root)?;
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
}
