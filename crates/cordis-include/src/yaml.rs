use std::collections::HashMap;
use std::fmt;

use cordis_spec::value::{ConfigObject, ConfigValue};
use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde::{Deserialize, Serialize};

pub const MAX_EVAL_DEPTH: usize = 64;
pub const MAX_EVAL_NODES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlError {
    pub message: String,
    pub line: usize,
    pub column: usize,
    pub filename: Option<String>,
}

impl YamlError {
    pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
        Self {
            message: message.into(),
            line,
            column,
            filename: None,
        }
    }
    fn at(message: impl Into<String>, span: Span) -> Self {
        Self::new(message, span.start.line(), span.start.col() + 1)
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.filename {
            write!(f, "{file}:")?;
        }
        write!(f, "{}:{}: {}", self.line, self.column, self.message)
    }
}
impl std::error::Error for YamlError {}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedDocument {
    pub value: ConfigValue,
    pub errors: Vec<YamlError>,
    pub root_pos: Option<(usize, usize)>,
}

pub fn resolve_core_scalar(s: &str) -> ConfigValue {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
        "true" | "True" | "TRUE" => ConfigValue::Bool(true),
        "false" | "False" | "FALSE" => ConfigValue::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => ConfigValue::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => ConfigValue::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => ConfigValue::Float(f64::NAN),
        _ => {
            if let Some(h) = s.strip_prefix("0x")
                && let Ok(v) = i64::from_str_radix(h, 16)
            {
                return ConfigValue::Int(v);
            }
            if let Some(o) = s.strip_prefix("0o")
                && let Ok(v) = i64::from_str_radix(o, 8)
            {
                return ConfigValue::Int(v);
            }
            if let Ok(v) = s.parse::<i64>() {
                return ConfigValue::Int(v);
            }
            if s.contains(['.', 'e', 'E'])
                && let Ok(v) = s.parse::<f64>()
                && v.is_finite()
            {
                return ConfigValue::Float(v);
            }
            ConfigValue::String(s.to_owned())
        }
    }
}

fn scalar_key(val: &ConfigValue) -> String {
    match val {
        ConfigValue::String(s) | ConfigValue::JsExpr(s) => s.clone(),
        ConfigValue::Int(i) => i.to_string(),
        ConfigValue::Float(f) => f.to_string(),
        ConfigValue::Bool(b) => b.to_string(),
        ConfigValue::RawValue(inner) => scalar_key(inner),
        _ => String::new(),
    }
}

fn apply_merge(target: &mut ConfigObject, val: &ConfigValue) {
    let mut merge = |map: &ConfigObject| {
        for (k, v) in map {
            if !target.contains_key(k) {
                target.insert(k.clone(), v.clone());
            }
        }
    };
    match val {
        ConfigValue::Object(m) => merge(m),
        ConfigValue::Array(items) => {
            for m in items.iter().filter_map(|i| match i {
                ConfigValue::Object(m) => Some(m),
                _ => None,
            }) {
                merge(m);
            }
        }
        _ => {}
    }
}

enum Frame {
    Seq(Vec<ConfigValue>, usize, bool),
    Map(
        Vec<(String, ConfigValue, bool)>,
        Option<(String, bool)>,
        usize,
        bool,
    ),
}

fn push_val(val: ConfigValue, stack: &mut [Frame], root: &mut Option<ConfigValue>) {
    match stack.last_mut() {
        Some(Frame::Seq(items, ..)) => items.push(val),
        Some(Frame::Map(entries, pk, ..)) => match pk.take() {
            Some((k, m)) => entries.push((k, val, m)),
            None => {
                *pk = Some((
                    scalar_key(&val),
                    matches!(&val, ConfigValue::String(s) if s == "<<"),
                ))
            }
        },
        None => *root = Some(val),
    }
}

fn count_nodes(val: &ConfigValue, rem: &mut usize) -> bool {
    if *rem == 0 {
        return false;
    }
    *rem -= 1;
    match val {
        ConfigValue::Array(a) => a.iter().all(|v| count_nodes(v, rem)),
        ConfigValue::Object(m) => m.iter().all(|(_, v)| count_nodes(v, rem)),
        ConfigValue::RawValue(inner) => count_nodes(inner, rem),
        _ => true,
    }
}

fn tag_suffix(tag: Option<&saphyr_parser::Tag>) -> Option<&str> {
    tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:")
        .map(|t| t.suffix.as_str())
}

fn limit_err(span: Span) -> YamlError {
    YamlError::at(
        format!("YAML node limit exceeded (max {MAX_EVAL_NODES})"),
        span,
    )
}

pub fn parse_yaml(content: &str) -> ParsedDocument {
    let (mut errors, mut stack, mut anchors) = (Vec::new(), Vec::with_capacity(8), HashMap::new());
    let (mut root, mut root_pos, mut budget) = (None, None, MAX_EVAL_NODES);

    for item in Parser::new_from_str(content) {
        let (event, span) = match item {
            Ok(pair) => pair,
            Err(err) => {
                let m = err.marker();
                let info = err.info();
                let msg = if info.contains("unknown anchor") {
                    format!("Unresolved alias ({info})")
                } else {
                    info.to_owned()
                };
                errors.push(YamlError::new(msg, m.line(), m.col() + 1));
                break;
            }
        };
        if root_pos.is_none()
            && matches!(
                event,
                Event::Scalar(..)
                    | Event::Alias(_)
                    | Event::SequenceStart(..)
                    | Event::MappingStart(..)
            )
        {
            root_pos = Some((span.start.line(), span.start.col() + 1));
        }

        match event {
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart(_)
            | Event::DocumentEnd => {}
            Event::Alias(aid) => {
                let Some(cloned) = anchors.get(&aid).cloned() else {
                    errors.push(YamlError::at(
                        format!("Unresolved alias anchor #{aid}"),
                        span,
                    ));
                    push_val(ConfigValue::Null, &mut stack, &mut root);
                    continue;
                };
                if !count_nodes(&cloned, &mut budget) {
                    errors.push(limit_err(span));
                    break;
                }
                push_val(cloned, &mut stack, &mut root);
            }
            Event::Scalar(text, style, aid, tag) => {
                if budget == 0 {
                    errors.push(limit_err(span));
                    break;
                }
                budget -= 1;
                let raw = text.as_ref();
                let plain = |r| {
                    if style == ScalarStyle::Plain {
                        resolve_core_scalar(r)
                    } else {
                        ConfigValue::String(r.to_owned())
                    }
                };
                let val = match (tag.as_deref(), tag_suffix(tag.as_deref())) {
                    (None, _) => plain(raw),
                    (_, Some("js")) => ConfigValue::JsExpr(raw.to_owned()),
                    (_, Some("str")) => ConfigValue::String(raw.to_owned()),
                    (_, Some("null")) => ConfigValue::Null,
                    (_, Some("bool" | "int" | "float")) => resolve_core_scalar(raw),
                    (_, Some("raw")) => ConfigValue::RawValue(Box::new(plain(raw))),
                    (Some(t), _) => {
                        errors.push(YamlError::at(
                            format!("Unresolved tag: {}{}", t.handle, t.suffix),
                            span,
                        ));
                        ConfigValue::String(raw.to_owned())
                    }
                };
                if style != ScalarStyle::Plain
                    && matches!(val, ConfigValue::String(ref s) if s == "<<")
                    && let Some(Frame::Map(_, pk @ None, ..)) = stack.last_mut()
                {
                    *pk = Some(("<<".to_owned(), false));
                    continue;
                }
                if aid != 0 {
                    anchors.insert(aid, val.clone());
                }
                push_val(val, &mut stack, &mut root);
            }
            Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
                if stack.len() >= MAX_EVAL_DEPTH {
                    errors.push(YamlError::at(
                        format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"),
                        span,
                    ));
                    break;
                }
                if budget == 0 {
                    errors.push(limit_err(span));
                    break;
                }
                budget -= 1;
                let suffix = tag_suffix(tag.as_deref());
                if let Some(t) = tag.as_deref()
                    && !matches!(suffix, Some("raw" | "seq" | "map"))
                {
                    errors.push(YamlError::at(
                        format!("Unresolved tag: {}{}", t.handle, t.suffix),
                        span,
                    ));
                }
                let raw = suffix == Some("raw");
                stack.push(if matches!(event, Event::SequenceStart(..)) {
                    Frame::Seq(Vec::new(), aid, raw)
                } else {
                    Frame::Map(Vec::new(), None, aid, raw)
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let Some(frame) = stack.pop() else { continue };
                let (val, aid, raw) = match frame {
                    Frame::Seq(items, aid, raw) => (ConfigValue::Array(items), aid, raw),
                    Frame::Map(entries, _, aid, raw) => {
                        let (mut obj, mut merges) =
                            (ConfigObject::with_capacity(entries.len()), Vec::new());
                        for (k, v, m) in entries {
                            if m {
                                merges.push(v);
                            } else {
                                obj.insert(k, v);
                            }
                        }
                        for m in merges {
                            apply_merge(&mut obj, &m);
                        }
                        (ConfigValue::Object(obj), aid, raw)
                    }
                };
                let val = if raw {
                    ConfigValue::RawValue(Box::new(val))
                } else {
                    val
                };
                if aid != 0 {
                    anchors.insert(aid, val.clone());
                }
                push_val(val, &mut stack, &mut root);
            }
        }
    }
    ParsedDocument {
        value: root.unwrap_or(ConfigValue::Null),
        errors,
        root_pos,
    }
}

pub(crate) fn parse_top_level_array(
    filename: &str,
    content: &str,
) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
    let mut doc = parse_yaml(content);
    let fname = (!filename.is_empty()).then(|| filename.to_owned());
    if !doc.errors.is_empty() {
        for e in &mut doc.errors {
            e.filename = fname.clone();
        }
        return Err(doc.errors);
    }
    match doc.value {
        ConfigValue::Array(items) => Ok(items),
        _ => {
            let (line, col) = doc.root_pos.unwrap_or((1, 1));
            let mut err = YamlError::new("config file must be a top-level array", line, col);
            err.filename = fname;
            Err(vec![err])
        }
    }
}

pub fn dump_yaml(value: &ConfigValue) -> String {
    let mut out = String::new();
    emit_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn dump_yaml_array(items: &[ConfigValue]) -> String {
    dump_yaml(&ConfigValue::Array(items.to_vec()))
}

fn needs_quoting(s: &str) -> bool {
    s.is_empty()
        || s.starts_with(' ')
        || s.ends_with([' ', ':'])
        || s.contains(": ")
        || s.contains(" #")
        || s.bytes().any(|b| b < 0x20)
        || !matches!(resolve_core_scalar(s), ConfigValue::String(_))
        || b"!&*?:-[]{},#|>'\"%@`".contains(&s.as_bytes()[0])
}

fn emit_str(s: &str, out: &mut String) {
    if !needs_quoting(s) {
        out.push_str(s);
        return;
    }
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn is_inline(v: &ConfigValue) -> bool {
    match v {
        ConfigValue::Array(a) => a.is_empty(),
        ConfigValue::Object(o) => o.is_empty(),
        ConfigValue::RawValue(inner) => is_inline(inner),
        _ => true,
    }
}

fn emit_value(val: &ConfigValue, indent: usize, out: &mut String) {
    match val {
        ConfigValue::Null => out.push_str("null"),
        ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ConfigValue::Int(i) => out.push_str(&i.to_string()),
        ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
        ConfigValue::Float(f) if f.is_infinite() => out.push_str(if f.is_sign_negative() {
            "-.inf"
        } else {
            ".inf"
        }),
        ConfigValue::Float(f) => {
            let s = f.to_string();
            out.push_str(&s);
            if !s.contains(['.', 'e', 'E']) {
                out.push_str(".0");
            }
        }
        ConfigValue::String(s) => emit_str(s, out),
        ConfigValue::JsExpr(expr) => {
            out.push_str("!js ");
            emit_str(expr, out);
        }
        ConfigValue::RawValue(inner) => {
            let inl = is_inline(inner);
            out.push_str(if inl { "!raw " } else { "!raw\n" });
            emit_value(inner, if inl { indent } else { indent + 2 }, out);
        }
        ConfigValue::Opaque(id) => out.push_str(&id.to_string()),
        ConfigValue::Array(items) if items.is_empty() => out.push_str("[]"),
        ConfigValue::Array(items) => emit_seq(items, indent, out),
        ConfigValue::Object(obj) if obj.is_empty() => out.push_str("{}"),
        ConfigValue::Object(obj) => emit_map(obj, indent, false, out),
    }
}

fn emit_seq(items: &[ConfigValue], indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&pad);
        match item {
            ConfigValue::Object(obj) if !obj.is_empty() => {
                out.push_str("- ");
                emit_map(obj, indent + 2, true, out);
            }
            ConfigValue::Array(sub) if !sub.is_empty() => {
                out.push_str("-\n");
                emit_seq(sub, indent + 2, out);
            }
            _ => {
                out.push_str("- ");
                emit_value(item, indent + 2, out);
            }
        }
    }
}

fn emit_map(obj: &ConfigObject, indent: usize, first_inline: bool, out: &mut String) {
    let pad = " ".repeat(indent);
    for (idx, (k, v)) in obj.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if idx > 0 || !first_inline {
            out.push_str(&pad);
        }
        emit_str(k, out);
        out.push_str(if is_inline(v) { ": " } else { ":\n" });
        emit_value(v, indent + 2, out);
    }
}
