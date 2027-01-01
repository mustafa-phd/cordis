mod dump;
mod patch;

pub use dump::dump_yaml;
pub(crate) use dump::write_yaml_str;
#[cfg(feature = "json")]
pub use dump::{dump_json, dump_json_array};
pub(crate) use patch::{EntryPath, entry_by_path_mut};
pub use patch::{InvalidModeError, PatchOptions, PatchResult, apply_patches, overlay_layers_to_patches, resolve_overlay_paths, validate_mode_name};

use crate::{MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_YAML_EXPANDED_BYTES};
use cordis_integrity::FxHashMap;
use cordis_spec::{ConfigObject, value::ConfigValue};
use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlError {
  pub message: String,
  pub line: usize,
  pub column: usize,
  pub filename: Option<String>,
}
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedDocument {
  pub value: ConfigValue,
  pub errors: Vec<YamlError>,
  pub root_pos: Option<(usize, usize)>,
}
impl YamlError {
  pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
    Self { message: message.into(), line, column, filename: None }
  }
  fn at(message: impl Into<String>, span: Span) -> Self {
    Self::new(message, span.start.line(), span.start.col() + 1)
  }
}
impl std::fmt::Display for YamlError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    self.filename.as_deref().map(|file| write!(f, "{file}:")).transpose()?;
    write!(f, "{}:{}: {}", self.line, self.column, self.message)
  }
}
impl std::error::Error for YamlError {}

pub fn resolve_core_scalar(s: &str) -> ConfigValue {
  parse_scalar(s, true)
}
pub fn parse_overlay_yaml(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
  parse_top_level_array(filename, content)
}

enum Frame {
  Seq(Vec<ConfigValue>, usize),
  Map(Vec<(String, ConfigValue)>, Vec<ConfigValue>, Option<(String, bool)>, usize),
}
#[inline]
fn is_plain_str_key(s: &str) -> bool {
  s.as_bytes().first().is_some_and(|b| !matches!(b, b'0'..=b'9' | b'+' | b'-' | b'.' | b'~'))
    && (s.len() > 5 || !matches!(s, "null" | "Null" | "NULL" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"))
}
const YAML_NODE_OVERHEAD_BYTES: usize = 64;
struct YamlBudget {
  nodes: usize,
  bytes: usize,
  max_nodes: usize,
  max_bytes: usize,
}
impl YamlBudget {
  fn new(max_nodes: usize, max_bytes: usize) -> Self {
    Self { nodes: max_nodes, bytes: max_bytes, max_nodes, max_bytes }
  }
  fn check_depth(depth: usize, span: Span) -> Result<(), YamlError> {
    if depth > MAX_EVAL_DEPTH { Err(YamlError::at(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), span)) } else { Ok(()) }
  }
  fn consume(&mut self, nodes: usize, bytes: usize, span: Span) -> Result<(), YamlError> {
    if nodes > self.nodes {
      return Err(YamlError::at(format!("YAML node limit exceeded (max {})", self.max_nodes), span));
    }
    if bytes > self.bytes {
      return Err(YamlError::at(format!("YAML expanded byte limit exceeded (max {})", self.max_bytes), span));
    }
    self.nodes -= nodes;
    self.bytes -= bytes;
    Ok(())
  }
}
pub fn parse_yaml(content: &str) -> ParsedDocument {
  parse_yaml_with_limits(content, MAX_EVAL_NODES, MAX_YAML_EXPANDED_BYTES)
}
pub fn parse_yaml_with_limits(content: &str, max_nodes: usize, max_bytes: usize) -> ParsedDocument {
  struct AnchoredValue {
    value: ConfigValue,
    node_count: usize,
    byte_size: usize,
    depth: usize,
  }
  let (mut errors, mut stack, mut anchors, mut root, mut root_pos) = (Vec::new(), Vec::with_capacity(8), FxHashMap::<usize, AnchoredValue>::default(), None, None);
  let mut budget = YamlBudget::new(max_nodes, max_bytes);
  for item in Parser::new_from_str(content) {
    let (event, span) = match item {
      Ok(pair) => pair,
      Err(err) => {
        let (m, info) = (err.marker(), err.info());
        let msg = if info.contains("unknown anchor") { format!("Unresolved alias ({info})") } else { info.to_owned() };
        errors.push(YamlError::new(msg, m.line(), m.col() + 1));
        break;
      }
    };
    (root_pos.is_none() && matches!(event, Event::Scalar(..) | Event::Alias(_) | Event::SequenceStart(..) | Event::MappingStart(..)))
      .then(|| root_pos = Some((span.start.line(), span.start.col() + 1)));
    match event {
      Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) | Event::DocumentEnd => {}
      Event::Alias(aid) => {
        let Some(anchored) = anchors.get(&aid) else {
          errors.push(YamlError::at(format!("Unresolved alias #{aid}"), span));
          push_val(ConfigValue::Null, &mut stack, &mut root);
          continue;
        };
        if let Err(err) = YamlBudget::check_depth(stack.len().saturating_add(anchored.depth), span).and_then(|()| budget.consume(anchored.node_count, anchored.byte_size, span)) {
          errors.push(err);
          break;
        }
        push_val(anchored.value.clone(), &mut stack, &mut root);
      }
      Event::Scalar(text, style, aid, tag) => {
        if let Err(err) = budget.consume(1, YAML_NODE_OVERHEAD_BYTES.saturating_add(text.len()), span) {
          errors.push(err);
          break;
        }
        let raw = text.as_ref();
        if aid == 0
          && tag.is_none()
          && let Some(Frame::Map(_, _, pk @ None, ..)) = stack.last_mut()
          && (style != ScalarStyle::Plain || raw == "<<" || is_plain_str_key(raw))
        {
          let is_merge = style == ScalarStyle::Plain && raw == "<<";
          *pk = Some((text.into_owned(), is_merge));
          continue;
        }
        let val = match (tag.as_deref(), tag_sfx(tag.as_deref())) {
          (None, _) | (_, Some("raw")) if style == ScalarStyle::Plain => parse_scalar_cow(text, true),
          (None, _) | (_, Some("raw" | "str")) => ConfigValue::String(text.into_owned()),
          (_, Some("null")) => ConfigValue::Null,
          (_, Some("bool" | "int" | "float")) => parse_scalar_cow(text, true),
          (Some(t), _) => (errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span)), ConfigValue::String(text.into_owned())).1,
        };
        (aid != 0).then(|| anchors.insert(aid, AnchoredValue { value: val.clone(), node_count: 1, byte_size: scalar_byte_cost(&val), depth: 0 }));
        if tag.is_none()
          && style == ScalarStyle::Plain
          && val.as_str() == Some("<<")
          && let Some(Frame::Map(_, _, pk @ None, ..)) = stack.last_mut()
        {
          *pk = Some(("<<".to_owned(), true));
          continue;
        }
        push_val(val, &mut stack, &mut root);
      }
      Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
        if let Err(err) = YamlBudget::check_depth(stack.len().saturating_add(1), span).and_then(|()| budget.consume(1, YAML_NODE_OVERHEAD_BYTES, span)) {
          errors.push(err);
          break;
        }
        tag
          .as_deref()
          .filter(|t| !matches!(tag_sfx(Some(t)), Some("raw" | "seq" | "map")))
          .into_iter()
          .for_each(|t| errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span)));
        stack.push(if matches!(event, Event::SequenceStart(..)) { Frame::Seq(Vec::new(), aid) } else { Frame::Map(Vec::new(), Vec::new(), None, aid) });
      }
      Event::SequenceEnd | Event::MappingEnd => {
        let Some(frame) = stack.pop() else { continue };
        let (val, aid) = match frame {
          Frame::Seq(items, aid) => (ConfigValue::Array(items), aid),
          Frame::Map(entries, merges, _, aid) => {
            let mut obj = ConfigObject::from_entries(entries);
            if let Some(err) = merges.iter().find_map(|m| apply_merge(&mut obj, m, stack.len(), &mut budget, span).err()) {
              errors.push(err);
              break;
            }
            (ConfigValue::Object(obj), aid)
          }
        };
        if aid != 0 {
          let (node_count, byte_size, depth) = subtree_cost(&val, max_nodes.saturating_add(1), max_bytes.saturating_add(1));
          anchors.insert(aid, AnchoredValue { value: val.clone(), node_count, byte_size, depth });
        }
        push_val(val, &mut stack, &mut root);
      }
    }
  }
  ParsedDocument { value: root.unwrap_or(ConfigValue::Null), errors, root_pos }
}
#[inline]
fn parse_scalar_cow(s: Cow<'_, str>, yaml_extras: bool) -> ConfigValue {
  parse_scalar_non_string(&s, yaml_extras).unwrap_or_else(|| ConfigValue::String(s.into_owned()))
}
pub(crate) fn parse_scalar(s: &str, yaml_extras: bool) -> ConfigValue {
  parse_scalar_non_string(s, yaml_extras).unwrap_or_else(|| ConfigValue::String(s.to_owned()))
}
fn tag_sfx(tag: Option<&saphyr_parser::Tag>) -> Option<&str> {
  tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:").map(|t| t.suffix.as_str())
}
pub(crate) fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String {
  errs.iter().map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message)).collect::<Vec<_>>().join("; ")
}
#[inline]
pub(super) fn parse_scalar_non_string(s: &str, yaml_extras: bool) -> Option<ConfigValue> {
  let bytes = s.as_bytes();
  let Some(&first) = bytes.first() else { return Some(ConfigValue::Null) };
  if bytes.len() <= 5 {
    match s {
      "~" | "null" | "Null" | "NULL" => return Some(ConfigValue::Null),
      "true" | "True" | "TRUE" => return Some(ConfigValue::Bool(true)),
      "false" | "False" | "FALSE" => return Some(ConfigValue::Bool(false)),
      ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" if yaml_extras => return Some(ConfigValue::Float(f64::INFINITY)),
      "-.inf" | "-.Inf" | "-.INF" if yaml_extras => return Some(ConfigValue::Float(f64::NEG_INFINITY)),
      ".nan" | ".NaN" | ".NAN" if yaml_extras => return Some(ConfigValue::Float(f64::NAN)),
      _ => {}
    }
  }
  let true = matches!(first, b'0'..=b'9' | b'+' | b'-' | b'.') else { return None };
  if yaml_extras && first == b'0' && bytes.len() > 2 && matches!(bytes[1], b'x' | b'o') && !matches!(bytes[2], b'+' | b'-') {
    return i64::from_str_radix(&s[2..], if bytes[1] == b'x' { 16 } else { 8 }).ok().map(ConfigValue::Int);
  }
  let (mut dots, mut has_exp, mut int_acc, fast_uint) = (0u8, false, 0i64, first.is_ascii_digit() && bytes.len() <= 18);
  for (i, &b) in bytes.iter().enumerate() {
    match b {
      b'0'..=b'9' if fast_uint => int_acc = int_acc * 10 + i64::from(b - b'0'),
      b'0'..=b'9' => {}
      b'.' if dots == 0 => dots = 1,
      b'e' | b'E' => has_exp = true,
      b'+' | b'-' if i == 0 || has_exp => {}
      _ => return None,
    }
  }
  let false = (dots == 0 && !has_exp) else { return if fast_uint { Some(ConfigValue::Int(int_acc)) } else { s.parse::<i64>().ok().map(ConfigValue::Int) } };
  s.parse::<f64>().ok().filter(|v| v.is_finite()).map(ConfigValue::Float)
}
fn scalar_key(val: ConfigValue) -> String {
  match val {
    ConfigValue::String(s) => s,
    ConfigValue::Int(i) => i.to_string(),
    ConfigValue::Float(f) => f.to_string(),
    ConfigValue::Bool(b) => (if b { "true" } else { "false" }).to_owned(),
    _ => String::new(),
  }
}
fn apply_merge(target: &mut ConfigObject, val: &ConfigValue, depth: usize, budget: &mut YamlBudget, span: Span) -> Result<(), YamlError> {
  let items = match val {
    ConfigValue::Object(_) => std::slice::from_ref(val),
    ConfigValue::Array(items) => items.as_slice(),
    _ => return Ok(()),
  };
  for (k, v) in items.iter().filter_map(ConfigValue::as_object_ref).flatten() {
    if target.contains_key(k.as_str()) {
      continue;
    }
    let (entry_nodes, val_bytes, val_depth) = subtree_cost(v, budget.nodes.saturating_add(1), budget.bytes.saturating_add(1));
    budget.consume(entry_nodes, val_bytes.saturating_add(k.len()), span)?;
    YamlBudget::check_depth(depth.saturating_add(1).saturating_add(val_depth), span)?;
    target.insert(k.clone(), v.clone());
  }
  Ok(())
}
fn push_val(val: ConfigValue, stack: &mut [Frame], root: &mut Option<ConfigValue>) {
  match stack.last_mut() {
    Some(Frame::Seq(items, ..)) => items.push(val),
    Some(Frame::Map(entries, merges, pk, ..)) => match pk.take() {
      Some((_, true)) => merges.push(val),
      Some((k, false)) => entries.push((k, val)),
      None => *pk = Some((scalar_key(val), false)),
    },
    None => *root = Some(val),
  }
}
#[inline]
fn scalar_byte_cost(val: &ConfigValue) -> usize {
  YAML_NODE_OVERHEAD_BYTES.saturating_add(match val {
    ConfigValue::String(s) => s.len(),
    _ => 0,
  })
}
fn subtree_cost(val: &ConfigValue, node_cap: usize, byte_cap: usize) -> (usize, usize, usize) {
  let false = (node_cap == 0 || byte_cap == 0) else { return (0, 0, 0) };
  let is_container = matches!(val, ConfigValue::Array(_) | ConfigValue::Object(_));
  let (mut nodes, mut bytes, mut max_child_depth) = (1usize, scalar_byte_cost(val).min(byte_cap), 0usize);
  if nodes >= node_cap || bytes >= byte_cap {
    return (nodes, bytes, usize::from(is_container));
  }
  let mut add_entry = |key_len: usize, v: &ConfigValue| {
    bytes = bytes.saturating_add(key_len).min(byte_cap);
    if nodes >= node_cap || bytes >= byte_cap {
      return true;
    }
    let (cn, cb, cd) = subtree_cost(v, node_cap - nodes, byte_cap - bytes);
    nodes = nodes.saturating_add(cn).min(node_cap);
    bytes = bytes.saturating_add(cb).min(byte_cap);
    max_child_depth = max_child_depth.max(cd);
    nodes >= node_cap || bytes >= byte_cap
  };
  match val {
    ConfigValue::Array(a) => {
      let _ = a.iter().any(|v| add_entry(0, v));
    }
    ConfigValue::Object(m) => {
      let _ = m.iter().any(|(k, v)| add_entry(k.len(), v));
    }
    _ => {}
  }
  (nodes, bytes, if is_container { max_child_depth.saturating_add(1) } else { 0 })
}
pub(crate) fn parse_top_level_array(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
  let mut doc = parse_yaml(content);
  let fname = (!filename.is_empty()).then(|| filename.to_owned());
  let true = doc.errors.is_empty() else {
    doc.errors.iter_mut().for_each(|e| e.filename = fname.clone());
    return Err(doc.errors);
  };
  let ConfigValue::Array(items) = doc.value else {
    let (line, col) = doc.root_pos.unwrap_or((1, 1));
    return Err(vec![YamlError { message: "config file must be a top-level array".into(), line, column: col, filename: fname }]);
  };
  Ok(items)
}
