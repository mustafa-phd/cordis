use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};
use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde::{Deserialize, Serialize};

use super::{DiagnosticWarning, SourceLocation};

// ── YAML parsing & dumping ──────────────────────────────────────────────────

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
    Self { message: message.into(), line, column, filename: None }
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
      let int = s.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok()).or_else(|| s.strip_prefix("0o").and_then(|o| i64::from_str_radix(o, 8).ok())).or_else(|| s.parse::<i64>().ok());
      if let Some(v) = int {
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
      for item in items {
        if let ConfigValue::Object(m) = item {
          merge(m);
        }
      }
    }
    _ => {}
  }
}

enum Frame {
  Seq(Vec<ConfigValue>, usize, bool),
  Map(Vec<(String, ConfigValue, bool)>, Option<(String, bool)>, usize, bool),
}

fn push_val(val: ConfigValue, stack: &mut [Frame], root: &mut Option<ConfigValue>) {
  match stack.last_mut() {
    Some(Frame::Seq(items, ..)) => items.push(val),
    Some(Frame::Map(entries, pk, ..)) => match pk.take() {
      Some((k, m)) => entries.push((k, val, m)),
      None => *pk = Some((scalar_key(&val), val.as_str() == Some("<<"))),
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

pub fn parse_yaml(content: &str) -> ParsedDocument {
  let (mut errors, mut stack, mut anchors) = (Vec::new(), Vec::with_capacity(8), HashMap::new());
  let (mut root, mut root_pos, mut budget) = (None, None, MAX_EVAL_NODES);
  fn tag_sfx(tag: Option<&saphyr_parser::Tag>) -> Option<&str> {
    tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:").map(|t| t.suffix.as_str())
  }
  let lim_err = |span| YamlError::at(format!("YAML node limit exceeded (max {MAX_EVAL_NODES})"), span);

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
    if root_pos.is_none() && matches!(event, Event::Scalar(..) | Event::Alias(_) | Event::SequenceStart(..) | Event::MappingStart(..)) {
      root_pos = Some((span.start.line(), span.start.col() + 1));
    }

    match event {
      Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) | Event::DocumentEnd => {}
      Event::Alias(aid) => {
        let Some(cloned) = anchors.get(&aid).cloned() else {
          errors.push(YamlError::at(format!("Unresolved alias #{aid}"), span));
          push_val(ConfigValue::Null, &mut stack, &mut root);
          continue;
        };
        if !count_nodes(&cloned, &mut budget) {
          errors.push(lim_err(span));
          break;
        }
        push_val(cloned, &mut stack, &mut root);
      }
      Event::Scalar(text, style, aid, tag) => {
        if budget == 0 {
          errors.push(lim_err(span));
          break;
        }
        budget -= 1;
        let raw = text.as_ref();
        let plain = |r| match style {
          ScalarStyle::Plain => resolve_core_scalar(r),
          _ => ConfigValue::String(r.to_owned()),
        };
        let val = match (tag.as_deref(), tag_sfx(tag.as_deref())) {
          (None, _) => plain(raw),
          (_, Some("js")) => ConfigValue::JsExpr(raw.to_owned()),
          (_, Some("str")) => ConfigValue::String(raw.to_owned()),
          (_, Some("null")) => ConfigValue::Null,
          (_, Some("bool" | "int" | "float")) => resolve_core_scalar(raw),
          (_, Some("raw")) => ConfigValue::RawValue(Box::new(plain(raw))),
          (Some(t), _) => {
            let msg = format!("Unresolved tag: {}{}", t.handle, t.suffix);
            errors.push(YamlError::at(msg, span));
            ConfigValue::String(raw.to_owned())
          }
        };
        if style != ScalarStyle::Plain
          && val.as_str() == Some("<<")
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
          let msg = format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})");
          errors.push(YamlError::at(msg, span));
          break;
        }
        if budget == 0 {
          errors.push(lim_err(span));
          break;
        }
        budget -= 1;
        let suffix = tag_sfx(tag.as_deref());
        if let Some(t) = tag.as_deref()
          && !matches!(suffix, Some("raw" | "seq" | "map"))
        {
          let msg = format!("Unresolved tag: {}{}", t.handle, t.suffix);
          errors.push(YamlError::at(msg, span));
        }
        let raw = suffix == Some("raw");
        stack.push(if matches!(event, Event::SequenceStart(..)) { Frame::Seq(Vec::new(), aid, raw) } else { Frame::Map(Vec::new(), None, aid, raw) });
      }
      Event::SequenceEnd | Event::MappingEnd => {
        let Some(frame) = stack.pop() else { continue };
        let (mut val, aid, raw) = match frame {
          Frame::Seq(items, aid, raw) => (ConfigValue::Array(items), aid, raw),
          Frame::Map(entries, _, aid, raw) => {
            let (mut obj, mut merges) = (ConfigObject::new(), Vec::new());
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
        if raw {
          val = ConfigValue::RawValue(Box::new(val));
        }
        if aid != 0 {
          anchors.insert(aid, val.clone());
        }
        push_val(val, &mut stack, &mut root);
      }
    }
  }
  ParsedDocument { value: root.unwrap_or(ConfigValue::Null), errors, root_pos }
}

pub(crate) fn parse_top_level_array(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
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

pub fn dump_yaml(value: &ConfigValue) -> Result<String, YamlError> {
  let mut out = String::new();
  emit_value(value, 0, 0, &mut out)?;
  if !out.ends_with('\n') {
    out.push('\n');
  }
  Ok(out)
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
        let _ = write!(out, "\\u{:04x}", c as u32);
      }
      c => out.push(c),
    }
  }
  out.push('"');
}

fn is_inline(mut v: &ConfigValue) -> bool {
  while let ConfigValue::RawValue(inner) = v {
    v = inner;
  }
  match v {
    ConfigValue::Array(a) => a.is_empty(),
    ConfigValue::Object(o) => o.is_empty(),
    _ => true,
  }
}

fn depth_err() -> YamlError {
  YamlError::new(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), 1, 1)
}

fn emit_value(val: &ConfigValue, indent: usize, depth: usize, out: &mut String) -> Result<(), YamlError> {
  if depth > MAX_EVAL_DEPTH {
    return Err(depth_err());
  }
  match val {
    ConfigValue::Null => out.push_str("null"),
    ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    ConfigValue::Int(i) => out.push_str(&i.to_string()),
    ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
    ConfigValue::Float(f) if f.is_infinite() => out.push_str(if f.is_sign_negative() { "-.inf" } else { ".inf" }),
    ConfigValue::Float(f) => {
      let s = f.to_string();
      out.push_str(&s);
      if !s.contains(['.', 'e', 'E']) {
        out.push_str(".0");
      }
    }
    ConfigValue::String(s) | ConfigValue::JsExpr(s) => emit_str(s, out),
    ConfigValue::RawValue(inner) => {
      let inl = is_inline(inner);
      out.push_str(if inl { "!raw " } else { "!raw\n" });
      emit_value(inner, if inl { indent } else { indent + 2 }, depth + 1, out)?;
    }
    ConfigValue::Opaque(id) => out.push_str(&id.to_string()),
    ConfigValue::Array(items) if items.is_empty() => out.push_str("[]"),
    ConfigValue::Array(items) => {
      let pad = " ".repeat(indent);
      for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
          out.push('\n');
        }
        out.push_str(&pad);
        match item {
          ConfigValue::Object(obj) if !obj.is_empty() => {
            out.push_str("- ");
            emit_map(obj, indent + 2, true, depth + 1, out)?;
          }
          ConfigValue::Array(sub) if !sub.is_empty() => {
            out.push_str("-\n");
            emit_value(item, indent + 2, depth + 1, out)?;
          }
          _ => {
            out.push_str("- ");
            emit_value(item, indent + 2, depth + 1, out)?;
          }
        }
      }
    }
    ConfigValue::Object(obj) if obj.is_empty() => out.push_str("{}"),
    ConfigValue::Object(obj) => emit_map(obj, indent, false, depth, out)?,
  }
  Ok(())
}

fn emit_map(obj: &ConfigObject, indent: usize, first_inline: bool, depth: usize, out: &mut String) -> Result<(), YamlError> {
  if depth > MAX_EVAL_DEPTH {
    return Err(depth_err());
  }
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
    emit_value(v, indent + 2, depth + 1, out)?;
  }
  Ok(())
}

pub fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String {
  errs.iter().map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message)).collect::<Vec<_>>().join("; ")
}

// ── Mode overlays & patching ────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidModeError {
  pub mode: String,
  pub reason: String,
}

impl fmt::Display for InvalidModeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "invalid config mode {:?}: {}", self.mode, self.reason)
  }
}
impl std::error::Error for InvalidModeError {}

pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
  let trimmed = mode.trim();
  let reason = if mode.contains('\0') {
    "mode name cannot contain null bytes"
  } else if mode.contains(['/', '\\']) {
    "mode name cannot contain path separators"
  } else if trimmed.is_empty() {
    "mode name cannot be empty"
  } else if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
    "mode name cannot contain '..' segments"
  } else {
    return Ok(trimmed);
  };
  Err(InvalidModeError { mode: mode.to_owned(), reason: reason.to_owned() })
}

pub fn resolve_overlay_paths(base_path: &str, mode: Option<&str>) -> Result<[Option<String>; 3], InvalidModeError> {
  let mode = mode.map(validate_mode_name).transpose()?;
  let (dir, file) = match base_path.rfind(['/', '\\']) {
    Some(i) => (&base_path[..=i], &base_path[i + 1..]),
    None => ("", base_path),
  };
  if file.is_empty() {
    return Ok([None, None, None]);
  }
  let (stem, ext) = match file.rfind('.') {
    Some(i) if i > 0 => (&file[..i], &file[i..]),
    _ => (file, ""),
  };
  Ok([Some(format!("{dir}{stem}.local{ext}")), mode.map(|m| format!("{dir}{stem}.{m}{ext}")), mode.map(|m| format!("{dir}{stem}.{m}.local{ext}"))])
}

pub fn parse_overlay_yaml(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
  parse_top_level_array(filename, content)
}

fn index_entries<'a>(list: &'a [ConfigValue], index: &mut HashMap<&'a str, Cow<'a, ConfigValue>>) {
  for entry in list {
    if let Some(id) = entry.spec_id() {
      index.insert(id, Cow::Borrowed(entry));
    }
    if let Some(children) = entry.group_members() {
      index_entries(children, index);
    }
  }
}

type OriginMap = HashMap<Vec<PathSegment>, String>;

fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
  match v {
    ConfigValue::RawValue(i) => record_leaf_origins(i, pos_path, source, out),
    ConfigValue::Object(es) => {
      if es.is_empty() && !pos_path.is_empty() {
        out.insert(pos_path.clone(), source.to_owned());
      } else {
        for (k, val) in es {
          pos_path.push(PathSegment::Key(k.clone()));
          record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
    }
    ConfigValue::Array(xs) => {
      if xs.is_empty() && !pos_path.is_empty() {
        out.insert(pos_path.clone(), source.to_owned());
      } else {
        for (i, val) in xs.iter().enumerate() {
          pos_path.push(PathSegment::Index(i));
          record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
    }
    _ => {
      if !pos_path.is_empty() {
        out.insert(pos_path.clone(), source.to_owned());
      }
    }
  }
}

/// Deep-merges two `ConfigValue::Object`s, optionally recording winning file origins for overwritten/new leaves.
fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
  let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
    if let Some(orig) = origins {
      record_leaf_origins(overlay, pos_path, ov_src, orig);
    }
    return overlay.clone();
  };
  let mut merged = b.clone();
  for (k, v) in o {
    if origins.is_some() {
      pos_path.push(PathSegment::Key(k.clone()));
    }
    let next_val = match merged.get(k) {
      Some(ex) => merge_objects_tracked(ex, v, pos_path, ov_src, origins.as_deref_mut()),
      None => {
        if let Some(orig) = origins.as_deref_mut() {
          record_leaf_origins(v, pos_path, ov_src, orig);
        }
        v.clone()
      }
    };
    if origins.is_some() {
      pos_path.pop();
    }
    merged.insert(k.clone(), next_val);
  }
  ConfigValue::Object(merged)
}

pub fn overlay_layers_to_patches(base_data: &[ConfigValue], layers: &[&[ConfigValue]]) -> Vec<PatchOptions> {
  let mut known: HashMap<&str, Cow<'_, ConfigValue>> = HashMap::with_capacity(base_data.len());
  index_entries(base_data, &mut known);
  let mut patches = Vec::new();
  let mut empty_path = Vec::new();
  for &layer in layers {
    for entry in layer {
      let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
        patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() });
        index_entries(std::slice::from_ref(entry), &mut known);
        continue;
      };
      let Some(fields) = entry.as_object() else {
        continue;
      };
      let existing = known.get_mut(id).expect("checked");
      let mut patch = PatchOptions { id: Some(id.to_owned()), ..Default::default() };
      for (key, value) in fields {
        if key == "id" {
          continue;
        }
        if key == "name" && existing.spec_name() == value.as_str() {
          patch.name = value.as_str().map(str::to_owned);
          continue;
        }
        let eff = match (key.as_str(), existing.get("config")) {
          ("config", Some(ex)) => merge_objects_tracked(ex, value, &mut empty_path, "", None),
          _ => value.clone(),
        };
        patch.set_override(key.clone(), eff.clone());
        existing.to_mut().set_field(key.clone(), eff);
      }
      if !patch.overrides.is_empty() {
        patches.push(patch);
      }
    }
  }
  patches
}

fn vec_upsert<T>(list: &mut Vec<(String, T)>, k: String, val: T) {
  if let Some(slot) = list.iter_mut().find(|(ek, _)| ek == &k) {
    slot.1 = val;
  } else {
    list.push((k, val));
  }
}

fn find_entry_mut<'a>(list: &'a mut [ConfigValue], id: &str) -> Option<&'a mut ConfigValue> {
  for item in list {
    if item.spec_id() == Some(id) {
      return Some(item);
    }
    if let Some(found) = item.group_members_mut().and_then(|m| find_entry_mut(m, id)) {
      return Some(found);
    }
  }
  None
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchOptions {
  pub id: Option<String>,
  pub insert: Option<Vec<ConfigValue>>,
  pub name: Option<String>,
  pub overrides: Vec<(String, ConfigValue)>,
}

impl PatchOptions {
  pub fn set_override(&mut self, key: String, value: ConfigValue) {
    vec_upsert(&mut self.overrides, key, value);
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchResult {
  pub data: Vec<ConfigValue>,
  pub warnings: Vec<DiagnosticWarning>,
}

pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
  if patches.is_empty() {
    return PatchResult { data: data.to_vec(), warnings: Vec::new() };
  }
  let mut out = data.to_vec();
  let mut warnings = Vec::new();
  let mut warn = |fmt: &str, args| warnings.push(DiagnosticWarning::new(fmt, args));
  for p in patches {
    if let Some(ref ins) = p.insert {
      match p.id.as_deref() {
        None => out.extend(ins.iter().cloned()),
        Some(gid) => {
          let Some(entry) = find_entry_mut(&mut out, gid) else {
            warn("cannot insert into group %C: not found", vec![gid.to_owned()]);
            continue;
          };
          if let Some(ref exp) = p.name
            && entry.spec_name() != Some(exp.as_str())
          {
            warn("patch name mismatch for %C: expected %C", vec![gid.to_owned(), exp.clone()]);
            continue;
          }
          match entry.group_members_mut() {
            Some(m) => m.extend(ins.iter().cloned()),
            None => warn("cannot insert into group %C: not a group", vec![gid.to_owned()]),
          }
        }
      }
      continue;
    }
    let Some(ref id) = p.id else { continue };
    let Some(entry) = find_entry_mut(&mut out, id) else {
      warn("cannot patch entry %C: not found", vec![id.clone()]);
      continue;
    };
    if let Some(ref exp) = p.name
      && entry.spec_name() != Some(exp.as_str())
    {
      warn("patch name mismatch for %C: expected %C", vec![id.clone(), exp.clone()]);
      continue;
    }
    for (k, v) in &p.overrides {
      entry.set_field(k.clone(), v.clone());
    }
  }
  PatchResult { data: out, warnings }
}

// ── Env interpolation ───────────────────────────────────────────────────────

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

pub fn interpolate_env(v: &ConfigValue, env: &BTreeMap<String, String>, base: &[PathSegment]) -> InterpolateEnvResponse {
  interpolate_env_with(v, env, base)
}

pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
  let (mut path, mut issues) = (base.to_vec(), Vec::new());
  let value = walk(v, env, &mut path, None, &mut issues, None, None, 0);
  InterpolateEnvResponse { value, issues }
}

pub(crate) fn interpolate_env_items_with_provenance<E: EnvLookup>(
  items: &[ConfigValue], env: &E, base: &[PathSegment], mut provenance: Option<&mut ProvenanceMap>,
) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
  let (mut path, mut issues) = (base.to_vec(), Vec::new());
  let mut out = Vec::with_capacity(items.len());
  for (idx, item) in items.iter().enumerate() {
    path.push(PathSegment::Index(idx));
    let prov_prefix = item.spec_id().map(str::to_owned);
    let val = walk(item, env, &mut path, prov_prefix.as_deref(), &mut issues, provenance.as_deref_mut(), None, 1);
    path.pop();
    out.push(val);
  }
  (out, issues)
}

fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
  issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
}

#[allow(clippy::too_many_arguments)]
fn walk<E: EnvLookup>(
  v: &ConfigValue, env: &E, path: &mut Vec<PathSegment>, prov_path: Option<&str>, issues: &mut Vec<InterpolationIssue>, mut provenance: Option<&mut ProvenanceMap>,
  mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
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
      let track = provenance.is_some() || pos_vars.is_some();
      let mut used_vars = Vec::new();
      let mut interp = Interp { input: s, braces, env, path, issues, used_vars: track.then_some(&mut used_vars) };
      let resolved = interp.run(0, s.len(), depth);
      if !used_vars.is_empty() {
        if let (Some(map), Some(p)) = (provenance, prov_path) {
          map.insert(p.to_owned(), ValueProvenance::new(ProvenanceSource::EnvInterpolation { vars: used_vars.clone() }, PRECEDENCE_ENV_INTERPOLATION));
        }
        if let Some(pv) = pos_vars
          && !path.is_empty()
        {
          pv.insert(path.clone(), used_vars);
        }
      }
      ConfigValue::String(resolved)
    }
    ConfigValue::Array(items) => ConfigValue::Array(
      items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
          path.push(PathSegment::Index(idx));
          let child_prov = prov_path.map(|p| format!("{p}.{idx}"));
          let val = walk(item, env, path, child_prov.as_deref(), issues, provenance.as_deref_mut(), pos_vars.as_deref_mut(), depth + 1);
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
          let child_prov = prov_path.map(|p| format!("{p}.{k}"));
          let val = walk(v, env, path, child_prov.as_deref(), issues, provenance.as_deref_mut(), pos_vars.as_deref_mut(), depth + 1);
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
  used_vars: Option<&'a mut Vec<String>>,
}

impl<E: EnvLookup> Interp<'_, E> {
  fn record_var(&mut self, var: &str) {
    if let Some(vars) = self.used_vars.as_deref_mut()
      && !vars.iter().any(|existing| existing == var)
    {
      vars.push(var.to_owned());
    }
  }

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
    let op = b.windows(2).position(|w| w[0] == b':' && (w[1] == b'-' || w[1] == b'?')).map(|p| (p, b[p + 1]));
    match op {
      Some((pos, kind)) if is_var(&expr[..pos]) => {
        let var = &expr[..pos];
        self.record_var(var);
        if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
          return Some(v.to_owned());
        }
        if kind == b'-' {
          let def_raw = &self.input[start + pos + 2..end];
          if def_raw.as_bytes().contains(&b'$') { Some(self.run(start + pos + 2, end, depth + 1)) } else { Some(def_raw.to_owned()) }
        } else {
          let custom = &expr[pos + 2..];
          let msg = if custom.is_empty() { format!("missing or empty required environment variable {var}") } else { format!("missing required environment variable {var}: {custom}") };
          push_issue(self.issues, var, self.path, msg);
          Some(String::new())
        }
      }
      None if is_var(expr) => {
        self.record_var(expr);
        match self.env.get_var(expr) {
          Some(v) => Some(v.to_owned()),
          None => {
            let msg = format!("missing environment variable {expr}");
            push_issue(self.issues, expr, self.path, msg);
            Some(String::new())
          }
        }
      }
      _ => None,
    }
  }
}

fn is_var(s: &str) -> bool {
  let b = s.as_bytes();
  !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

// ── Provenance, prefixed env binding, diff/lookup & sync config resolver ────

/// Default key-segment separator for prefixed environment variable bindings.
pub const DEFAULT_ENV_SEPARATOR: &str = "__";

/// Precedence ranks for provenance layers (higher value wins).
pub const PRECEDENCE_BASE: u16 = 0;
pub const PRECEDENCE_OVERLAY_BASE: u16 = 1;
pub const PRECEDENCE_PATCH: u16 = 100;
pub const PRECEDENCE_ENV_INTERPOLATION: u16 = 200;
pub const PRECEDENCE_ENV_PREFIXED: u16 = 300;
pub const PRECEDENCE_CLI_OVERRIDE: u16 = 400;

pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];

/// Identifies the configuration layer that supplied a resolved value.
///
/// Raw environment variable values are intentionally never stored here to
/// prevent secret leakage in diagnostics or serialized snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceSource {
  BaseFile { path: String },
  OverlayFile { path: String, layer: usize },
  Patch { index: usize },
  EnvInterpolation { vars: Vec<String> },
  EnvPrefixed { var: String },
  CliOverride { key: String },
}

/// Per-key provenance metadata for a resolved configuration path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueProvenance {
  pub source: ProvenanceSource,
  pub precedence: u16,
}

impl ValueProvenance {
  pub fn new(source: ProvenanceSource, precedence: u16) -> Self {
    Self { source, precedence }
  }
}

/// Deterministic, `postcard`-serializable snapshot of all tracked provenance entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceSnapshot {
  pub entries: Vec<(String, ValueProvenance)>,
}

pub(crate) type ProvenanceMap = HashMap<String, ValueProvenance>;

pub(crate) fn snapshot_provenance(map: &ProvenanceMap) -> ProvenanceSnapshot {
  let mut entries: Vec<(String, ValueProvenance)> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
  entries.sort_by(|a, b| a.0.cmp(&b.0));
  ProvenanceSnapshot { entries }
}

fn record_value_paths(prefix: &str, val: &ConfigValue, prov: &ValueProvenance, out: &mut ProvenanceMap) {
  match val {
    ConfigValue::Object(obj) => {
      if obj.is_empty() {
        out.insert(prefix.to_owned(), prov.clone());
        return;
      }
      for (k, v) in obj {
        record_value_paths(&format!("{prefix}.{k}"), v, prov, out);
      }
    }
    ConfigValue::Array(items) => {
      out.insert(prefix.to_owned(), prov.clone());
      for (idx, item) in items.iter().enumerate() {
        record_value_paths(&format!("{prefix}.{idx}"), item, prov, out);
      }
    }
    ConfigValue::RawValue(inner) => record_value_paths(prefix, inner, prov, out),
    _ => {
      out.insert(prefix.to_owned(), prov.clone());
    }
  }
}

pub(crate) fn record_decls_provenance(decls: &[ConfigValue], prov: &ValueProvenance, out: &mut ProvenanceMap) {
  for decl in decls {
    if let Some(id) = decl.spec_id()
      && let Some(fields) = decl.as_object()
    {
      for (k, v) in fields {
        if k != "id" {
          record_value_paths(&format!("{id}.{k}"), v, prov, out);
        }
      }
    }
    if let Some(members) = decl.group_members() {
      record_decls_provenance(members, prov, out);
    }
  }
}

pub(crate) fn record_patches_provenance(patches: &[PatchOptions], out: &mut ProvenanceMap) {
  for (index, patch) in patches.iter().enumerate() {
    let prov = ValueProvenance::new(ProvenanceSource::Patch { index }, PRECEDENCE_PATCH);
    if let Some(ref ins) = patch.insert {
      record_decls_provenance(ins, &prov, out);
      continue;
    }
    let Some(ref id) = patch.id else { continue };
    for (k, v) in &patch.overrides {
      if k != "id" {
        record_value_paths(&format!("{id}.{k}"), v, &prov, out);
      }
    }
  }
}

/// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
///
/// Empty strings remain `ConfigValue::String("")`, non-finite float spellings
/// (`inf`, `NaN`) remain strings, and overflowing integers fall back to strings.
pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
  match raw {
    "" => ConfigValue::String(String::new()),
    "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
    "true" | "True" | "TRUE" => ConfigValue::Bool(true),
    "false" | "False" | "FALSE" => ConfigValue::Bool(false),
    _ => {
      if let Ok(n) = raw.parse::<i64>() {
        return ConfigValue::Int(n);
      }
      if raw.contains(['.', 'e', 'E'])
        && let Ok(f) = raw.parse::<f64>()
        && f.is_finite()
      {
        return ConfigValue::Float(f);
      }
      ConfigValue::String(raw.to_owned())
    }
  }
}

fn has_exact_decl(items: &[ConfigValue], target: &str) -> bool {
  items.iter().any(|item| item.spec_id() == Some(target) || item.group_members().is_some_and(|m| has_exact_decl(m, target)))
}

fn find_decl_mut<'a>(items: &'a mut [ConfigValue], target: &str) -> Option<&'a mut ConfigValue> {
  let exact = has_exact_decl(items, target);
  find_decl_mut_mode(items, target, exact)
}

fn find_decl_mut_mode<'a>(items: &'a mut [ConfigValue], target: &str, exact: bool) -> Option<&'a mut ConfigValue> {
  for item in items {
    let matched = item.spec_id().is_some_and(|id| if exact { id == target } else { id.eq_ignore_ascii_case(target) });
    if matched {
      return Some(item);
    }
    if let Some(found) = item.group_members_mut().and_then(|m| find_decl_mut_mode(m, target, exact)) {
      return Some(found);
    }
  }
  None
}

fn resolve_obj_key(obj: &ConfigObject, seg: &str) -> String {
  if obj.contains_key(seg) {
    return seg.to_owned();
  }
  for (k, _) in obj {
    if k.eq_ignore_ascii_case(seg) {
      return k.clone();
    }
  }
  seg.to_ascii_lowercase()
}

fn set_nested_path(root: &mut ConfigValue, segments: &[&str], value: ConfigValue) -> Option<Vec<String>> {
  if segments.is_empty() {
    return None;
  }
  let mut resolved_keys = Vec::with_capacity(segments.len());
  let mut cur = root;
  for (idx, seg) in segments.iter().enumerate() {
    let obj = cur.as_object_mut()?;
    let key = resolve_obj_key(obj, seg);
    resolved_keys.push(key.clone());
    if idx + 1 == segments.len() {
      obj.insert(key, value);
      return Some(resolved_keys);
    }
    if !obj.contains_key(&key) {
      obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
    }
    cur = obj.get_mut(&key)?;
    cur.as_object_mut()?;
  }
  None
}

pub(crate) fn unwrap_raw(mut v: &ConfigValue) -> &ConfigValue {
  while let ConfigValue::RawValue(inner) = v {
    v = inner;
  }
  v
}

fn is_reserved_or_existing_field(decl: &ConfigValue, first: &str) -> bool {
  DECL_RESERVED_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(first)) || decl.as_object_ref().is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)))
}

/// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
/// and binds coerced scalar values into matching declarations in `items`.
///
/// Returns the list of `(canonical_path, env_var_name)` bindings applied.
pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
  if prefix.is_empty() || env.is_empty() || items.is_empty() {
    return Vec::new();
  }
  let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
  let prefix_has_sep = prefix.ends_with(sep);

  let mut matches: Vec<(&str, &str, &str)> = Vec::new();
  for (k, v) in env {
    let Some(after_prefix) = k.strip_prefix(prefix) else { continue };
    let rest = if prefix_has_sep {
      after_prefix
    } else {
      let Some(stripped) = after_prefix.strip_prefix(sep) else { continue };
      stripped
    };
    if rest.is_empty() || rest.contains('\0') {
      continue;
    }
    matches.push((k.as_str(), rest, v.as_str()));
  }
  if matches.is_empty() {
    return Vec::new();
  }
  matches.sort_unstable_by_key(|(k, _, _)| *k);

  let mut applied = Vec::with_capacity(matches.len());
  for (env_var, rest, raw_val) in matches {
    let segments: Vec<&str> = rest.split(sep).collect();
    if segments.len() < 2 || segments.iter().any(|s| s.is_empty()) || segments[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let Some(decl) = find_decl_mut(items, segments[0]) else { continue };
    let Some(decl_id) = decl.spec_id().map(str::to_owned) else { continue };

    let coerced = coerce_env_scalar(raw_val);
    let bound_keys = if !is_reserved_or_existing_field(decl, segments[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some() {
      let mut path_segs = Vec::with_capacity(segments.len());
      path_segs.push("config");
      path_segs.extend_from_slice(&segments[1..]);
      set_nested_path(decl, &path_segs, coerced)
    } else {
      set_nested_path(decl, &segments[1..], coerced)
    };

    if let Some(keys) = bound_keys {
      let mut canonical = String::with_capacity(decl_id.len() + rest.len() + 2);
      canonical.push_str(&decl_id);
      for key in keys {
        canonical.push('.');
        canonical.push_str(&key);
      }
      applied.push((canonical, env_var.to_owned()));
    }
  }
  applied
}

fn resolve_key_preserve_case(obj: &ConfigObject, seg: &str) -> String {
  if obj.contains_key(seg) { seg.to_owned() } else { obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(seg)).map_or_else(|| seg.to_owned(), |(k, _)| k.clone()) }
}

fn set_nested_preserve_case(root: &mut ConfigValue, segments: &[&str], value: ConfigValue) -> Option<Vec<String>> {
  if segments.is_empty() {
    return None;
  }
  let mut resolved_keys = Vec::with_capacity(segments.len());
  let mut cur = root;
  for (idx, seg) in segments.iter().enumerate() {
    if let ConfigValue::RawValue(inner) = cur {
      cur = inner;
    }
    if idx + 1 == segments.len() {
      match cur {
        ConfigValue::Object(obj) => {
          let key = resolve_key_preserve_case(obj, seg);
          resolved_keys.push(key.clone());
          obj.insert(key, value);
          return Some(resolved_keys);
        }
        ConfigValue::Array(xs) => {
          let i = seg.parse::<usize>().ok()?;
          if i < xs.len() {
            resolved_keys.push(i.to_string());
            xs[i] = value;
            return Some(resolved_keys);
          }
          return None;
        }
        _ => return None,
      }
    }
    match cur {
      ConfigValue::Object(obj) => {
        let key = resolve_key_preserve_case(obj, seg);
        resolved_keys.push(key.clone());
        if !obj.contains_key(&key) {
          obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
        }
        cur = obj.get_mut(&key)?;
      }
      ConfigValue::Array(xs) => {
        let i = seg.parse::<usize>().ok()?;
        resolved_keys.push(i.to_string());
        cur = xs.get_mut(i)?;
      }
      _ => return None,
    }
  }
  None
}

/// Applies raw CLI `--config key=value` overrides in place onto top-level declarations,
/// returning applied `(canonical_path, raw_key)` pairs without storing raw values.
pub fn bind_cli_overrides(items: &mut [ConfigValue], overrides: &[(String, String)]) -> Vec<(String, String)> {
  if items.is_empty() || overrides.is_empty() {
    return Vec::new();
  }
  let mut applied = Vec::with_capacity(overrides.len());
  for (raw_key, raw_val) in overrides {
    let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let target = if let Ok(i) = segs[0].parse::<usize>()
      && i < items.len()
    {
      &mut items[i]
    } else if let Some(decl) = find_decl_mut(items, segs[0]) {
      decl
    } else {
      continue;
    };
    let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
    let parsed = crate::config::parse_cli_config_value(raw_val);
    let bound_keys = if !is_reserved_or_existing_field(target, segs[1]) {
      let mut full = Vec::with_capacity(segs.len());
      full.push("config");
      full.extend_from_slice(&segs[1..]);
      set_nested_preserve_case(target, &full, parsed)
    } else {
      set_nested_preserve_case(target, &segs[1..], parsed)
    };
    if let Some(keys) = bound_keys {
      let mut canonical = String::with_capacity(decl_id.len() + raw_key.len() + 8);
      canonical.push_str(&decl_id);
      for key in keys {
        canonical.push('.');
        canonical.push_str(&key);
      }
      applied.push((canonical, raw_key.clone()));
    }
  }
  applied
}

fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
  let mut counts = HashMap::with_capacity(xs.len());
  for item in xs {
    if let Some(id) = unwrap_raw(item).spec_id() {
      *counts.entry(id).or_insert(0) += 1;
    }
  }
  counts
}

fn array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: &HashMap<&str, usize>) -> String {
  if let Some(id) = unwrap_raw(item).spec_id()
    && counts.get(id) == Some(&1)
    && !id.parse::<usize>().is_ok_and(|n| n < len && n != idx && n.to_string() == id)
  {
    return id.to_owned();
  }
  idx.to_string()
}

fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
  if let Some(found) = xs.iter().enumerate().find(|(_, item)| unwrap_raw(item).spec_id() == Some(seg)) {
    return Some(found);
  }
  if let Some(found) = xs.iter().enumerate().find(|(_, item)| unwrap_raw(item).spec_name() == Some(seg)) {
    return Some(found);
  }
  let idx = seg.parse::<usize>().ok()?;
  xs.get(idx).map(|item| (idx, item))
}

pub fn lookup_config_key_with_paths<'a>(v: &'a ConfigValue, key_path: &str) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
  let mut cur = v;
  let mut semantic_prefix = String::new();
  let mut pos_path = Vec::new();
  let push_sem = |prefix: &mut String, seg: &str| {
    if !prefix.is_empty() {
      prefix.push('.');
    }
    prefix.push_str(seg);
  };
  for seg in key_path.split('.').filter(|s| !s.is_empty()) {
    cur = unwrap_raw(cur);
    match cur {
      ConfigValue::Object(es) => {
        if let Some(val) = es.get(seg) {
          push_sem(&mut semantic_prefix, seg);
          pos_path.push(PathSegment::Key(seg.to_owned()));
          cur = val;
        } else if cur.spec_name().is_some()
          && let Some(cfg_val) = es.get("config")
          && let ConfigValue::Object(cfg_es) = unwrap_raw(cfg_val)
          && let Some(val) = cfg_es.get(seg)
        {
          push_sem(&mut semantic_prefix, "config");
          pos_path.push(PathSegment::Key("config".to_owned()));
          push_sem(&mut semantic_prefix, seg);
          pos_path.push(PathSegment::Key(seg.to_owned()));
          cur = val;
        } else {
          return None;
        }
      }
      ConfigValue::Array(xs) => {
        let (idx, item) = find_array_element(xs, seg)?;
        let counts = array_spec_id_counts(xs);
        let sem = array_semantic_segment(item, idx, xs.len(), &counts);
        push_sem(&mut semantic_prefix, &sem);
        pos_path.push(PathSegment::Index(idx));
        cur = item;
      }
      _ => return None,
    }
  }
  Some((cur, semantic_prefix, pos_path))
}

pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
  lookup_config_key_with_paths(v, key_path).map(|(val, _, _)| val)
}

pub struct DiffLeaf {
  pub path: String,
  pub positional_path: Vec<PathSegment>,
  pub value: ConfigValue,
}

pub fn collect_diff_leaves(v: &ConfigValue, semantic_prefix: &str, pos_path: &mut Vec<PathSegment>, out: &mut Vec<DiffLeaf>) {
  match v {
    ConfigValue::RawValue(i) => collect_diff_leaves(i, semantic_prefix, pos_path, out),
    ConfigValue::Object(es) => {
      if es.is_empty() && !semantic_prefix.is_empty() {
        out.push(DiffLeaf { path: semantic_prefix.to_owned(), positional_path: pos_path.clone(), value: ConfigValue::object(Vec::<(String, ConfigValue)>::new()) });
      } else {
        for (k, val) in es {
          let next = if semantic_prefix.is_empty() { k.clone() } else { format!("{semantic_prefix}.{k}") };
          pos_path.push(PathSegment::Key(k.clone()));
          collect_diff_leaves(val, &next, pos_path, out);
          pos_path.pop();
        }
      }
    }
    ConfigValue::Array(xs) => {
      if xs.is_empty() && !semantic_prefix.is_empty() {
        out.push(DiffLeaf { path: semantic_prefix.to_owned(), positional_path: pos_path.clone(), value: ConfigValue::Array(Vec::new()) });
      } else {
        let counts = array_spec_id_counts(xs);
        for (i, val) in xs.iter().enumerate() {
          let seg = array_semantic_segment(val, i, xs.len(), &counts);
          let next = if semantic_prefix.is_empty() { seg } else { format!("{semantic_prefix}.{seg}") };
          pos_path.push(PathSegment::Index(i));
          collect_diff_leaves(val, &next, pos_path, out);
          pos_path.pop();
        }
      }
    }
    other => {
      if !semantic_prefix.is_empty() {
        out.push(DiffLeaf { path: semantic_prefix.to_owned(), positional_path: pos_path.clone(), value: other.clone() });
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod sync_resolver {
  use std::collections::{BTreeMap, HashMap};
  use std::path::Path;

  use super::*;
  use crate::config::parse_cli_config_value;
  use crate::env::EnvValueSource;
  use crate::env_loader::CliEnvResult;

  pub struct ResolvedConfig {
    pub value: ConfigValue,
    pub mode: String,
    pub file_origins: OriginMap,
    pub env_origins: OriginMap,
  }

  pub fn lookup_winning_file<'a>(file_origins: &'a OriginMap, pos_path: &[PathSegment]) -> &'a str {
    file_origins.get(pos_path).map_or("base", String::as_str)
  }

  pub fn env_origins_for_path<'a>(env_origins: &'a OriginMap, pos_path: &[PathSegment]) -> Option<&'a str> {
    env_origins.get(pos_path).map(String::as_str)
  }

  fn format_path_segments(segs: &[PathSegment]) -> String {
    let mut out = String::new();
    for seg in segs {
      if !out.is_empty() {
        out.push('.');
      }
      match seg {
        PathSegment::Key(k) => out.push_str(k),
        PathSegment::Index(i) => {
          let _ = write!(out, "{i}");
        }
      }
    }
    out
  }

  fn find_decl_pos_path_mode(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment], exact: bool) -> Option<Vec<PathSegment>> {
    for (idx, item) in items.iter().enumerate() {
      let mut cur = prefix.to_vec();
      cur.push(PathSegment::Index(idx));
      let unwrapped = unwrap_raw(item);
      let matched = unwrapped.spec_id().is_some_and(|id| if exact { id == target_id } else { id.eq_ignore_ascii_case(target_id) });
      if matched {
        return Some(cur);
      }
      if let Some(members) = unwrapped.group_members() {
        cur.push(PathSegment::Key("config".to_owned()));
        if let Some(found) = find_decl_pos_path_mode(members, target_id, &cur, exact) {
          return Some(found);
        }
      }
    }
    None
  }

  fn find_decl_pos_path_ci(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment]) -> Option<Vec<PathSegment>> {
    find_decl_pos_path_mode(items, target_id, prefix, true).or_else(|| find_decl_pos_path_mode(items, target_id, prefix, false))
  }

  fn format_env_source(src: &EnvValueSource) -> String {
    match src {
      EnvValueSource::File { file, line } => format!("{file}:{line}"),
      EnvValueSource::ProcessEnv => "process.env".to_owned(),
    }
  }

  fn apply_prefixed_env_to_items(
    items: &mut [ConfigValue], env_map: &HashMap<String, String>, prefix: &str, sources: &BTreeMap<String, EnvValueSource>, root_prefix: &[PathSegment], env_origins: &mut OriginMap,
  ) {
    let bound = bind_prefixed_env(items, env_map, prefix, DEFAULT_ENV_SEPARATOR);
    for (canonical, var_name) in bound {
      let src = sources.get(&var_name).map_or_else(|| "process.env".to_owned(), format_env_source);
      let origin = format!("EnvPrefixed({var_name} via {src})");
      if let Some((decl_id, rest)) = canonical.split_once('.')
        && let Some(mut pos_path) = find_decl_pos_path_mode(items, decl_id, root_prefix, true)
      {
        for seg in rest.split('.').filter(|s| !s.is_empty()) {
          pos_path.push(PathSegment::Key(seg.to_owned()));
        }
        env_origins.insert(pos_path, origin);
      } else {
        let mut fallback = root_prefix.to_vec();
        for seg in canonical.split('.').filter(|s| !s.is_empty()) {
          fallback.push(PathSegment::Key(seg.to_owned()));
        }
        env_origins.insert(fallback, origin);
      }
    }
  }

  fn set_nested_with_origin(root: &mut ConfigValue, segments: &[&str], value: ConfigValue, base_pos: &[PathSegment], source: &str, mut origins: Option<(&mut OriginMap, &mut OriginMap)>) -> bool {
    if segments.is_empty() {
      return false;
    }
    let mut cur = root;
    let mut pos_path = base_pos.to_vec();
    for (idx, seg) in segments.iter().enumerate() {
      if let ConfigValue::RawValue(inner) = cur {
        cur = inner;
      }
      if idx + 1 == segments.len() {
        match cur {
          ConfigValue::Object(obj) => {
            let key = resolve_key_preserve_case(obj, seg);
            pos_path.push(PathSegment::Key(key.clone()));
            if let Some((file_o, env_o)) = origins.as_mut() {
              file_o.retain(|p, _| !p.starts_with(&pos_path));
              env_o.retain(|p, _| !p.starts_with(&pos_path));
              record_leaf_origins(&value, &mut pos_path, source, file_o);
            }
            obj.insert(key, value);
            return true;
          }
          ConfigValue::Array(xs) => {
            if let Ok(i) = seg.parse::<usize>()
              && i < xs.len()
            {
              pos_path.push(PathSegment::Index(i));
              if let Some((file_o, env_o)) = origins.as_mut() {
                file_o.retain(|p, _| !p.starts_with(&pos_path));
                env_o.retain(|p, _| !p.starts_with(&pos_path));
                record_leaf_origins(&value, &mut pos_path, source, file_o);
              }
              xs[i] = value;
              return true;
            }
          }
          _ => {}
        }
        return false;
      }
      match cur {
        ConfigValue::Object(obj) => {
          let key = resolve_key_preserve_case(obj, seg);
          pos_path.push(PathSegment::Key(key.clone()));
          if !obj.contains_key(&key) {
            obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
          }
          let Some(next) = obj.get_mut(&key) else { return false };
          cur = next;
        }
        ConfigValue::Array(xs) => {
          let Ok(i) = seg.parse::<usize>() else { return false };
          let Some(next) = xs.get_mut(i) else { return false };
          pos_path.push(PathSegment::Index(i));
          cur = next;
        }
        _ => return false,
      }
    }
    false
  }

  fn resolve_pos_path_mut<'a>(mut cur: &'a mut ConfigValue, pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    for seg in pos_path {
      if let ConfigValue::RawValue(inner) = cur {
        cur = inner;
      }
      cur = match (cur, seg) {
        (ConfigValue::Array(xs), PathSegment::Index(i)) => xs.get_mut(*i)?,
        (ConfigValue::Object(o), PathSegment::Key(k)) => o.get_mut(k)?,
        _ => return None,
      };
    }
    Some(cur)
  }

  /// CLI `--config` override applicator used by `resolve_config_sync` with origin tracking.
  fn apply_cli_overrides_with_origins(value: &mut ConfigValue, overrides: &[(String, String)], file_origins: &mut OriginMap, env_origins: &mut OriginMap) {
    for (raw_key, raw_val) in overrides {
      let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
      if segs.is_empty() {
        continue;
      }
      let parsed = parse_cli_config_value(raw_val);
      match value {
        ConfigValue::Array(items) if segs.len() >= 2 => {
          let pos_path = if let Ok(i) = segs[0].parse::<usize>()
            && i < items.len()
          {
            Some(vec![PathSegment::Index(i)])
          } else {
            find_decl_pos_path_ci(items, segs[0], &[])
          };
          let Some(pos_path) = pos_path else { continue };
          let Some(target) = resolve_pos_path_mut(value, &pos_path) else { continue };
          let first = segs[1];
          if !is_reserved_or_existing_field(target, first) {
            let mut full = Vec::with_capacity(segs.len());
            full.push("config");
            full.extend_from_slice(&segs[1..]);
            set_nested_with_origin(target, &full, parsed, &pos_path, "cli", Some((file_origins, env_origins)));
          } else {
            set_nested_with_origin(target, &segs[1..], parsed, &pos_path, "cli", Some((file_origins, env_origins)));
          }
        }
        _ => {
          set_nested_with_origin(value, &segs, parsed, &[], "cli", Some((file_origins, env_origins)));
        }
      }
    }
  }

  pub fn resolve_config_sync(cfg_path: &Path, env_res: &CliEnvResult, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> Result<ResolvedConfig, String> {
    let mode = validate_mode_name(&env_res.mode).map_err(|e| e.to_string())?.to_owned();
    let cs = cfg_path.to_string_lossy().into_owned();
    let raw = crate::io::read_bounded_string(cfg_path, crate::io::MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read {cs}: {e}"))?;
    let doc = parse_yaml(&raw);
    if !doc.errors.is_empty() {
      return Err(format_yaml_errors(&cs, &doc.errors));
    }

    let mut file_origins: OriginMap = HashMap::new();
    record_leaf_origins(&doc.value, &mut Vec::new(), "base", &mut file_origins);

    let ov_paths = resolve_overlay_paths(&cs, Some(&mode)).map_err(|e| e.to_string())?;
    let mut merged = doc.value;
    for ov_path in ov_paths.into_iter().flatten() {
      let p = Path::new(&ov_path);
      if !p.exists() {
        continue;
      }
      let ov_raw = crate::io::read_bounded_string(p, crate::io::MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
      match &merged {
        ConfigValue::Array(cur_items) => {
          let layer = parse_overlay_yaml(&ov_path, &ov_raw).map_err(|errs| format_yaml_errors(&ov_path, &errs))?;
          let mut before = Vec::new();
          collect_diff_leaves(&merged, "", &mut Vec::new(), &mut before);
          let before_map: HashMap<&str, &DiffLeaf> = before.iter().map(|leaf| (leaf.path.as_str(), leaf)).collect();
          let prev_origins = std::mem::take(&mut file_origins);
          let patches = overlay_layers_to_patches(cur_items, &[layer.as_slice()]);
          let next_items = apply_patches(cur_items, &patches).data;
          merged = ConfigValue::Array(next_items);
          let mut after = Vec::new();
          collect_diff_leaves(&merged, "", &mut Vec::new(), &mut after);
          for leaf in after {
            let origin = match before_map.get(leaf.path.as_str()) {
              Some(prev) if prev.value == leaf.value => prev_origins.get(&prev.positional_path).cloned().unwrap_or_else(|| "base".to_owned()),
              _ => ov_path.clone(),
            };
            file_origins.insert(leaf.positional_path, origin);
          }
        }
        ConfigValue::Object(_) => {
          let ov_doc = parse_yaml(&ov_raw);
          if !ov_doc.errors.is_empty() {
            return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
          }
          merged = merge_objects_tracked(&merged, &ov_doc.value, &mut Vec::new(), &ov_path, Some(&mut file_origins));
        }
        _ => {
          let ov_doc = parse_yaml(&ov_raw);
          if !ov_doc.errors.is_empty() {
            return Err(format_yaml_errors(&ov_path, &ov_doc.errors));
          }
          file_origins.clear();
          record_leaf_origins(&ov_doc.value, &mut Vec::new(), &ov_path, &mut file_origins);
          merged = ov_doc.value;
        }
      }
    }

    let mut pos_vars: HashMap<Vec<PathSegment>, Vec<String>> = HashMap::new();
    let (mut path, mut issues) = (Vec::new(), Vec::new());
    let mut resolved_value = walk(&merged, env_res.loaded.env.as_map(), &mut path, None, &mut issues, None, Some(&mut pos_vars), 0);
    if !issues.is_empty() {
      let msg = issues
        .iter()
        .map(|iss| {
          let loc = iss.location.as_ref().map_or_else(
            || format!("{cs}:1:1"),
            |l| {
              let fname = if l.filename.is_empty() { cs.as_str() } else { l.filename.as_str() };
              format!("{fname}:{}:{}", l.line, l.column)
            },
          );
          let kp = format_path_segments(&iss.path);
          if kp.is_empty() { format!("{loc}: {}", iss.message) } else { format!("{loc} ({kp}): {}", iss.message) }
        })
        .collect::<Vec<_>>()
        .join("; ");
      return Err(msg);
    }

    let mut env_origins: OriginMap = HashMap::new();
    for (p, vars) in pos_vars {
      let srcs: Vec<String> = vars.iter().filter_map(|v| env_res.loaded.sources.get(v).map(format_env_source)).collect();
      if !srcs.is_empty() {
        env_origins.insert(p, srcs.join(", "));
      }
    }

    if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty()) {
      let env_hash: HashMap<String, String> = env_res.loaded.env.as_map().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
      match &mut resolved_value {
        ConfigValue::Array(items) => {
          apply_prefixed_env_to_items(items, &env_hash, prefix, &env_res.loaded.sources, &[], &mut env_origins);
        }
        ConfigValue::Object(obj) => {
          if let Some(ConfigValue::Array(items)) = obj.get_mut("plugins") {
            apply_prefixed_env_to_items(items, &env_hash, prefix, &env_res.loaded.sources, &[PathSegment::Key("plugins".to_owned())], &mut env_origins);
          }
        }
        _ => {}
      }
    }
    if !cli_overrides.is_empty() {
      apply_cli_overrides_with_origins(&mut resolved_value, cli_overrides, &mut file_origins, &mut env_origins);
    }

    Ok(ResolvedConfig { value: resolved_value, mode, file_origins, env_origins })
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use sync_resolver::{ResolvedConfig, env_origins_for_path, lookup_winning_file, resolve_config_sync};
