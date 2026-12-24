use crate::config::{ConfigValueJson, merge_objects_tracked};
use crate::include::{DiagnosticWarning, group_members};
use crate::{GROUP_NAME, MAX_EVAL_DEPTH, MAX_EVAL_NODES};
use cordis_spec::ConfigObject;
use cordis_spec::value::ConfigValue;
use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct YamlError { message: String, line: usize, column: usize, filename: Option<String> }
  #[derive(Debug, Clone, PartialEq)]
  pub struct ParsedDocument { value: ConfigValue, errors: Vec<YamlError>, root_pos: Option<(usize, usize)> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct InvalidModeError { mode: String, reason: String }
  #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
  pub struct PatchOptions { id: Option<String>, insert: Option<Vec<ConfigValue>>, name: Option<String>, overrides: HashMap<String, ConfigValue> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct PatchResult { data: Vec<ConfigValue>, warnings: Vec<DiagnosticWarning> }
}
impl YamlError {
  pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
    Self { message: message.into(), line, column, filename: None }
  }
  fn at(message: impl Into<String>, span: Span) -> Self {
    Self::new(message, span.start.line(), span.start.col() + 1)
  }
}
impl_err!(YamlError, |s, f| {
  if let Some(file) = &s.filename {
    write!(f, "{file}:")?;
  }
  write!(f, "{}:{}: {}", s.line, s.column, s.message)
});
impl_err!(InvalidModeError, |s, f| write!(f, "invalid config mode {:?}: {}", s.mode, s.reason));
impl PatchOptions {
  pub fn set_override(&mut self, key: String, value: ConfigValue) {
    self.overrides.insert(key, value);
  }
}
pub fn resolve_core_scalar(s: &str) -> ConfigValue {
  parse_scalar(s, true)
}
enum Frame {
  Seq(Vec<ConfigValue>, usize),
  Map(Vec<(String, ConfigValue, bool)>, Option<(String, bool)>, usize),
}
pub fn parse_yaml(content: &str) -> ParsedDocument {
  let (mut errors, mut stack, mut anchors) = (Vec::new(), Vec::with_capacity(8), HashMap::<usize, (ConfigValue, usize)>::new());
  let (mut root, mut root_pos, mut budget) = (None, None, MAX_EVAL_NODES);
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
        let Some((anchored, node_count)) = anchors.get(&aid) else {
          errors.push(YamlError::at(format!("Unresolved alias #{aid}"), span));
          push_val(ConfigValue::Null, &mut stack, &mut root);
          continue;
        };
        if *node_count > budget {
          errors.push(lim_err(span));
          break;
        }
        budget -= *node_count;
        push_val(anchored.clone(), &mut stack, &mut root);
      }
      Event::Scalar(text, style, aid, tag) => {
        if budget == 0 {
          errors.push(lim_err(span));
          break;
        }
        budget -= 1;
        let raw = text.as_ref();
        let val = match (tag.as_deref(), tag_sfx(tag.as_deref())) {
          (None, _) | (_, Some("raw")) if style == ScalarStyle::Plain => resolve_core_scalar(raw),
          (None, _) | (_, Some("raw" | "str")) => ConfigValue::String(raw.to_owned()),
          (_, Some("null")) => ConfigValue::Null,
          (_, Some("bool" | "int" | "float")) => resolve_core_scalar(raw),
          (Some(t), _) => {
            errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span));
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
          anchors.insert(aid, (val.clone(), 1));
        }
        push_val(val, &mut stack, &mut root);
      }
      Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
        if stack.len() >= MAX_EVAL_DEPTH || budget == 0 {
          errors.push(if stack.len() >= MAX_EVAL_DEPTH { YamlError::at(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), span) } else { lim_err(span) });
          break;
        }
        budget -= 1;
        if let Some(t) = tag.as_deref()
          && !matches!(tag_sfx(Some(t)), Some("raw" | "seq" | "map"))
        {
          errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span));
        }
        stack.push(if matches!(event, Event::SequenceStart(..)) { Frame::Seq(Vec::new(), aid) } else { Frame::Map(Vec::new(), None, aid) });
      }
      Event::SequenceEnd | Event::MappingEnd => {
        let Some(frame) = stack.pop() else { continue };
        let (val, aid) = match frame {
          Frame::Seq(items, aid) => (ConfigValue::Array(items), aid),
          Frame::Map(entries, _, aid) => {
            let (mut obj, mut merges) = (ConfigObject::new(), Vec::new());
            for (k, v, m) in entries {
              if m {
                merges.push(v);
              } else {
                obj.insert(k, v);
              }
            }
            merges.iter().for_each(|m| apply_merge(&mut obj, m));
            (ConfigValue::Object(obj), aid)
          }
        };
        if aid != 0 {
          anchors.insert(aid, (val.clone(), subtree_node_count(&val, MAX_EVAL_NODES.saturating_add(1))));
        }
        push_val(val, &mut stack, &mut root);
      }
    }
  }
  ParsedDocument { value: root.unwrap_or(ConfigValue::Null), errors, root_pos }
}
// ── Mode overlays & patching ────────────────────────────────────────────────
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
  let (dir, file) = base_path.rfind(['/', '\\']).map_or(("", base_path), |i| (&base_path[..=i], &base_path[i + 1..]));
  if file.is_empty() {
    return Ok([None, None, None]);
  }
  let (stem, ext) = file.rfind('.').filter(|&i| i > 0).map_or((file, ""), |i| (&file[..i], &file[i..]));
  Ok([Some(format!("{dir}{stem}.local{ext}")), mode.map(|m| format!("{dir}{stem}.{m}{ext}")), mode.map(|m| format!("{dir}{stem}.{m}.local{ext}"))])
}
pub fn parse_overlay_yaml(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
  parse_top_level_array(filename, content)
}
pub fn overlay_layers_to_patches(base_data: &[ConfigValue], layers: &[&[ConfigValue]]) -> Vec<PatchOptions> {
  let mut known: HashMap<&str, Cow<'_, ConfigValue>> = HashMap::with_capacity(base_data.len());
  index_entries(base_data, &mut known);
  let (mut patches, mut empty_path) = (Vec::new(), Vec::new());
  for &layer in layers {
    for entry in layer {
      let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
        patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() });
        index_entries(std::slice::from_ref(entry), &mut known);
        continue;
      };
      let (Some(fields), Some(existing)) = (entry.as_object(), known.get_mut(id)) else { continue };
      let mut patch = PatchOptions { id: Some(id.to_owned()), overrides: HashMap::with_capacity(fields.len()), ..Default::default() };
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
        patch.overrides.insert(key.clone(), eff.clone());
        existing.to_mut().set_field(key.clone(), eff);
      }
      if !patch.overrides.is_empty() {
        patches.push(patch);
      }
    }
  }
  patches
}
pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
  if patches.is_empty() {
    return PatchResult { data: data.to_vec(), warnings: Vec::new() };
  }
  let (mut out, mut warnings, mut id_index, mut prefix) = (data.to_vec(), Vec::new(), HashMap::with_capacity(data.len()), Vec::new());
  index_entry_paths(&out, &mut prefix, 0, &mut id_index);
  for p in patches {
    if let Some(ref ins) = p.insert {
      match p.id.as_deref() {
        None => {
          let start = out.len();
          out.extend(ins.iter().cloned());
          prefix.clear();
          index_entry_paths(&out[start..], &mut prefix, start, &mut id_index);
        }
        Some(gid) => {
          let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, gid, p.name.as_deref(), "cannot insert into group %C: not found", &mut warnings) else { continue };
          let Some(m) = crate::include::group_members_mut(entry) else {
            warnings.push(DiagnosticWarning::new("cannot insert into group %C: not a group", vec![gid.to_owned()]));
            continue;
          };
          let start = m.len();
          m.extend(ins.iter().cloned());
          prefix.clear();
          prefix.extend_from_slice(&path);
          index_entry_paths(&m[start..], &mut prefix, start, &mut id_index);
        }
      }
      continue;
    }
    let Some(ref id) = p.id else { continue };
    let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, id, p.name.as_deref(), "cannot patch entry %C: not found", &mut warnings) else { continue };
    let old_id = entry.spec_id().map(str::to_owned);
    let touches_group = p.overrides.contains_key("name") || (entry.spec_name() == Some(GROUP_NAME) && p.overrides.contains_key("config"));
    if touches_group && let Some(old_members) = group_members(entry) {
      remove_subtree_paths(old_members, &path, &mut id_index);
    }
    for (k, v) in &p.overrides {
      entry.set_field(k.clone(), v.clone());
    }
    let new_id = entry.spec_id();
    if old_id.as_deref() != new_id {
      if let Some(old) = old_id
        && id_index.get(&old).is_some_and(|p| p == &path)
      {
        id_index.remove(&old);
      }
      if let Some(nid) = new_id {
        id_index.entry(nid.to_owned()).or_insert_with(|| path.clone());
      }
    }
    if touches_group && let Some(new_members) = group_members(entry) {
      prefix.clear();
      prefix.extend_from_slice(&path);
      index_entry_paths(new_members, &mut prefix, 0, &mut id_index);
    }
  }
  PatchResult { data: out, warnings }
}
pub fn dump_json(value: &ConfigValue) -> String {
  serde_json::to_string_pretty(&ConfigValueJson(value)).unwrap_or_default()
}
pub fn dump_json_array(items: &[ConfigValue]) -> String {
  let wrapped: Vec<ConfigValueJson<'_>> = items.iter().map(ConfigValueJson).collect();
  serde_json::to_string_pretty(&wrapped).unwrap_or_default()
}
pub fn dump_yaml(value: &ConfigValue) -> String {
  let mut out = String::new();
  write_yaml(&mut out, value, 0);
  if out.ends_with('\n') {
    out.pop();
  }
  out
}

pub(crate) fn parse_scalar(s: &str, yaml_extras: bool) -> ConfigValue {
  match s {
    "" | "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
    "true" | "True" | "TRUE" => ConfigValue::Bool(true),
    "false" | "False" | "FALSE" => ConfigValue::Bool(false),
    ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" if yaml_extras => ConfigValue::Float(f64::INFINITY),
    "-.inf" | "-.Inf" | "-.INF" if yaml_extras => ConfigValue::Float(f64::NEG_INFINITY),
    ".nan" | ".NaN" | ".NAN" if yaml_extras => ConfigValue::Float(f64::NAN),
    _ => {
      let int_val = if yaml_extras {
        s.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok()).or_else(|| s.strip_prefix("0o").and_then(|o| i64::from_str_radix(o, 8).ok())).or_else(|| s.parse().ok())
      } else {
        s.parse().ok()
      };
      if let Some(v) = int_val {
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
    ConfigValue::String(s) => s.clone(),
    ConfigValue::Int(i) => i.to_string(),
    ConfigValue::Float(f) => f.to_string(),
    ConfigValue::Bool(b) => b.to_string(),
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
    ConfigValue::Array(items) => items.iter().filter_map(ConfigValue::as_object_ref).for_each(merge),
    _ => {}
  }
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

fn subtree_node_count(val: &ConfigValue, cap: usize) -> usize {
  fn walk(v: &ConfigValue, acc: &mut usize, cap: usize) {
    if *acc >= cap {
      return;
    }
    *acc += 1;
    match v {
      ConfigValue::Array(a) => {
        for item in a {
          walk(item, acc, cap);
          if *acc >= cap {
            return;
          }
        }
      }
      ConfigValue::Object(m) => {
        for (_, item) in m {
          walk(item, acc, cap);
          if *acc >= cap {
            return;
          }
        }
      }
      _ => {}
    }
  }
  let mut count = 0usize;
  walk(val, &mut count, cap);
  count
}

fn tag_sfx(tag: Option<&saphyr_parser::Tag>) -> Option<&str> {
  tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:").map(|t| t.suffix.as_str())
}

pub(crate) fn parse_top_level_array(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
  let mut doc = parse_yaml(content);
  let fname = (!filename.is_empty()).then(|| filename.to_owned());
  if !doc.errors.is_empty() {
    doc.errors.iter_mut().for_each(|e| e.filename = fname.clone());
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

pub(crate) fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String {
  errs.iter().map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message)).collect::<Vec<_>>().join("; ")
}

fn index_entries<'a>(list: &'a [ConfigValue], index: &mut HashMap<&'a str, Cow<'a, ConfigValue>>) {
  for entry in list {
    if let Some(id) = entry.spec_id() {
      index.insert(id, Cow::Borrowed(entry));
    }
    if let Some(children) = group_members(entry) {
      index_entries(children, index);
    }
  }
}

fn index_entry_paths(list: &[ConfigValue], prefix: &mut Vec<usize>, start_offset: usize, index: &mut HashMap<String, Vec<usize>>) {
  for (i, item) in list.iter().enumerate() {
    prefix.push(start_offset + i);
    if let Some(id) = item.spec_id() {
      index.entry(id.to_owned()).or_insert_with(|| prefix.clone());
    }
    if let Some(members) = group_members(item) {
      index_entry_paths(members, prefix, 0, index);
    }
    prefix.pop();
  }
}

fn remove_subtree_paths(list: &[ConfigValue], group_path: &[usize], index: &mut HashMap<String, Vec<usize>>) {
  let mut stack: Vec<&[ConfigValue]> = vec![list];
  while let Some(items) = stack.pop() {
    for item in items {
      if let Some(id) = item.spec_id()
        && index.get(id).is_some_and(|p| p.len() > group_path.len() && p.starts_with(group_path))
      {
        index.remove(id);
      }
      if let Some(members) = group_members(item) {
        stack.push(members);
      }
    }
  }
}

fn entry_by_path_mut<'a>(list: &'a mut [ConfigValue], path: &[usize]) -> Option<&'a mut ConfigValue> {
  let (&first, rest) = path.split_first()?;
  let mut cur = list.get_mut(first)?;
  for &idx in rest {
    cur = crate::include::group_members_mut(cur)?.get_mut(idx)?;
  }
  Some(cur)
}

fn resolve_patch_target<'a>(
  out: &'a mut [ConfigValue], id_index: &HashMap<String, Vec<usize>>, id: &str, exp: Option<&str>, missing_fmt: &str, warnings: &mut Vec<DiagnosticWarning>,
) -> Option<(Vec<usize>, &'a mut ConfigValue)> {
  let Some(path) = id_index.get(id).cloned() else {
    warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
    return None;
  };
  let Some(entry) = entry_by_path_mut(out, &path) else {
    warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
    return None;
  };
  if let Some(e) = exp
    && entry.spec_name() != Some(e)
  {
    warnings.push(DiagnosticWarning::new("patch name mismatch for %C: expected %C", vec![id.to_owned(), e.to_owned()]));
    return None;
  }
  Some((path, entry))
}

fn yaml_str(s: &str) -> String {
  let plain = !s.is_empty()
    && s.trim() == s
    && matches!(parse_scalar(s, true), ConfigValue::String(_))
    && !s.starts_with(['-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`'])
    && !s.starts_with("0x")
    && !s.starts_with("0o")
    && s.parse::<f64>().is_err()
    && !s.ends_with(':')
    && !s.contains(": ")
    && !s.contains(" #")
    && !s.chars().any(|c| c.is_control() || matches!(c, ',' | '[' | ']' | '{' | '}'));
  if plain { s.to_owned() } else { serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")) }
}

fn yaml_inline(v: &ConfigValue) -> Option<String> {
  match v {
    ConfigValue::Null => Some("null".into()),
    ConfigValue::Bool(b) => Some(b.to_string()),
    ConfigValue::Int(i) => Some(i.to_string()),
    ConfigValue::Float(f) if f.is_nan() => Some(".nan".into()),
    ConfigValue::Float(f) if f.is_infinite() => Some(if f.is_sign_positive() { ".inf" } else { "-.inf" }.into()),
    ConfigValue::Float(f) => {
      let s = f.to_string();
      Some(if s.contains(['.', 'e', 'E']) { s } else { format!("{s}.0") })
    }
    ConfigValue::String(s) => Some(yaml_str(s)),
    ConfigValue::Array(a) if a.is_empty() => Some("[]".into()),
    ConfigValue::Object(m) if m.is_empty() => Some("{}".into()),
    _ => None,
  }
}

fn write_yaml(out: &mut String, val: &ConfigValue, indent: usize) {
  write_yaml_depth(out, val, indent, 0);
}

fn write_yaml_depth(out: &mut String, val: &ConfigValue, indent: usize, depth: usize) {
  if depth > crate::MAX_EVAL_DEPTH {
    let _ = writeln!(out, "{:indent$}null", "");
    return;
  }
  if let Some(s) = yaml_inline(val) {
    let _ = writeln!(out, "{:indent$}{s}", "");
    return;
  }
  let write_kv = |out: &mut String, pfx: &str, k: &str, v: &ConfigValue, next_ind: usize| match yaml_inline(v) {
    Some(s) => {
      let _ = writeln!(out, "{pfx}{}: {s}", yaml_str(k));
    }
    None => {
      let _ = writeln!(out, "{pfx}{}:", yaml_str(k));
      write_yaml_depth(out, v, next_ind, depth + 1);
    }
  };
  match val {
    ConfigValue::Object(es) => es.iter().for_each(|(k, v)| write_kv(out, &format!("{:indent$}", ""), k, v, indent + 2)),
    ConfigValue::Array(xs) => {
      for item in xs {
        if let Some(s) = yaml_inline(item) {
          let _ = writeln!(out, "{:indent$}- {s}", "");
        } else if let ConfigValue::Object(es) = item {
          for (i, (k, v)) in es.iter().enumerate() {
            let pfx = if i == 0 { format!("{:indent$}- ", "") } else { format!("{:pad$}", "", pad = indent + 2) };
            write_kv(out, &pfx, k, v, indent + 4);
          }
        } else {
          let _ = writeln!(out, "{:indent$}-", "");
          write_yaml_depth(out, item, indent + 2, depth + 1);
        }
      }
    }
    _ => {}
  }
}
