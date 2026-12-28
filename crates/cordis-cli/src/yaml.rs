#[cfg(feature = "json")]
use crate::config::ConfigValueJson;
use crate::config::merge_objects_tracked;
use crate::include::{DiagnosticWarning, group_members};
use crate::{GROUP_NAME, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_YAML_EXPANDED_BYTES};
use cordis_integrity::FxHashMap;
use cordis_spec::{ConfigObject, value::ConfigValue};
use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashMap, fmt::Write as _};
#[inline]
fn push_i64(out: &mut String, n: i64) {
  let mut buf = [0u8; 21];
  std::str::from_utf8(cordis_integrity::ascii::fmt_i64(n, &mut buf)).into_iter().for_each(|s| out.push_str(s));
}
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidModeError {
  pub mode: String,
  pub reason: String,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchOptions {
  pub id: Option<String>,
  pub insert: Option<Vec<ConfigValue>>,
  pub name: Option<String>,
  pub overrides: HashMap<String, ConfigValue>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchResult {
  pub data: Vec<ConfigValue>,
  pub warnings: Vec<DiagnosticWarning>,
}
impl YamlError {
  pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
    Self { message: message.into(), line, column, filename: None }
  }
  fn at(message: impl Into<String>, span: Span) -> Self {
    Self::new(message, span.start.line(), span.start.col() + 1)
  }
}
impl PatchOptions {
  pub fn set_override(&mut self, key: String, value: ConfigValue) {
    self.overrides.insert(key, value);
  }
}
pub fn resolve_core_scalar(s: &str) -> ConfigValue {
  parse_scalar(s, true)
}
pub fn parse_overlay_yaml(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
  parse_top_level_array(filename, content)
}
pub(crate) fn entry_by_path_mut<'a>(list: &'a mut [ConfigValue], path: &[usize]) -> Option<&'a mut ConfigValue> {
  let (&first, rest) = path.split_first()?;
  rest.iter().try_fold(list.get_mut(first)?, |cur, &idx| crate::include::group_members_mut(cur)?.get_mut(idx))
}
#[inline]
fn write_yaml_str(out: &mut String, s: &str) {
  if is_plain_yaml_str(s) { out.push_str(s) } else { write_yaml_quoted(out, s) }
}
impl std::fmt::Display for YamlError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    self.filename.as_deref().map(|file| write!(f, "{file}:")).transpose()?;
    write!(f, "{}:{}: {}", self.line, self.column, self.message)
  }
}
impl std::error::Error for YamlError {}
impl std::fmt::Display for InvalidModeError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "invalid config mode {:?}: {}", self.mode, self.reason)
  }
}
impl std::error::Error for InvalidModeError {}
enum Frame {
  Seq(Vec<ConfigValue>, usize),
  Map(Vec<(String, ConfigValue)>, Vec<ConfigValue>, Option<(String, bool)>, usize),
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum EntryPath {
  Top(usize),
  Nested(Vec<usize>),
}
#[inline]
fn is_plain_str_key(s: &str) -> bool {
  s.as_bytes().first().is_some_and(|b| !matches!(b, b'0'..=b'9' | b'+' | b'-' | b'.' | b'~'))
    && (s.len() > 5 || !matches!(s, "null" | "Null" | "NULL" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"))
}
const YAML_NODE_OVERHEAD_BYTES: usize = 64;
pub fn parse_yaml(content: &str) -> ParsedDocument {
  parse_yaml_with_limits(content, MAX_EVAL_NODES, MAX_YAML_EXPANDED_BYTES)
}
static WARM_OBJECT_HASH_SEED: std::sync::Once = std::sync::Once::new();
pub fn parse_yaml_with_limits(content: &str, max_nodes: usize, max_bytes: usize) -> ParsedDocument {
  WARM_OBJECT_HASH_SEED.call_once(|| {
    let _ = ConfigObject::from_entries((0..9).map(|i| (i.to_string(), ConfigValue::Null)).collect());
  });
  let (mut errors, mut stack, mut anchors, mut root, mut root_pos) = (Vec::new(), Vec::with_capacity(8), FxHashMap::<usize, (ConfigValue, usize, usize, usize)>::default(), None, None);
  let (mut node_budget, mut byte_budget) = (max_nodes, max_bytes);
  let depth_lim_err = |span| YamlError::at(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), span);
  let node_lim_err = |span| YamlError::at(format!("YAML node limit exceeded (max {max_nodes})"), span);
  let byte_lim_err = |span| YamlError::at(format!("YAML expanded byte limit exceeded (max {max_bytes})"), span);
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
        let Some((anchored, node_count, byte_size, anchored_depth)) = anchors.get(&aid) else {
          errors.push(YamlError::at(format!("Unresolved alias #{aid}"), span));
          push_val(ConfigValue::Null, &mut stack, &mut root);
          continue;
        };
        if stack.len().saturating_add(*anchored_depth) > MAX_EVAL_DEPTH {
          errors.push(depth_lim_err(span));
          break;
        }
        if *node_count > node_budget {
          errors.push(node_lim_err(span));
          break;
        }
        if *byte_size > byte_budget {
          errors.push(byte_lim_err(span));
          break;
        }
        node_budget -= *node_count;
        byte_budget -= *byte_size;
        push_val(anchored.clone(), &mut stack, &mut root);
      }
      Event::Scalar(text, style, aid, tag) => {
        if node_budget == 0 {
          errors.push(node_lim_err(span));
          break;
        }
        let cost = YAML_NODE_OVERHEAD_BYTES.saturating_add(text.len());
        if cost > byte_budget {
          errors.push(byte_lim_err(span));
          break;
        }
        node_budget -= 1;
        byte_budget -= cost;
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
        if style != ScalarStyle::Plain
          && val.as_str() == Some("<<")
          && let Some(Frame::Map(_, _, pk @ None, ..)) = stack.last_mut()
        {
          *pk = Some(("<<".to_owned(), false));
          continue;
        }
        (aid != 0).then(|| anchors.insert(aid, (val.clone(), 1, scalar_byte_cost(&val), 0)));
        push_val(val, &mut stack, &mut root);
      }
      Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
        if stack.len() >= MAX_EVAL_DEPTH {
          errors.push(depth_lim_err(span));
          break;
        }
        if node_budget == 0 {
          errors.push(node_lim_err(span));
          break;
        }
        if YAML_NODE_OVERHEAD_BYTES > byte_budget {
          errors.push(byte_lim_err(span));
          break;
        }
        node_budget -= 1;
        byte_budget -= YAML_NODE_OVERHEAD_BYTES;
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
            let mut merge_err = None;
            let mut budgets = (node_budget, byte_budget);
            for m in &merges {
              if let Err(err) = apply_merge(&mut obj, m, stack.len(), &mut budgets, (max_nodes, max_bytes), span) {
                merge_err = Some(err);
                break;
              }
            }
            (node_budget, byte_budget) = budgets;
            if let Some(err) = merge_err {
              errors.push(err);
              break;
            }
            (ConfigValue::Object(obj), aid)
          }
        };
        if aid != 0 {
          let (nodes, bytes, depth) = subtree_cost(&val, max_nodes.saturating_add(1), max_bytes.saturating_add(1));
          anchors.insert(aid, (val.clone(), nodes, bytes, depth));
        }
        push_val(val, &mut stack, &mut root);
      }
    }
  }
  ParsedDocument { value: root.unwrap_or(ConfigValue::Null), errors, root_pos }
}
pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
  let t = mode.trim();
  let bad = [
    (mode.contains('\0'), "mode name cannot contain null bytes"),
    (mode.contains(['/', '\\']), "mode name cannot contain path separators"),
    (t.is_empty(), "mode name cannot be empty"),
    (t == "." || t == ".." || t.contains(".."), "mode name cannot contain '..' segments"),
  ];
  bad.into_iter().find_map(|(c, r)| c.then(|| Err(InvalidModeError { mode: mode.to_owned(), reason: r.to_owned() }))).unwrap_or(Ok(t))
}
pub fn resolve_overlay_paths(base_path: &str, mode: Option<&str>) -> Result<[Option<String>; 3], InvalidModeError> {
  let mode = mode.map(validate_mode_name).transpose()?;
  let (dir, file) = base_path.rfind(['/', '\\']).map_or(("", base_path), |i| (&base_path[..=i], &base_path[i + 1..]));
  let false = file.is_empty() else { return Ok([None, None, None]) };
  let (stem, ext) = file.rfind('.').filter(|&i| i > 0).map_or((file, ""), |i| (&file[..i], &file[i..]));
  Ok([Some(format!("{dir}{stem}.local{ext}")), mode.map(|m| format!("{dir}{stem}.{m}{ext}")), mode.map(|m| format!("{dir}{stem}.{m}.local{ext}"))])
}
pub fn overlay_layers_to_patches(base_data: &[ConfigValue], layers: &[&[ConfigValue]]) -> Vec<PatchOptions> {
  let total_layer_entries: usize = layers.iter().map(|l| l.len()).sum();
  let mut id_uses: FxHashMap<&str, u32> = FxHashMap::with_capacity_and_hasher(total_layer_entries, Default::default());
  layers.iter().flat_map(|l| l.iter()).filter_map(ConfigValue::spec_id).for_each(|id| *id_uses.entry(id).or_insert(0) += 1);
  let mut known: FxHashMap<&str, Cow<'_, ConfigValue>> = FxHashMap::with_capacity_and_hasher(base_data.len(), Default::default());
  index_entries(base_data, &mut known);
  let (mut patches, mut empty_path) = (Vec::with_capacity(total_layer_entries), Vec::new());
  for &layer in layers {
    for entry in layer {
      let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
        _ = (patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() }), index_entries(std::slice::from_ref(entry), &mut known));
        continue;
      };
      let remaining = id_uses.get_mut(id).map_or(0, |c| (*c = c.saturating_sub(1), *c).1);
      let (Some(fields), Some(existing)) = (entry.as_object(), known.get_mut(id)) else { continue };
      let mut patch = PatchOptions { id: Some(id.to_owned()), overrides: HashMap::with_capacity(fields.len()), ..Default::default() };
      for (key, value) in fields {
        let false = key == "id" else { continue };
        if key == "name" && existing.spec_name() == value.as_str() {
          patch.name = value.as_str().map(str::to_owned);
          continue;
        }
        let eff = match (key.as_str(), existing.get("config")) {
          ("config", Some(ex)) => merge_objects_tracked(ex, value, &mut empty_path, "", None),
          _ => value.clone(),
        };
        if remaining > 0 {
          _ = (patch.overrides.insert(key.clone(), eff.clone()), existing.to_mut().set_field(key.clone(), eff));
        } else {
          patch.overrides.insert(key.clone(), eff);
        }
      }
      (!patch.overrides.is_empty()).then(|| patches.push(patch));
    }
  }
  patches
}
pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
  let false = patches.is_empty() else { return PatchResult { data: data.to_vec(), warnings: Vec::new() } };
  let (mut out, mut warnings, mut id_index, mut prefix) = (data.to_vec(), Vec::new(), FxHashMap::with_capacity_and_hasher(data.len(), Default::default()), Vec::new());
  index_entry_paths(&out, &mut prefix, 0, &mut id_index);
  for p in patches {
    if let Some(ref ins) = p.insert {
      match p.id.as_deref() {
        None => {
          let start = out.len();
          _ = (out.extend(ins.iter().cloned()), prefix.clear(), index_entry_paths(&out[start..], &mut prefix, start, &mut id_index));
        }
        Some(gid) => {
          let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, gid, p.name.as_deref(), "cannot insert into group %C: not found", &mut warnings) else { continue };
          let Some(m) = crate::include::group_members_mut(entry) else {
            warnings.push(DiagnosticWarning::new("cannot insert into group %C: not a group", vec![gid.to_owned()]));
            continue;
          };
          let start = m.len();
          _ = (m.extend(ins.iter().cloned()), prefix.clear(), prefix.extend_from_slice(path.as_slice()), index_entry_paths(&m[start..], &mut prefix, start, &mut id_index));
        }
      }
      continue;
    }
    let Some(ref id) = p.id else { continue };
    let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, id, p.name.as_deref(), "cannot patch entry %C: not found", &mut warnings) else { continue };
    let mutates_id = p.overrides.contains_key("id");
    let old_id = mutates_id.then(|| entry.spec_id().map(str::to_owned)).flatten();
    let touches_group = p.overrides.contains_key("name") || (entry.spec_name() == Some(GROUP_NAME) && p.overrides.contains_key("config"));
    touches_group.then(|| group_members(entry).map(|m| remove_subtree_paths(m, path.as_slice(), &mut id_index)));
    if let ConfigValue::Object(obj) = entry {
      if p.overrides.keys().any(|k| !obj.contains_key(k)) {
        let mut entries = Vec::with_capacity(obj.len() + p.overrides.len());
        entries.extend_from_slice(obj.as_slice());
        let mut sorted: Vec<(&String, &ConfigValue)> = p.overrides.iter().collect();
        sorted.sort_unstable_by_key(|(a, _)| *a);
        entries.extend(sorted.into_iter().map(|(k, v)| (k.clone(), v.clone())));
        *obj = ConfigObject::from_entries(entries);
      } else {
        p.overrides.iter().for_each(|(k, v)| _ = obj.get_mut(k).map(|slot| *slot = v.clone()));
      }
    } else {
      let mut sorted: Vec<(&String, &ConfigValue)> = p.overrides.iter().collect();
      sorted.sort_unstable_by_key(|(a, _)| *a);
      sorted.into_iter().for_each(|(k, v)| entry.set_field(k.clone(), v.clone()));
    }
    if mutates_id && old_id.as_deref() != entry.spec_id() {
      old_id.filter(|old| id_index.get(old) == Some(&path)).map(|old| id_index.remove(&old));
      entry.spec_id().map(|nid| id_index.entry(nid.to_owned()).or_insert_with(|| path.clone()));
    }
    if touches_group && let Some(new_members) = group_members(entry) {
      _ = (prefix.clear(), prefix.extend_from_slice(path.as_slice()), index_entry_paths(new_members, &mut prefix, 0, &mut id_index));
    }
  }
  PatchResult { data: out, warnings }
}
#[cfg(feature = "json")]
pub fn dump_json(value: &ConfigValue) -> String {
  serde_json::to_string_pretty(&ConfigValueJson(value)).unwrap_or_default()
}
#[cfg(feature = "json")]
pub fn dump_json_array(items: &[ConfigValue]) -> String {
  let wrapped: Vec<ConfigValueJson<'_>> = items.iter().map(ConfigValueJson).collect();
  serde_json::to_string_pretty(&wrapped).unwrap_or_default()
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
impl EntryPath {
  pub(crate) fn from_slice(s: &[usize]) -> Self {
    if s.len() == 1 { Self::Top(s[0]) } else { Self::Nested(s.to_vec()) }
  }
  #[inline]
  pub(crate) fn as_slice(&self) -> &[usize] {
    match self {
      Self::Top(i) => std::slice::from_ref(i),
      Self::Nested(v) => v.as_slice(),
    }
  }
}
pub fn dump_yaml(value: &ConfigValue) -> String {
  let est = match value {
    ConfigValue::Array(xs) => (xs.len() * 256).clamp(256, 65_536),
    ConfigValue::Object(es) => (es.len() * 64).clamp(256, 65_536),
    _ => 64,
  };
  let mut out = String::with_capacity(est);
  write_yaml_depth(&mut out, value, 0, 0);
  out.ends_with('\n').then(|| out.pop());
  out
}
#[inline]
fn parse_scalar_non_string(s: &str, yaml_extras: bool) -> Option<ConfigValue> {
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
  if yaml_extras && first == b'0' && bytes.len() > 2 && matches!(bytes[1], b'x' | b'o') {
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
fn scalar_key(val: ConfigValue) -> (String, bool) {
  match val {
    ConfigValue::String(s) => {
      let is_merge = s == "<<";
      (s, is_merge)
    }
    ConfigValue::Int(i) => {
      let mut s = String::with_capacity(20);
      (push_i64(&mut s, i), (s, false)).1
    }
    ConfigValue::Float(f) => (f.to_string(), false),
    ConfigValue::Bool(b) => ((if b { "true" } else { "false" }).to_owned(), false),
    _ => (String::new(), false),
  }
}
fn apply_merge(target: &mut ConfigObject, val: &ConfigValue, depth: usize, budgets: &mut (usize, usize), limits: (usize, usize), span: Span) -> Result<(), YamlError> {
  let items = match val {
    ConfigValue::Object(_) => std::slice::from_ref(val),
    ConfigValue::Array(items) => items.as_slice(),
    _ => return Ok(()),
  };
  let (node_budget, byte_budget) = budgets;
  let (max_nodes, max_bytes) = limits;
  for (k, v) in items.iter().filter_map(ConfigValue::as_object_ref).flatten() {
    if target.contains_key(k.as_str()) {
      continue;
    }
    let (entry_nodes, val_bytes, val_depth) = subtree_cost(v, node_budget.saturating_add(1), byte_budget.saturating_add(1));
    if entry_nodes > *node_budget {
      return Err(YamlError::at(format!("YAML node limit exceeded (max {max_nodes})"), span));
    }
    let entry_bytes = val_bytes.saturating_add(k.len());
    if entry_bytes > *byte_budget {
      return Err(YamlError::at(format!("YAML expanded byte limit exceeded (max {max_bytes})"), span));
    }
    if depth.saturating_add(1).saturating_add(val_depth) > MAX_EVAL_DEPTH {
      return Err(YamlError::at(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), span));
    }
    *node_budget -= entry_nodes;
    *byte_budget -= entry_bytes;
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
      None => *pk = Some(scalar_key(val)),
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
fn index_entries<'a>(list: &'a [ConfigValue], index: &mut FxHashMap<&'a str, Cow<'a, ConfigValue>>) {
  list.iter().for_each(|e| _ = (e.spec_id().map(|id| index.insert(id, Cow::Borrowed(e))), group_members(e).map(|c| index_entries(c, index))));
}
fn index_entry_paths(list: &[ConfigValue], prefix: &mut Vec<usize>, start_offset: usize, index: &mut FxHashMap<String, EntryPath>) {
  for (i, item) in list.iter().enumerate() {
    prefix.push(start_offset + i);
    item.spec_id().map(|id| index.entry(id.to_owned()).or_insert_with(|| EntryPath::from_slice(prefix)));
    group_members(item).into_iter().for_each(|m| index_entry_paths(m, prefix, 0, index));
    prefix.pop();
  }
}
fn remove_subtree_paths(list: &[ConfigValue], group_path: &[usize], index: &mut FxHashMap<String, EntryPath>) {
  for item in list {
    item.spec_id().filter(|&id| index.get(id).is_some_and(|p| p.as_slice().len() > group_path.len() && p.as_slice().starts_with(group_path))).map(|id| index.remove(id));
    group_members(item).into_iter().for_each(|m| remove_subtree_paths(m, group_path, index));
  }
}
fn resolve_patch_target<'a>(
  out: &'a mut [ConfigValue], id_index: &FxHashMap<String, EntryPath>, id: &str, exp: Option<&str>, missing_fmt: &str, warnings: &mut Vec<DiagnosticWarning>,
) -> Option<(EntryPath, &'a mut ConfigValue)> {
  let Some((path, entry)) = id_index.get(id).cloned().and_then(|p| entry_by_path_mut(out, p.as_slice()).map(|e| (p, e))) else {
    warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
    return None;
  };
  let false = exp.is_some_and(|e| entry.spec_name() != Some(e)) else {
    return (warnings.push(DiagnosticWarning::new("patch name mismatch for %C: expected %C", vec![id.to_owned(), exp.unwrap_or("").to_owned()])), None).1;
  };
  Some((path, entry))
}
fn is_plain_yaml_str(s: &str) -> bool {
  let b = s.as_bytes();
  let (Some(&first), Some(&last)) = (b.first(), b.last()) else { return false };
  let false = (first <= 0x20
    || first == 0x7f
    || matches!(first, b'-' | b'?' | b':' | b',' | b'[' | b']' | b'{' | b'}' | b'#' | b'&' | b'*' | b'!' | b'|' | b'>' | b'\'' | b'"' | b'%' | b'@' | b'`')
    || last == b':'
    || last.is_ascii_whitespace())
  else {
    return false;
  };
  let false =
    ((b.len() <= 5 || matches!(first, b'0'..=b'9' | b'+' | b'.' | b'~')) && (parse_scalar_non_string(s, true).is_some() || (matches!(first, b'0'..=b'9' | b'+' | b'.') && s.parse::<f64>().is_ok())))
  else {
    return false;
  };
  let false = ((first >= 0x80 || last >= 0x80) && s.trim() != s) else { return false };
  let mut prev = 0u8;
  for &c in b {
    let false = (c < 0x20 || c == 0x7f || matches!(c, b',' | b'[' | b']' | b'{' | b'}') || (prev == b':' && c == b' ') || (prev == b' ' && c == b'#')) else { return false };
    prev = c;
  }
  !b.iter().any(|&c| c >= 0x80) || !s.chars().any(char::is_control)
}
fn write_yaml_quoted(out: &mut String, s: &str) {
  out.push('"');
  let mut lit = 0;
  for (i, &c) in s.as_bytes().iter().enumerate() {
    let esc = match c {
      b'"' => "\\\"",
      b'\\' => "\\\\",
      0x08 => "\\b",
      0x0c => "\\f",
      b'\n' => "\\n",
      b'\r' => "\\r",
      b'\t' => "\\t",
      0..=0x1f => {
        _ = (out.push_str(&s[lit..i]), _ = write!(out, "\\u{:04x}", c), lit = i + 1);
        continue;
      }
      _ => continue,
    };
    _ = (out.push_str(&s[lit..i]), out.push_str(esc), lit = i + 1);
  }
  _ = (out.push_str(&s[lit..]), out.push('"'));
}
#[inline]
fn push_indent(out: &mut String, mut n: usize) {
  const SPACES: &str = "                                                                ";
  while n > 0 {
    let k = n.min(SPACES.len());
    _ = (out.push_str(&SPACES[..k]), n -= k);
  }
}
fn write_yaml_inline(out: &mut String, v: &ConfigValue) {
  match v {
    ConfigValue::Null => out.push_str("null"),
    ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    ConfigValue::Int(i) => push_i64(out, *i),
    ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
    ConfigValue::Float(f) if f.is_infinite() => out.push_str(if f.is_sign_positive() { ".inf" } else { "-.inf" }),
    ConfigValue::Float(f) => {
      let start = out.len();
      _ = write!(out, "{f}");
      (!out[start..].contains(['.', 'e', 'E'])).then(|| out.push_str(".0"));
    }
    ConfigValue::String(s) => write_yaml_str(out, s),
    ConfigValue::Array(_) => out.push_str("[]"),
    ConfigValue::Object(_) => out.push_str("{}"),
  }
}
fn write_yaml_kv(out: &mut String, k: &str, v: &ConfigValue, child_indent: usize, depth: usize) {
  write_yaml_str(out, k);
  if matches!(v, ConfigValue::Array(a) if !a.is_empty()) || matches!(v, ConfigValue::Object(m) if !m.is_empty()) {
    _ = (out.push_str(":\n"), write_yaml_depth(out, v, child_indent, depth + 1));
  } else {
    _ = (out.push_str(": "), write_yaml_inline(out, v), out.push('\n'));
  }
}
fn write_yaml_depth(out: &mut String, val: &ConfigValue, indent: usize, depth: usize) {
  let true = depth <= crate::MAX_EVAL_DEPTH else { return (push_indent(out, indent), out.push_str("null\n")).1 };
  match val {
    ConfigValue::Object(es) if !es.is_empty() => es.iter().for_each(|(k, v)| _ = (push_indent(out, indent), write_yaml_kv(out, k, v, indent + 2, depth))),
    ConfigValue::Array(xs) if !xs.is_empty() => xs.iter().for_each(|item| match item {
      ConfigValue::Object(es) if !es.is_empty() => es.iter().enumerate().for_each(|(i, (k, v))| {
        _ = (push_indent(out, if i == 0 { indent } else { indent + 2 }), (i == 0).then(|| out.push_str("- ")), write_yaml_kv(out, k, v, indent + 4, depth));
      }),
      ConfigValue::Array(a) if !a.is_empty() => _ = (push_indent(out, indent), out.push_str("-\n"), write_yaml_depth(out, item, indent + 2, depth + 1)),
      _ => _ = (push_indent(out, indent), out.push_str("- "), write_yaml_inline(out, item), out.push('\n')),
    }),
    _ => _ = (push_indent(out, indent), write_yaml_inline(out, val), out.push('\n')),
  }
}
