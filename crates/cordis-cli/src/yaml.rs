#[cfg(feature = "json")]
use crate::config::ConfigValueJson;
use crate::{
  GROUP_NAME, MAX_EVAL_DEPTH, MAX_EVAL_NODES,
  config::merge_objects_tracked,
  include::{DiagnosticWarning, group_members},
  macros::push_i64,
};
use cordis_integrity::FxHashMap;
use cordis_spec::{ConfigObject, value::ConfigValue};
use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashMap, fmt::Write as _};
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
fns! {
  impl YamlError {
    pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self { Self { message: message.into(), line, column, filename: None } }
    fn at(message: impl Into<String>, span: Span) -> Self { Self::new(message, span.start.line(), span.start.col() + 1) }
  }
  impl PatchOptions { pub fn set_override(&mut self, key: String, value: ConfigValue) { self.overrides.insert(key, value); } }
  pub fn resolve_core_scalar(s: &str) -> ConfigValue { parse_scalar(s, true) }
  pub fn parse_overlay_yaml(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> { parse_top_level_array(filename, content) }
  pub(crate) fn entry_by_path_mut<'a>(list: &'a mut [ConfigValue], path: &[usize]) -> Option<&'a mut ConfigValue> { let (&first, rest) = path.split_first()?; rest.iter().try_fold(list.get_mut(first)?, |cur, &idx| crate::include::group_members_mut(cur)?.get_mut(idx)) }
  #[inline] fn write_yaml_str(out: &mut String, s: &str) { if is_plain_yaml_str(s) { out.push_str(s) } else { write_yaml_quoted(out, s) } }
}
impl_err!(YamlError, |s, f| {
  if let Some(file) = &s.filename {
    write!(f, "{file}:")?;
  }
  write!(f, "{}:{}: {}", s.line, s.column, s.message)
});
impl_err!(InvalidModeError, |s, f| write!(f, "invalid config mode {:?}: {}", s.mode, s.reason));
priv_enums! {
  enum Frame { Seq(Vec<ConfigValue>, usize), Map(Vec<(String, ConfigValue)>, Vec<ConfigValue>, Option<(String, bool)>, usize) }
  #[derive(Clone, PartialEq, Eq)] pub(crate) enum EntryPath { Top(usize), Nested(Vec<usize>) }
}
#[inline]
fn is_plain_str_key(s: &str) -> bool {
  s.as_bytes().first().is_some_and(|b| !matches!(b, b'0'..=b'9' | b'+' | b'-' | b'.' | b'~'))
    && (s.len() > 5 || !matches!(s, "null" | "Null" | "NULL" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"))
}
#[inline]
fn is_seq_item(s: &str) -> bool {
  s == "-" || s.starts_with("- ")
}
fn parse_yaml_fast(content: &str) -> Option<ParsedDocument> {
  if content.is_empty() {
    return Some(ParsedDocument { value: ConfigValue::Null, errors: Vec::new(), root_pos: None });
  }
  let mut lines: Vec<(usize, &str, usize, usize)> = Vec::with_capacity((content.len() / 24).clamp(8, 256));
  for (i, raw) in content.split('\n').enumerate() {
    let line = raw.strip_suffix('\r').unwrap_or(raw);
    let trimmed = line.trim_start_matches(' ');
    let ind = line.len() - trimmed.len();
    if trimmed.starts_with('\t') {
      return None;
    }
    let s = trimmed.trim_end_matches([' ', '\t']);
    if !s.is_empty() && !s.starts_with('#') {
      if ind == 0 && (matches!(s, "---" | "...") || s.starts_with("--- ") || s.starts_with("... ") || s.starts_with('%')) {
        return None;
      }
      lines.push((ind, s, i + 1, ind + 1));
    }
  }
  if lines.is_empty() {
    return Some(ParsedDocument { value: ConfigValue::Null, errors: Vec::new(), root_pos: None });
  }
  fn strip_comment(s: &str) -> Option<&str> {
    if !s.as_bytes().contains(&b'#') {
      return Some(s);
    }
    let (b, mut sq, mut dq, mut i) = (s.as_bytes(), false, false, 0);
    while i < b.len() {
      match b[i] {
        b'\\' if dq => i += 2,
        b'\'' if !dq => (sq = !sq, i += 1).0,
        b'"' if !sq => (dq = !dq, i += 1).0,
        b'#' if !sq && !dq && (i == 0 || matches!(b[i - 1], b' ' | b'\t')) => return Some(s[..i].trim_end_matches([' ', '\t'])),
        _ => i += 1,
      }
    }
    (!sq && !dq).then_some(s)
  }
  fn parse_quoted(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b[b.len() - 1] || !matches!(b[0], b'\'' | b'"') {
      return None;
    }
    let (inner, ib) = (&s[1..b.len() - 1], &b[1..b.len() - 1]);
    if b[0] == b'\'' {
      return (!ib.contains(&b'\'')).then(|| inner.to_owned());
    }
    if !ib.contains(&b'\\') && !ib.contains(&b'"') {
      return Some(inner.to_owned());
    }
    let (mut out, mut i) = (String::with_capacity(inner.len()), 0);
    while i < ib.len() {
      match ib[i] {
        b'"' => return None,
        b'\\' => {
          out.push(match *ib.get(i + 1)? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'b' => '\x08',
            b'f' => '\x0c',
            _ => return None,
          });
          i += 2;
        }
        _ => {
          let start = i;
          i += 1;
          while i < ib.len() && !matches!(ib[i], b'\\' | b'"') {
            i += 1;
          }
          out.push_str(&inner[start..i]);
        }
      }
    }
    Some(out)
  }
  #[inline]
  fn dec(b: &mut usize) -> Option<()> {
    *b = b.checked_sub(1)?;
    Some(())
  }
  fn parse_scalar_val(s: &str, budget: &mut usize) -> Option<ConfigValue> {
    dec(budget)?;
    if s.is_empty() {
      return Some(ConfigValue::Null);
    }
    match s.as_bytes()[0] {
      b'\'' | b'"' => Some(ConfigValue::String(parse_quoted(s)?)),
      b'[' if s == "[]" => Some(ConfigValue::Array(Vec::new())),
      b'{' if s == "{}" => Some(ConfigValue::Object(ConfigObject::new())),
      b'&' | b'*' | b'!' | b'|' | b'>' | b'?' | b'[' | b'{' | b'%' | b'@' | b'`' => None,
      _ => {
        let b = s.as_bytes();
        (!b.iter().enumerate().any(|(i, &c)| matches!(c, b'[' | b']' | b'{' | b'}') || (c == b':' && b.get(i + 1).is_none_or(|&n| matches!(n, b' ' | b'\t'))))).then(|| parse_scalar(s, true))
      }
    }
  }
  fn split_kv(s: &str) -> Option<(String, &str)> {
    let b = s.as_bytes();
    if b.is_empty() || matches!(b[0], b'&' | b'*' | b'!' | b'?' | b'[' | b'{' | b'-') {
      return None;
    }
    if matches!(b[0], b'\'' | b'"') {
      let (q, mut i) = (b[0], 1);
      while i < b.len() {
        if (q == b'"' && b[i] == b'\\') || (q == b'\'' && b[i] == b'\'' && b.get(i + 1) == Some(&b'\'')) {
          i += 2;
        } else if b[i] == q {
          let rest = s[i + 1..].trim_start_matches([' ', '\t']).strip_prefix(':')?;
          return (rest.is_empty() || matches!(rest.as_bytes()[0], b' ' | b'\t')).then(|| Some((parse_quoted(&s[..=i])?, rest.trim_start_matches([' ', '\t'])))).flatten();
        } else {
          i += 1;
        }
      }
      return None;
    }
    for (i, &c) in b.iter().enumerate() {
      match c {
        b':' if b.get(i + 1).is_none_or(|&n| matches!(n, b' ' | b'\t')) => {
          let key = s[..i].trim_end_matches([' ', '\t']);
          if key.is_empty() || key == "<<" {
            return None;
          }
          let key_str = if is_plain_str_key(key) { key.to_owned() } else { scalar_key(parse_scalar(key, true)).0 };
          return Some((key_str, s[i + 1..].trim_start_matches([' ', '\t'])));
        }
        b'[' | b']' | b'{' | b'}' | b',' => return None,
        b'#' if i == 0 || matches!(b[i - 1], b' ' | b'\t') => return None,
        _ => {}
      }
    }
    None
  }
  fn parse_map(lines: &[(usize, &str, usize, usize)], idx: &mut usize, map_ind: usize, first_k: String, first_v: &str, depth: usize, budget: &mut usize) -> Option<ConfigValue> {
    if depth >= MAX_EVAL_DEPTH {
      return None;
    }
    dec(budget)?;
    let mut entries = Vec::with_capacity(4);
    entries.push((first_k, parse_map_val(lines, idx, map_ind, first_v, depth + 1, budget)?));
    while let Some(&(ind, s, _, _)) = lines.get(*idx) {
      if ind < map_ind {
        break;
      }
      if ind != map_ind {
        return None;
      }
      let (k, v_rest) = split_kv(s)?;
      *idx += 1;
      entries.push((k, parse_map_val(lines, idx, map_ind, v_rest, depth + 1, budget)?));
    }
    Some(ConfigValue::Object(ConfigObject::from_entries(entries)))
  }
  fn parse_map_val(lines: &[(usize, &str, usize, usize)], idx: &mut usize, map_ind: usize, v_rest: &str, depth: usize, budget: &mut usize) -> Option<ConfigValue> {
    let cleaned = strip_comment(v_rest)?;
    if cleaned.is_empty() {
      if let Some(&(ni, ns, _, _)) = lines.get(*idx)
        && (ni > map_ind || (ni == map_ind && is_seq_item(ns)))
      {
        return parse_node(lines, idx, ni, depth, budget);
      }
      dec(budget)?;
      Some(ConfigValue::Null)
    } else if lines.get(*idx).is_some_and(|l| l.0 > map_ind) {
      None
    } else {
      parse_scalar_val(cleaned, budget)
    }
  }
  fn parse_node(lines: &[(usize, &str, usize, usize)], idx: &mut usize, min_ind: usize, depth: usize, budget: &mut usize) -> Option<ConfigValue> {
    let &(ind, s, _, _) = lines.get(*idx)?;
    if depth >= MAX_EVAL_DEPTH || ind < min_ind {
      return None;
    }
    if is_seq_item(s) {
      dec(budget)?;
      let mut items = Vec::new();
      while let Some(&(li, ls, _, _)) = lines.get(*idx) {
        if li < ind {
          break;
        }
        if li != ind || !is_seq_item(ls) {
          return None;
        }
        *idx += 1;
        let rest_raw = ls.get(2..).unwrap_or("");
        let rest_trimmed = rest_raw.trim_start_matches([' ', '\t']);
        let item_col = ind + 2 + (rest_raw.len() - rest_trimmed.len());
        let rest = strip_comment(rest_trimmed)?;
        let item = if rest.is_empty() {
          if lines.get(*idx).is_some_and(|l| l.0 > ind) {
            parse_node(lines, idx, ind + 1, depth + 1, budget)?
          } else {
            dec(budget)?;
            ConfigValue::Null
          }
        } else if is_seq_item(rest) {
          return None;
        } else if let Some((k, v_rest)) = split_kv(rest) {
          parse_map(lines, idx, item_col, k, v_rest, depth + 1, budget)?
        } else if lines.get(*idx).is_some_and(|l| l.0 > ind) {
          return None;
        } else {
          parse_scalar_val(rest, budget)?
        };
        items.push(item);
      }
      Some(ConfigValue::Array(items))
    } else if let Some((k, v_rest)) = split_kv(s) {
      *idx += 1;
      parse_map(lines, idx, ind, k, v_rest, depth, budget)
    } else {
      *idx += 1;
      parse_scalar_val(strip_comment(s)?.trim(), budget)
    }
  }
  let (root_pos, mut idx, mut budget) = (Some((lines[0].2, lines[0].3)), 0usize, MAX_EVAL_NODES);
  let value = parse_node(&lines, &mut idx, 0, 0, &mut budget)?;
  (idx == lines.len()).then_some(ParsedDocument { value, errors: Vec::new(), root_pos })
}
pub fn parse_yaml(content: &str) -> ParsedDocument {
  if let Some(doc) = parse_yaml_fast(content) {
    return doc;
  }
  let (mut errors, mut stack, mut anchors) = (Vec::new(), Vec::with_capacity(8), FxHashMap::<usize, (ConfigValue, usize)>::default());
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
          (Some(t), _) => {
            errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span));
            ConfigValue::String(text.into_owned())
          }
        };
        if style != ScalarStyle::Plain
          && val.as_str() == Some("<<")
          && let Some(Frame::Map(_, _, pk @ None, ..)) = stack.last_mut()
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
        stack.push(if matches!(event, Event::SequenceStart(..)) { Frame::Seq(Vec::new(), aid) } else { Frame::Map(Vec::new(), Vec::new(), None, aid) });
      }
      Event::SequenceEnd | Event::MappingEnd => {
        let Some(frame) = stack.pop() else { continue };
        let (val, aid) = match frame {
          Frame::Seq(items, aid) => (ConfigValue::Array(items), aid),
          Frame::Map(entries, merges, _, aid) => {
            let mut obj = ConfigObject::from_entries(entries);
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
  let reason = match () {
    _ if mode.contains('\0') => "mode name cannot contain null bytes",
    _ if mode.contains(['/', '\\']) => "mode name cannot contain path separators",
    _ if trimmed.is_empty() => "mode name cannot be empty",
    _ if trimmed == "." || trimmed == ".." || trimmed.contains("..") => "mode name cannot contain '..' segments",
    _ => return Ok(trimmed),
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
        patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() });
        index_entries(std::slice::from_ref(entry), &mut known);
        continue;
      };
      let remaining = id_uses.get_mut(id).map_or(0, |c| {
        *c = c.saturating_sub(1);
        *c
      });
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
        if remaining > 0 {
          patch.overrides.insert(key.clone(), eff.clone());
          existing.to_mut().set_field(key.clone(), eff);
        } else {
          patch.overrides.insert(key.clone(), eff);
        }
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
  let (mut out, mut warnings, mut id_index, mut prefix) = (data.to_vec(), Vec::new(), FxHashMap::with_capacity_and_hasher(data.len(), Default::default()), Vec::new());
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
          prefix.extend_from_slice(path.as_slice());
          index_entry_paths(&m[start..], &mut prefix, start, &mut id_index);
        }
      }
      continue;
    }
    let Some(ref id) = p.id else { continue };
    let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, id, p.name.as_deref(), "cannot patch entry %C: not found", &mut warnings) else { continue };
    let mutates_id = p.overrides.contains_key("id");
    let old_id = mutates_id.then(|| entry.spec_id().map(str::to_owned)).flatten();
    let touches_group = p.overrides.contains_key("name") || (entry.spec_name() == Some(GROUP_NAME) && p.overrides.contains_key("config"));
    if touches_group && let Some(old_members) = group_members(entry) {
      remove_subtree_paths(old_members, path.as_slice(), &mut id_index);
    }
    if let ConfigValue::Object(obj) = entry {
      let has_new = p.overrides.keys().any(|k| !obj.contains_key(k));
      if has_new {
        let mut entries = Vec::with_capacity(obj.len() + p.overrides.len());
        entries.extend_from_slice(obj.as_slice());
        for (k, v) in &p.overrides {
          entries.push((k.clone(), v.clone()));
        }
        *obj = ConfigObject::from_entries(entries);
      } else {
        for (k, v) in &p.overrides {
          if let Some(slot) = obj.get_mut(k) {
            *slot = v.clone();
          }
        }
      }
    } else {
      p.overrides.iter().for_each(|(k, v)| entry.set_field(k.clone(), v.clone()));
    }
    if mutates_id {
      let new_id = entry.spec_id();
      if old_id.as_deref() != new_id {
        if let Some(old) = old_id
          && id_index.get(&old) == Some(&path)
        {
          id_index.remove(&old);
        }
        if let Some(nid) = new_id {
          id_index.entry(nid.to_owned()).or_insert_with(|| path.clone());
        }
      }
    }
    if touches_group && let Some(new_members) = group_members(entry) {
      prefix.clear();
      prefix.extend_from_slice(path.as_slice());
      index_entry_paths(new_members, &mut prefix, 0, &mut id_index);
    }
  }
  PatchResult { data: out, warnings }
}
fns! {
  #[cfg(feature = "json")] pub fn dump_json(value: &ConfigValue) -> String { serde_json::to_string_pretty(&ConfigValueJson(value)).unwrap_or_default() }
  #[cfg(feature = "json")] pub fn dump_json_array(items: &[ConfigValue]) -> String { let wrapped: Vec<ConfigValueJson<'_>> = items.iter().map(ConfigValueJson).collect(); serde_json::to_string_pretty(&wrapped).unwrap_or_default() }
  #[inline] fn parse_scalar_cow(s: Cow<'_, str>, yaml_extras: bool) -> ConfigValue { parse_scalar_non_string(&s, yaml_extras).unwrap_or_else(|| ConfigValue::String(s.into_owned())) }
  pub(crate) fn parse_scalar(s: &str, yaml_extras: bool) -> ConfigValue { parse_scalar_non_string(s, yaml_extras).unwrap_or_else(|| ConfigValue::String(s.to_owned())) }
  fn tag_sfx(tag: Option<&saphyr_parser::Tag>) -> Option<&str> { tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:").map(|t| t.suffix.as_str()) }
  pub(crate) fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String { errs.iter().map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message)).collect::<Vec<_>>().join("; ") }
  impl EntryPath {
    pub(crate) fn from_slice(s: &[usize]) -> Self { if s.len() == 1 { Self::Top(s[0]) } else { Self::Nested(s.to_vec()) } }
    #[inline] pub(crate) fn as_slice(&self) -> &[usize] { match self { Self::Top(i) => std::slice::from_ref(i), Self::Nested(v) => v.as_slice() } }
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
  if out.ends_with('\n') {
    out.pop();
  }
  out
}
#[inline]
fn parse_scalar_non_string(s: &str, yaml_extras: bool) -> Option<ConfigValue> {
  let bytes = s.as_bytes();
  if bytes.is_empty() {
    return Some(ConfigValue::Null);
  }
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
  let first = bytes[0];
  if !matches!(first, b'0'..=b'9' | b'+' | b'-' | b'.') {
    return None;
  }
  if yaml_extras && first == b'0' && bytes.len() > 2 {
    match bytes[1] {
      b'x' => return i64::from_str_radix(&s[2..], 16).ok().map(ConfigValue::Int),
      b'o' => return i64::from_str_radix(&s[2..], 8).ok().map(ConfigValue::Int),
      _ => {}
    }
  }
  let (mut dots, mut has_exp) = (0u8, false);
  for (i, &b) in bytes.iter().enumerate() {
    match b {
      b'0'..=b'9' => {}
      b'.' if dots == 0 => dots = 1,
      b'e' | b'E' => has_exp = true,
      b'+' | b'-' if i == 0 || has_exp => {}
      _ => return None,
    }
  }
  if dots == 0 && !has_exp {
    return s.parse::<i64>().ok().map(ConfigValue::Int);
  }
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
      push_i64(&mut s, i);
      (s, false)
    }
    ConfigValue::Float(f) => (f.to_string(), false),
    ConfigValue::Bool(b) => ((if b { "true" } else { "false" }).to_owned(), false),
    _ => (String::new(), false),
  }
}
fn apply_merge(target: &mut ConfigObject, val: &ConfigValue) {
  let mut merge = |map: &ConfigObject| {
    map.iter().for_each(|(k, v)| {
      if !target.contains_key(k.as_str()) {
        target.insert(k.clone(), v.clone());
      }
    })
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
    Some(Frame::Map(entries, merges, pk, ..)) => match pk.take() {
      Some((_, true)) => merges.push(val),
      Some((k, false)) => entries.push((k, val)),
      None => *pk = Some(scalar_key(val)),
    },
    None => *root = Some(val),
  }
}
fn subtree_node_count(val: &ConfigValue, cap: usize) -> usize {
  if cap == 0 {
    return 0;
  }
  let mut acc = 1;
  let mut count_iter = |items: &mut dyn Iterator<Item = &ConfigValue>| -> bool {
    for item in items {
      acc += subtree_node_count(item, cap - acc);
      if acc >= cap {
        return true;
      }
    }
    false
  };
  let capped = match val {
    ConfigValue::Array(a) => count_iter(&mut a.iter()),
    ConfigValue::Object(m) => count_iter(&mut m.iter().map(|(_, v)| v)),
    _ => false,
  };
  if capped { cap } else { acc }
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
fn index_entries<'a>(list: &'a [ConfigValue], index: &mut FxHashMap<&'a str, Cow<'a, ConfigValue>>) {
  for entry in list {
    if let Some(id) = entry.spec_id() {
      index.insert(id, Cow::Borrowed(entry));
    }
    if let Some(children) = group_members(entry) {
      index_entries(children, index);
    }
  }
}
fn index_entry_paths(list: &[ConfigValue], prefix: &mut Vec<usize>, start_offset: usize, index: &mut FxHashMap<String, EntryPath>) {
  for (i, item) in list.iter().enumerate() {
    prefix.push(start_offset + i);
    if let Some(id) = item.spec_id() {
      index.entry(id.to_owned()).or_insert_with(|| EntryPath::from_slice(prefix));
    }
    if let Some(members) = group_members(item) {
      index_entry_paths(members, prefix, 0, index);
    }
    prefix.pop();
  }
}
fn remove_subtree_paths(list: &[ConfigValue], group_path: &[usize], index: &mut FxHashMap<String, EntryPath>) {
  let mut stack: Vec<&[ConfigValue]> = vec![list];
  while let Some(items) = stack.pop() {
    for item in items {
      if let Some(id) = item.spec_id()
        && index.get(id).is_some_and(|p| {
          let s = p.as_slice();
          s.len() > group_path.len() && s.starts_with(group_path)
        })
      {
        index.remove(id);
      }
      if let Some(members) = group_members(item) {
        stack.push(members);
      }
    }
  }
}
fn resolve_patch_target<'a>(
  out: &'a mut [ConfigValue], id_index: &FxHashMap<String, EntryPath>, id: &str, exp: Option<&str>, missing_fmt: &str, warnings: &mut Vec<DiagnosticWarning>,
) -> Option<(EntryPath, &'a mut ConfigValue)> {
  let Some((path, entry)) = id_index.get(id).cloned().and_then(|p| entry_by_path_mut(out, p.as_slice()).map(|e| (p, e))) else {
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
consts! {
  SPACES: &str = "                                                                ";
  PLAIN_FIRST_BAD: u128 = ((1u128 << 0x21) - 1) | (1u128 << 0x7f) | ascii_mask(b"-?:,[]{}#&*!|>'\"%@`");
  PLAIN_INNER_SPECIAL: u128 = ((1u128 << 0x20) - 1) | (1u128 << 0x7f) | ascii_mask(b",[]{} #");
  QUOTE_ESC_MASK: u128 = ((1u128 << 0x20) - 1) | ascii_mask(b"\"\\");
}
#[inline]
fn push_indent(out: &mut String, mut n: usize) {
  while n > 0 {
    let chunk = n.min(SPACES.len());
    out.push_str(&SPACES[..chunk]);
    n -= chunk;
  }
}
const fn ascii_mask(bytes: &[u8]) -> u128 {
  let mut m = 0u128;
  let mut i = 0;
  while i < bytes.len() {
    m |= 1u128 << bytes[i];
    i += 1;
  }
  m
}
#[inline]
fn is_plain_yaml_str(s: &str) -> bool {
  let b = s.as_bytes();
  let (Some(&first), Some(&last)) = (b.first(), b.last()) else { return false };
  if (first < 128 && ((PLAIN_FIRST_BAD >> first) & 1) != 0) || (last <= b':' && (last == b':' || last.is_ascii_whitespace())) {
    return false;
  }
  if b.len() <= 5 && parse_scalar_non_string(s, true).is_some() {
    return false;
  }
  if matches!(first, b'0'..=b'9' | b'+' | b'.') && ((first == b'0' && b.len() >= 2 && matches!(b[1], b'x' | b'o')) || parse_scalar_non_string(s, true).is_some() || s.parse::<f64>().is_ok()) {
    return false;
  }
  let mut non_ascii = false;
  for (i, &c) in b.iter().enumerate() {
    if c >= 0x80 {
      non_ascii = true;
    } else if ((PLAIN_INNER_SPECIAL >> c) & 1) != 0 && !((c == b' ' && (i == 0 || b[i - 1] != b':')) || (c == b'#' && (i == 0 || b[i - 1] != b' '))) {
      return false;
    }
  }
  !(non_ascii && (s.trim() != s || s.chars().any(char::is_control)))
}
#[inline]
fn write_yaml_quoted(out: &mut String, s: &str) {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let (b, mut lit) = (s.as_bytes(), 0usize);
  out.reserve(b.len() + 2);
  out.push('"');
  for (i, &c) in b.iter().enumerate() {
    if c >= 128 || ((QUOTE_ESC_MASK >> c) & 1) == 0 {
      continue;
    }
    (lit < i).then(|| out.push_str(&s[lit..i]));
    match c {
      b'"' => out.push_str("\\\""),
      b'\\' => out.push_str("\\\\"),
      0x08 => out.push_str("\\b"),
      0x0c => out.push_str("\\f"),
      b'\n' => out.push_str("\\n"),
      b'\r' => out.push_str("\\r"),
      b'\t' => out.push_str("\\t"),
      _ => {
        if let Ok(u) = std::str::from_utf8(&[b'\\', b'u', b'0', b'0', HEX[(c >> 4) as usize], HEX[(c & 0xf) as usize]]) {
          out.push_str(u);
        }
      }
    }
    lit = i + 1;
  }
  (lit < b.len()).then(|| out.push_str(&s[lit..]));
  out.push('"');
}
#[inline]
fn write_yaml_inline(out: &mut String, v: &ConfigValue) {
  match v {
    ConfigValue::Null => out.push_str("null"),
    ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    ConfigValue::Int(i) => push_i64(out, *i),
    ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
    ConfigValue::Float(f) if f.is_infinite() => out.push_str(if f.is_sign_positive() { ".inf" } else { "-.inf" }),
    ConfigValue::Float(f) => {
      let start = out.len();
      let _ = write!(out, "{f}");
      if !out.as_bytes()[start..].iter().any(|&b| matches!(b, b'.' | b'e' | b'E')) {
        out.push_str(".0");
      }
    }
    ConfigValue::String(s) => write_yaml_str(out, s),
    ConfigValue::Array(_) => out.push_str("[]"),
    ConfigValue::Object(_) => out.push_str("{}"),
  }
}
fn write_yaml_kv(out: &mut String, k: &str, v: &ConfigValue, child_indent: usize, depth: usize) {
  write_yaml_str(out, k);
  if matches!(v, ConfigValue::Array(a) if !a.is_empty()) || matches!(v, ConfigValue::Object(m) if !m.is_empty()) {
    out.push_str(":\n");
    write_yaml_depth(out, v, child_indent, depth + 1);
  } else {
    out.push_str(": ");
    write_yaml_inline(out, v);
    out.push('\n');
  }
}
fn write_yaml_depth(out: &mut String, val: &ConfigValue, indent: usize, depth: usize) {
  if depth > crate::MAX_EVAL_DEPTH {
    push_indent(out, indent);
    out.push_str("null\n");
    return;
  }
  match val {
    ConfigValue::Object(es) if !es.is_empty() => es.iter().for_each(|(k, v)| (push_indent(out, indent), write_yaml_kv(out, k, v, indent + 2, depth)).0),
    ConfigValue::Array(xs) if !xs.is_empty() => {
      for item in xs {
        match item {
          ConfigValue::Object(es) if !es.is_empty() => {
            for (i, (k, v)) in es.iter().enumerate() {
              push_indent(out, if i == 0 { indent } else { indent + 2 });
              if i == 0 {
                out.push_str("- ");
              }
              write_yaml_kv(out, k, v, indent + 4, depth);
            }
          }
          ConfigValue::Array(a) if !a.is_empty() => (push_indent(out, indent), out.push_str("-\n"), write_yaml_depth(out, item, indent + 2, depth + 1)).0,
          _ => (push_indent(out, indent), out.push_str("- "), write_yaml_inline(out, item), out.push('\n')).0,
        }
      }
    }
    _ => (push_indent(out, indent), write_yaml_inline(out, val), out.push('\n')).0,
  }
}
