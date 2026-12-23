//! Configuration loading, YAML parsing/dumping, env interpolation, mode overlays,
//! patching, declarative `Group` reconciliation, and `Include` hot-reload.

mod parse {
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
    Seq(Vec<ConfigValue>, usize),
    Map(Vec<(String, ConfigValue, bool)>, Option<(String, bool)>, usize),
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
            (None, _) | (_, Some("raw")) => plain(raw),
            (_, Some("str")) => ConfigValue::String(raw.to_owned()),
            (_, Some("null")) => ConfigValue::Null,
            (_, Some("bool" | "int" | "float")) => resolve_core_scalar(raw),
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
              for m in merges {
                apply_merge(&mut obj, &m);
              }
              (ConfigValue::Object(obj), aid)
            }
          };
          if aid != 0 {
            anchors.insert(aid, val.clone());
          }
          push_val(val, &mut stack, &mut root);
        }
      }
    }
    ParsedDocument { value: root.unwrap_or(ConfigValue::Null), errors, root_pos }
  }

  pub(super) fn parse_top_level_array(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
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
    emit_yaml(value, 0, false, 0, &mut out)?;
    if !out.ends_with('\n') {
      out.push('\n');
    }
    Ok(out)
  }

  fn emit_yaml_str(s: &str, out: &mut String) {
    let needs_quote = s.is_empty()
      || s.starts_with(' ')
      || s.ends_with([' ', ':'])
      || s.contains(": ")
      || s.contains(" #")
      || s.bytes().any(|b| b < 0x20)
      || !matches!(resolve_core_scalar(s), ConfigValue::String(_))
      || b"!&*?:-[]{},#|>'\"%@`".contains(&s.as_bytes()[0]);
    if !needs_quote {
      out.push_str(s);
    } else if let Ok(quoted) = serde_json::to_string(s) {
      out.push_str(&quoted);
    }
  }

  fn emit_yaml(val: &ConfigValue, indent: usize, first_inline: bool, depth: usize, out: &mut String) -> Result<(), YamlError> {
    if depth > MAX_EVAL_DEPTH {
      return Err(YamlError::new(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), 1, 1));
    }
    match val {
      ConfigValue::Null => out.push_str("null"),
      ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
      ConfigValue::Int(i) => {
        let _ = write!(out, "{i}");
      }
      ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
      ConfigValue::Float(f) if f.is_infinite() => out.push_str(if f.is_sign_negative() { "-.inf" } else { ".inf" }),
      ConfigValue::Float(f) => {
        let start = out.len();
        let _ = write!(out, "{f}");
        if !out[start..].contains(['.', 'e', 'E']) {
          out.push_str(".0");
        }
      }
      ConfigValue::String(s) => emit_yaml_str(s, out),
      ConfigValue::Array(items) if items.is_empty() => out.push_str("[]"),
      ConfigValue::Array(items) => {
        let pad = " ".repeat(indent);
        for (idx, item) in items.iter().enumerate() {
          if idx > 0 {
            out.push('\n');
          }
          out.push_str(&pad);
          let inline_obj = matches!(item, ConfigValue::Object(o) if !o.is_empty());
          out.push_str(if matches!(item, ConfigValue::Array(a) if !a.is_empty()) { "-\n" } else { "- " });
          emit_yaml(item, indent + 2, inline_obj, depth + 1, out)?;
        }
      }
      ConfigValue::Object(obj) if obj.is_empty() => out.push_str("{}"),
      ConfigValue::Object(obj) => {
        let pad = " ".repeat(indent);
        for (idx, (k, v)) in obj.iter().enumerate() {
          if idx > 0 {
            out.push('\n');
          }
          if idx > 0 || !first_inline {
            out.push_str(&pad);
          }
          emit_yaml_str(k, out);
          let inline = match v {
            ConfigValue::Array(a) => a.is_empty(),
            ConfigValue::Object(o) => o.is_empty(),
            _ => true,
          };
          out.push_str(if inline { ": " } else { ":\n" });
          emit_yaml(v, indent + 2, false, depth + 1, out)?;
        }
      }
    }
    Ok(())
  }

  #[cfg(not(target_arch = "wasm32"))]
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
      if let Some(children) = super::group_members(entry) {
        index_entries(children, index);
      }
    }
  }

  type OriginMap = HashMap<Vec<PathSegment>, String>;

  fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
    match v {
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
      if let Some(found) = super::group_members_mut(item).and_then(|m| find_entry_mut(m, id)) {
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
            match super::group_members_mut(entry) {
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
    let value = walk(v, env, &mut path, &mut issues, None, 0);
    InterpolateEnvResponse { value, issues }
  }

  pub(super) fn interpolate_env_items<E: EnvLookup>(items: &[ConfigValue], env: &E, base: &[PathSegment]) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
    let (mut path, mut issues) = (base.to_vec(), Vec::new());
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
      path.push(PathSegment::Index(idx));
      let val = walk(item, env, &mut path, &mut issues, None, 1);
      path.pop();
      out.push(val);
    }
    (out, issues)
  }

  fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
    issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
  }

  fn walk<E: EnvLookup>(
    v: &ConfigValue, env: &E, path: &mut Vec<PathSegment>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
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
        let mut used_vars = Vec::new();
        let mut interp = Interp { input: s, braces, env, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
        let resolved = interp.run(0, s.len(), depth);
        if !used_vars.is_empty()
          && let Some(pv) = pos_vars
          && !path.is_empty()
        {
          pv.insert(path.clone(), used_vars);
        }
        ConfigValue::String(resolved)
      }
      ConfigValue::Array(items) => ConfigValue::Array(
        items
          .iter()
          .enumerate()
          .map(|(idx, item)| {
            path.push(PathSegment::Index(idx));
            let val = walk(item, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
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
            let val = walk(v, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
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

  // ── Prefixed env binding, CLI overrides, diff/lookup & sync config resolver ─

  /// Default key-segment separator for prefixed environment variable bindings.
  pub const DEFAULT_ENV_SEPARATOR: &str = "__";

  pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];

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

  fn find_decl_pos_path_mode(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment], exact: bool) -> Option<Vec<PathSegment>> {
    for (idx, item) in items.iter().enumerate() {
      let mut cur = prefix.to_vec();
      cur.push(PathSegment::Index(idx));
      if item.spec_id().is_some_and(|id| if exact { id == target_id } else { id.eq_ignore_ascii_case(target_id) }) {
        return Some(cur);
      }
      if let Some(members) = super::group_members(item) {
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

  fn resolve_pos_path_mut<'a>(mut cur: &'a mut ConfigValue, pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    for seg in pos_path {
      cur = match (cur, seg) {
        (ConfigValue::Array(xs), PathSegment::Index(i)) => xs.get_mut(*i)?,
        (ConfigValue::Object(o), PathSegment::Key(k)) => o.get_mut(k)?,
        _ => return None,
      };
    }
    Some(cur)
  }

  fn resolve_items_pos_path_mut<'a>(items: &'a mut [ConfigValue], pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    let (PathSegment::Index(first), rest) = (pos_path.first()?, &pos_path[1..]) else { return None };
    resolve_pos_path_mut(items.get_mut(*first)?, rest)
  }

  fn resolve_obj_key(obj: &ConfigObject, seg: &str, lowercase_new: bool) -> String {
    if obj.contains_key(seg) {
      seg.to_owned()
    } else if let Some((k, _)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(seg)) {
      k.clone()
    } else if lowercase_new {
      seg.to_ascii_lowercase()
    } else {
      seg.to_owned()
    }
  }

  struct OriginTrack<'a> {
    base_pos: &'a [PathSegment],
    source: &'a str,
    file_origins: &'a mut OriginMap,
    env_origins: &'a mut OriginMap,
  }

  fn set_nested_value(root: &mut ConfigValue, segments: &[&str], value: ConfigValue, lowercase_new: bool, allow_array_index: bool, mut origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
    if segments.is_empty() {
      return None;
    }
    let mut resolved_keys = Vec::with_capacity(segments.len());
    let mut pos_path = origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec());
    let mut cur = root;
    for (idx, seg) in segments.iter().enumerate() {
      let is_last = idx + 1 == segments.len();
      match cur {
        ConfigValue::Object(obj) => {
          let key = resolve_obj_key(obj, seg, lowercase_new);
          resolved_keys.push(key.clone());
          if origins.is_some() {
            pos_path.push(PathSegment::Key(key.clone()));
          }
          if is_last {
            if let Some(o) = origins.as_mut() {
              o.file_origins.retain(|p, _| !p.starts_with(&pos_path));
              o.env_origins.retain(|p, _| !p.starts_with(&pos_path));
              record_leaf_origins(&value, &mut pos_path, o.source, o.file_origins);
            }
            obj.insert(key, value);
            return Some(resolved_keys);
          }
          if !obj.contains_key(&key) {
            obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
          }
          cur = obj.get_mut(&key)?;
          if !allow_array_index {
            cur.as_object_mut()?;
          }
        }
        ConfigValue::Array(xs) if allow_array_index => {
          let i = seg.parse::<usize>().ok()?;
          if i >= xs.len() {
            return None;
          }
          resolved_keys.push(i.to_string());
          if origins.is_some() {
            pos_path.push(PathSegment::Index(i));
          }
          if is_last {
            if let Some(o) = origins.as_mut() {
              o.file_origins.retain(|p, _| !p.starts_with(&pos_path));
              o.env_origins.retain(|p, _| !p.starts_with(&pos_path));
              record_leaf_origins(&value, &mut pos_path, o.source, o.file_origins);
            }
            xs[i] = value;
            return Some(resolved_keys);
          }
          cur = xs.get_mut(i)?;
        }
        _ => return None,
      }
    }
    None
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
      let Some(pos_path) = find_decl_pos_path_ci(items, segments[0], &[]) else { continue };
      let Some(decl) = resolve_items_pos_path_mut(items, &pos_path) else { continue };
      let Some(decl_id) = decl.spec_id().map(str::to_owned) else { continue };

      let coerced = coerce_env_scalar(raw_val);
      let bound_keys = if !is_reserved_or_existing_field(decl, segments[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some() {
        let mut path_segs = Vec::with_capacity(segments.len());
        path_segs.push("config");
        path_segs.extend_from_slice(&segments[1..]);
        set_nested_value(decl, &path_segs, coerced, true, false, None)
      } else {
        set_nested_value(decl, &segments[1..], coerced, true, false, None)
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

  fn find_cli_override_target(items: &[ConfigValue], seg0: &str) -> Option<Vec<PathSegment>> {
    if let Ok(i) = seg0.parse::<usize>()
      && i < items.len()
    {
      Some(vec![PathSegment::Index(i)])
    } else {
      find_decl_pos_path_ci(items, seg0, &[])
    }
  }

  fn apply_cli_override_on_decl(target: &mut ConfigValue, segs: &[&str], parsed: ConfigValue, origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
    if !is_reserved_or_existing_field(target, segs[1]) {
      let mut full = Vec::with_capacity(segs.len());
      full.push("config");
      full.extend_from_slice(&segs[1..]);
      set_nested_value(target, &full, parsed, false, true, origins)
    } else {
      set_nested_value(target, &segs[1..], parsed, false, true, origins)
    }
  }

  fn apply_cli_overrides_to_items(items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>) -> Vec<(String, String)> {
    if items.is_empty() || overrides.is_empty() {
      return Vec::new();
    }
    let mut applied = Vec::with_capacity(overrides.len());
    for (raw_key, raw_val) in overrides {
      let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
      if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
        continue;
      }
      let Some(pos_path) = find_cli_override_target(items, segs[0]) else { continue };
      let Some(target) = resolve_items_pos_path_mut(items, &pos_path) else { continue };
      let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
      let parsed = crate::config::parse_cli_config_value(raw_val);
      let track = origins.as_mut().map(|(fo, eo)| OriginTrack { base_pos: &pos_path, source: "cli", file_origins: fo, env_origins: eo });
      if let Some(keys) = apply_cli_override_on_decl(target, &segs, parsed, track) {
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

  /// Applies raw CLI `--config key=value` overrides in place onto top-level declarations,
  /// returning applied `(canonical_path, raw_key)` pairs without storing raw values.
  pub fn bind_cli_overrides(items: &mut [ConfigValue], overrides: &[(String, String)]) -> Vec<(String, String)> {
    apply_cli_overrides_to_items(items, overrides, None)
  }

  fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
    let mut counts = HashMap::with_capacity(xs.len());
    for item in xs {
      if let Some(id) = item.spec_id() {
        *counts.entry(id).or_insert(0) += 1;
      }
    }
    counts
  }

  fn array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: &HashMap<&str, usize>) -> String {
    if let Some(id) = item.spec_id()
      && counts.get(id) == Some(&1)
      && !id.parse::<usize>().is_ok_and(|n| n < len && n != idx && n.to_string() == id)
    {
      return id.to_owned();
    }
    idx.to_string()
  }

  fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
    if let Some(found) = xs.iter().enumerate().find(|(_, item)| item.spec_id() == Some(seg)) {
      return Some(found);
    }
    if let Some(found) = xs.iter().enumerate().find(|(_, item)| item.spec_name() == Some(seg)) {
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
      match cur {
        ConfigValue::Object(es) => {
          if let Some(val) = es.get(seg) {
            push_sem(&mut semantic_prefix, seg);
            pos_path.push(PathSegment::Key(seg.to_owned()));
            cur = val;
          } else if cur.spec_name().is_some()
            && let Some(cfg_val) = es.get("config")
            && let ConfigValue::Object(cfg_es) = cfg_val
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

  #[cfg(not(target_arch = "wasm32"))]
  pub struct DiffLeaf {
    pub path: String,
    pub positional_path: Vec<PathSegment>,
    pub value: ConfigValue,
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn collect_diff_leaves(v: &ConfigValue, semantic_prefix: &str, pos_path: &mut Vec<PathSegment>, out: &mut Vec<DiffLeaf>) {
    match v {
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
    use crate::env::loader::CliEnvResult;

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

    /// CLI `--config` override applicator used by `resolve_config_sync` with origin tracking.
    fn apply_cli_overrides_with_origins(value: &mut ConfigValue, overrides: &[(String, String)], file_origins: &mut OriginMap, env_origins: &mut OriginMap) {
      if let ConfigValue::Array(items) = value {
        let _ = apply_cli_overrides_to_items(items, overrides, Some((file_origins, env_origins)));
        return;
      }
      for (raw_key, raw_val) in overrides {
        let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
          continue;
        }
        let parsed = parse_cli_config_value(raw_val);
        let track = OriginTrack { base_pos: &[], source: "cli", file_origins, env_origins };
        let _ = set_nested_value(value, &segs, parsed, false, true, Some(track));
      }
    }

    pub fn resolve_config_sync(cfg_path: &Path, env_res: &CliEnvResult, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> Result<ResolvedConfig, String> {
      let mode = validate_mode_name(&env_res.mode).map_err(|e| e.to_string())?.to_owned();
      let cs = cfg_path.to_string_lossy().into_owned();
      let raw = crate::env::io::read_bounded_string(cfg_path, crate::env::io::MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read {cs}: {e}"))?;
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
        let ov_raw = crate::env::io::read_bounded_string(p, crate::env::io::MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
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
      let mut resolved_value = walk(&merged, env_res.loaded.env.as_map(), &mut path, &mut issues, Some(&mut pos_vars), 0);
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
}

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject, RealmId, Service};
use cordis_fs::{FileRef, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, PathInput, WatchFilter, WatchOptions, Watcher, resolve_path};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
use cordis_spec::value::deep_equal;
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use url::Url;

pub const GROUP_NAME: &str = "@cordisjs/group";

pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
}

pub fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
}

pub use cordis_package_wasm::wasm_policy::is_forbidden_native_extension as is_native_dynamic_library;
pub use cordis_spec::value::{ConfigValue, PathSegment};
pub use parse::{
  DEFAULT_ENV_SEPARATOR, InterpolationIssue, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_INTERPOLATION_DEPTH, PatchOptions, YamlError, apply_patches, bind_cli_overrides, bind_prefixed_env, coerce_env_scalar,
  dump_yaml, interpolate_env, interpolate_env_with, lookup_config_key, lookup_config_key_with_paths, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml, resolve_core_scalar,
  resolve_overlay_paths, validate_mode_name,
};
#[cfg(not(target_arch = "wasm32"))]
pub use parse::{DiffLeaf, ResolvedConfig, collect_diff_leaves, env_origins_for_path, format_yaml_errors, lookup_winning_file, resolve_config_sync};
pub use wasm::decl_wasm_manifest_schema;
#[cfg(not(target_arch = "wasm32"))]
pub use wasm::{WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};

use cordis_package_wasm::wasm_policy::is_wasm_path;
use parse::{interpolate_env_items, parse_top_level_array};
#[cfg(not(target_arch = "wasm32"))]
use wasm::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber, validate_wasm_actions_sync};

// ── Errors & diagnostics ────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
  pub filename: String,
  pub line: usize,
  pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticWarning {
  pub format: String,
  pub args: Vec<String>,
}

impl DiagnosticWarning {
  pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
    Self { format: format.into(), args }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostError {
  pub code: String,
  pub message: String,
  pub location: Option<SourceLocation>,
}

impl HostError {
  pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
    Self { code: code.into(), message: message.into(), location: None }
  }
}
impl fmt::Display for HostError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}: {}", self.code, self.message)
  }
}
impl std::error::Error for HostError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
  Yaml(Vec<YamlError>),
  EnvInterpolation(Vec<InterpolationIssue>),
  Host(HostError),
}

fn fmt_path(path: &[PathSegment]) -> String {
  path.iter().fold(String::from("$"), |mut out, s| {
    match s {
      PathSegment::Key(k) => out.push_str(&format!(".{k}")),
      PathSegment::Index(i) => out.push_str(&format!("[{i}]")),
    }
    out
  })
}

impl fmt::Display for LoadReconcileError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (label, items): (&str, Vec<String>) = match self {
      Self::Yaml(e) => ("YAML", e.iter().map(ToString::to_string).collect()),
      Self::EnvInterpolation(i) => ("env interpolation", i.iter().map(|x| format!("{}: {}", fmt_path(&x.path), x.message)).collect()),
      Self::Host(e) => return write!(f, "host error: {e}"),
    };
    match items.as_slice() {
      [] => write!(f, "{label} error"),
      [one] => f.write_str(one),
      many => {
        write!(f, "Found {} {label} errors:", many.len())?;
        for item in many {
          write!(f, "\n  - {item}")?;
        }
        Ok(())
      }
    }
  }
}
impl std::error::Error for LoadReconcileError {}

macro_rules! define_include_errors {
  ($($var:ident $(($ty:ty))? => |$v:ident| $fmt:expr),* $(,)?) => {
    #[derive(Debug)]
    pub enum IncludeError { $($var $(($ty))?),* }
    impl fmt::Display for IncludeError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { $(define_include_errors!(@bind $var $(($ty))? => $v) => write!(f, "{}", $fmt)),* }
      }
    }
  };
  (@bind $var:ident ($ty:ty) => $v:ident) => { Self::$var($v) };
  (@bind $var:ident => $v:ident) => { Self::$var };
}

define_include_errors!(
  UnsupportedExtension(String) => |p| format!("unsupported config file extension: {p}"),
  Fs(FsError) => |e| format!("fs error: {e}"),
  LoadReconcile(LoadReconcileError) => |e| format!("config load/reconcile error: {e}"),
  Host(HostError) => |e| format!("host error: {e}"),
  Core(CoreError) => |e| format!("core error: {e}"),
  Aggregate(AggregateError) => |e| format!("{e}"),
  NotFound(String) => |p| format!("config file not found: {p}"),
  InvalidConfig(String) => |m| format!("invalid config: {m}"),
  Integrity(IntegrityError) => |e| format!("integrity error: {e}"),
);
impl std::error::Error for IncludeError {}

macro_rules! impl_from_err {
  ($dst:ty; $($ty:ty => $var:ident),* $(,)?) => {
    $(impl From<$ty> for $dst { fn from(err: $ty) -> Self { Self::$var(err) } })*
  };
}
impl_from_err!(LoadReconcileError; Vec<YamlError> => Yaml, HostError => Host);
impl_from_err!(IncludeError; FsError => Fs, LoadReconcileError => LoadReconcile, HostError => Host, CoreError => Core, AggregateError => Aggregate, IntegrityError => Integrity);

// ── Group reconciliation ────────────────────────────────────────────────────

const GROUP_META_KEY: &str = "cordis.group";
pub type SpecSpawner = Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupAction {
  Create { id: String, config: ConfigValue },
  Update { id: String, config: ConfigValue },
  Remove { id: String },
}

fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
  let prev_map: HashMap<&str, &ConfigValue> = prev.iter().filter_map(|d| d.spec_id().map(|id| (id, d))).collect();
  let mut actions = Vec::new();
  let mut next_ids = HashSet::with_capacity(next.len());
  for d in next {
    let Some(id) = d.spec_id() else { continue };
    next_ids.insert(id);
    match prev_map.get(id) {
      None => actions.push(GroupAction::Create { id: id.to_owned(), config: d.clone() }),
      Some(o) if !deep_equal(o, d) => actions.push(GroupAction::Update { id: id.to_owned(), config: d.clone() }),
      Some(_) => {}
    }
  }
  actions.extend(prev.iter().filter_map(ConfigValue::spec_id).filter(|id| !next_ids.contains(id)).map(|id| GroupAction::Remove { id: id.to_owned() }));
  actions
}

fn decl_id(decl: &ConfigValue) -> Option<&str> {
  decl.get("id").and_then(ConfigValue::as_str)
}

fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
  let mut counts: HashMap<&str, usize> = HashMap::with_capacity(decls.len());
  for id in decls.iter().filter_map(decl_id).filter(|s| !s.is_empty()) {
    *counts.entry(id).or_default() += 1;
  }
  let mut issues = Vec::new();
  for (i, d) in decls.iter().enumerate() {
    if d.as_object().is_none() {
      issues.push(format!("declaration must be an object (at {i})"));
    } else if let Some(msg) = match decl_id(d) {
      None | Some("") => Some(format!("id is required (at {i}.id)")),
      Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
      _ => None,
    } {
      issues.push(msg);
    }
  }
  if issues.is_empty() { Ok(()) } else { Err(CoreError::custom(format!("invalid group config: {}", issues.join("; ")))) }
}

#[derive(Default)]
struct GroupState {
  config: Vec<ConfigValue>,
  config_index: HashMap<String, usize>,
  children: HashMap<String, Fiber>,
  disposed: bool,
}

impl GroupState {
  fn rebuild_config_index(&mut self) {
    self.config_index.clear();
    self.config_index.reserve(self.config.len());
    for (idx, decl) in self.config.iter().enumerate() {
      if let Some(id) = decl_id(decl) {
        self.config_index.insert(id.to_owned(), idx);
      }
    }
  }
  fn upsert_cfg(&mut self, id: &str, cfg: &ConfigValue) {
    if let Some(&idx) = self.config_index.get(id) {
      self.config[idx] = cfg.clone();
    } else {
      let idx = self.config.len();
      self.config.push(cfg.clone());
      self.config_index.insert(id.to_owned(), idx);
    }
  }
  fn compact_removed(&mut self, removed_slots: &HashSet<usize>) {
    let mut write = 0;
    for read in 0..self.config.len() {
      if !removed_slots.contains(&read) {
        if write != read {
          self.config.swap(write, read);
        }
        write += 1;
      }
    }
    self.config.truncate(write);
    self.rebuild_config_index();
  }
}

#[derive(Clone)]
pub struct Group {
  ctx: Context,
  spawner: SpecSpawner,
  state: Arc<Mutex<GroupState>>,
}

impl Group {
  pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
    Self { ctx, spawner, state: Arc::new(Mutex::new(GroupState::default())) }
  }

  pub fn component(spawner: SpecSpawner) -> Component {
    Component::with_config::<Vec<ConfigValue>, _>(move |ctx, init| {
      let group = Group::new(ctx.clone(), Arc::clone(&spawner));
      group.reconcile((*init).clone())?;
      let ug = group.clone();
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let ug = ug.clone();
        Box::pin(async move {
          let list = next_cfg.downcast::<Vec<ConfigValue>>().map_err(|_| CoreError::custom("group update config type mismatch"))?;
          ug.reconcile((*list).clone()).map(|_| ())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          group.dispose().await;
          Ok(())
        })
      }))
    })
    .with_name("@cordisjs/group")
  }

  pub fn child(&self, id: &str) -> Option<Fiber> {
    lock(&self.state).children.get(id).cloned()
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    let st = lock(&self.state);
    st.config.iter().filter_map(decl_id).filter_map(|id| st.children.get(id).map(|f| (id.to_owned(), f.clone()))).collect()
  }

  pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
    ensure_valid(&next)?;
    let prev = lock(&self.state).config.clone();
    let actions = diff_group(&prev, &next);
    self.apply_actions_inner(&actions, Some(next))?;
    Ok(actions)
  }

  pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
    self.apply_actions_inner(actions, None)
  }

  pub fn apply_actions_with_config(&self, actions: &[GroupAction], next_config: Vec<ConfigValue>) -> Result<(), CoreError> {
    self.apply_actions_inner(actions, Some(next_config))
  }

  fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
    for f in fibers {
      self.ctx.spawn(Box::pin(async move {
        let _ = f.dispose().await;
      }));
    }
  }

  fn apply_actions_inner(&self, actions: &[GroupAction], next_config: Option<Vec<ConfigValue>>) -> Result<(), CoreError> {
    if lock(&self.state).disposed {
      return Ok(());
    }
    let create_count = actions.iter().filter(|a| matches!(a, GroupAction::Create { .. })).count();
    let mut spawned = Vec::with_capacity(create_count);
    if create_count > 0 {
      let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
      for action in actions {
        if let GroupAction::Create { config, .. } = action {
          match (self.spawner)(&child_ctx, config.clone()) {
            Ok(f) => spawned.push(f),
            Err(err) => {
              self.dispose_fibers_bg(spawned);
              return Err(err);
            }
          }
        }
      }
    }

    let (mut to_dispose, mut to_update) = (Vec::new(), Vec::new());
    {
      let mut st = lock(&self.state);
      if st.disposed {
        drop(st);
        self.dispose_fibers_bg(spawned);
        return Ok(());
      }
      let track_config = next_config.is_none();
      let mut removed_slots: HashSet<usize> = HashSet::new();
      let mut spawned_iter = spawned.into_iter();
      for action in actions {
        match action {
          GroupAction::Remove { id } => {
            to_dispose.extend(st.children.remove(id));
            if track_config && let Some(idx) = st.config_index.remove(id) {
              removed_slots.insert(idx);
            }
          }
          GroupAction::Update { id, config } => {
            if track_config {
              st.upsert_cfg(id, config);
            }
            if let Some(f) = st.children.get(id).cloned() {
              to_update.push((f, config.clone()));
            }
          }
          GroupAction::Create { id, config } => {
            let f = spawned_iter.next().expect("pre-spawned fiber for GroupAction::Create");
            to_dispose.extend(st.children.remove(id));
            st.children.insert(id.clone(), f);
            if track_config {
              st.upsert_cfg(id, config);
            }
          }
        }
      }
      if let Some(next) = next_config {
        st.config = next;
        st.rebuild_config_index();
      } else if !removed_slots.is_empty() {
        st.compact_removed(&removed_slots);
      }
    }
    self.dispose_fibers_bg(to_dispose);
    for (f, cfg) in to_update {
      self.ctx.spawn(Box::pin(async move {
        let _ = f.update(Arc::new(cfg)).await;
      }));
    }
    Ok(())
  }

  pub async fn settle(&self) -> Result<(), AggregateError> {
    let (mut errors, mut seen) = (Vec::new(), HashSet::new());
    loop {
      self.ctx.flush().await;
      let fibers: Vec<Fiber> = lock(&self.state).children.values().cloned().collect();
      let mut progressed = false;
      for f in fibers {
        if seen.insert(f.id()) {
          progressed = true;
          if let Err(err) = f.await_active().await {
            errors.push(err.to_string());
          }
        }
      }
      if !progressed {
        break;
      }
    }
    self.ctx.flush().await;
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new("group/settle", errors)) }
  }

  pub async fn dispose(&self) {
    let fibers: Vec<Fiber> = {
      let mut st = lock(&self.state);
      if st.disposed {
        return;
      }
      st.disposed = true;
      st.config.clear();
      st.config_index.clear();
      st.children.drain().map(|(_, f)| f).collect()
    };
    let _ = join_all(fibers.into_iter().map(|f| async move {
      let _ = f.dispose().await;
    }))
    .await;
  }
}

// ── Host component registry, intercepts & spec spawner ──────────────────────

type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;

#[derive(Clone, Default)]
pub struct ComponentMap {
  entries: Arc<Mutex<HashMap<String, Component>>>,
}

impl ComponentMap {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn register(&self, spec: impl Into<String>, comp: Component) {
    lock(&self.entries).insert(spec.into(), comp);
  }
  pub fn get(&self, spec: &str) -> Option<Component> {
    lock(&self.entries).get(spec).cloned()
  }
  pub fn contains(&self, spec: &str) -> bool {
    lock(&self.entries).contains_key(spec)
  }
}

fn cerr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(m.to_string())
}
fn fserr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(format!("intercept.std:fs: {m}"))
}
fn is_decl_disabled(d: &ConfigValue) -> bool {
  matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
}
fn decl_name(d: &ConfigValue) -> String {
  d.get("name").and_then(ConfigValue::as_str).unwrap_or_default().to_owned()
}
fn extract_group_items_slice(d: &ConfigValue) -> &[ConfigValue] {
  d.get("config").and_then(ConfigValue::as_array).unwrap_or(&[])
}

fn parse_decl_inject(decl: &ConfigValue) -> Inject {
  let Some(raw) = decl.get("inject") else { return Inject::empty() };
  let mut inject = Inject::empty();
  match raw {
    ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(n.clone()),
    ConfigValue::Array(items) => {
      for n in items.iter().filter_map(ConfigValue::as_str) {
        if !n.is_empty() {
          inject = inject.with_name(n.to_owned());
        }
      }
    }
    ConfigValue::Object(entries) => {
      for (svc, raw_spec) in entries {
        if svc.is_empty() {
          continue;
        }
        match raw_spec {
          ConfigValue::Bool(false) | ConfigValue::Null => {}
          ConfigValue::Bool(true) => inject = inject.with_name(svc.clone()),
          s @ ConfigValue::Object(_) if matches!(s.get("required"), Some(ConfigValue::Bool(false))) => {}
          s @ ConfigValue::Object(_) if svc == Fs::NAME => {
            inject = match parse_fs_intercept(s) {
              Ok(ic) => inject.with_named_meta(svc.clone(), ic),
              Err(_) => inject.with_named_meta(svc.clone(), s.clone()),
            };
          }
          other => inject = inject.with_named_meta(svc.clone(), other.clone()),
        }
      }
    }
    _ => {}
  }
  inject
}

fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
  if decl.names().is_empty() {
    return comp.clone();
  }
  comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) })
}

fn apply_decl_isolates(base_ctx: &Context, decl: &ConfigValue, local_realms: &mut HashMap<String, RealmId>, global_realms: &GlobalRealmMap) -> Result<Context, CoreError> {
  let entries = match decl.get("isolate") {
    None | Some(ConfigValue::Null) => return Ok(base_ctx.clone()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(cerr(format!("isolate must be object, got {}", o.kind()))),
  };
  let mut batch = Vec::with_capacity(entries.len());
  for (svc, raw_t) in entries {
    if svc.is_empty() {
      continue;
    }
    let id = match raw_t {
      ConfigValue::Null | ConfigValue::Bool(false) => continue,
      ConfigValue::Bool(true) => *local_realms.entry(svc.clone()).or_default(),
      ConfigValue::String(l) if !l.trim().is_empty() => *lock(global_realms).entry((svc.clone(), l.clone())).or_default(),
      ConfigValue::String(_) => return Err(cerr(format!("isolate.{svc} label empty"))),
      o => return Err(cerr(format!("isolate.{svc} invalid: {}", o.kind()))),
    };
    batch.push((svc.clone(), Some(id)));
  }
  Ok(base_ctx.isolate_named_batch(batch))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FsPermsSpec {
  Null(()),
  One(String),
  Many(Vec<String>),
}

impl FsPermsSpec {
  fn into_perms(self) -> Result<FsPermissionSet, CoreError> {
    let one = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
      "read" | "r" => Ok(FsPermissionSet::READ),
      "write" | "w" => Ok(FsPermissionSet::WRITE),
      "watch" => Ok(FsPermissionSet::WATCH),
      "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
      "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
      "all" | "*" => Ok(FsPermissionSet::ALL),
      "none" => Ok(FsPermissionSet::NONE),
      o => Err(fserr(format!("unknown permission `{o}`"))),
    };
    match self {
      Self::Null(()) => Ok(FsPermissionSet::ALL),
      Self::One(s) => one(&s),
      Self::Many(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, s| Ok(acc | one(s)?)),
    }
  }
}

#[derive(Deserialize)]
struct FsRuleSpec {
  prefix: String,
  #[serde(default)]
  permissions: Option<FsPermsSpec>,
}

#[derive(Deserialize)]
struct FsInterceptObjectSpec {
  #[serde(default, alias = "denyAll")]
  deny_all: Option<bool>,
  #[serde(default, alias = "readOnly")]
  readonly: Option<bool>,
  #[serde(default)]
  permissions: Option<FsPermsSpec>,
  #[serde(default, alias = "baseUrl")]
  base_url: Option<String>,
  #[serde(default)]
  root: Option<String>,
  #[serde(default)]
  prefix: Option<String>,
  #[serde(default)]
  scheme: Option<String>,
  #[serde(default)]
  rules: Option<Vec<FsRuleSpec>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FsInterceptSpec {
  Null(()),
  Root(String),
  Obj(FsInterceptObjectSpec),
}

fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
  let t = raw.trim();
  if t.is_empty() {
    return Err(fserr("empty path"));
  }
  let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
  url.set_query(None);
  url.set_fragment(None);
  if !url.path().ends_with('/') {
    let p = format!("{}/", url.path());
    url.set_path(&p);
  }
  Ok(url)
}

pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
  let parsed: FsInterceptSpec = crate::config::deserialize_config_value(spec, false, false).map_err(|e| fserr(e.to_string()))?;
  let obj = match parsed {
    FsInterceptSpec::Null(()) => return Ok(FsIntercept::unrestricted()),
    FsInterceptSpec::Root(root) => {
      let url = norm_fs_dir(&root)?;
      return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
    }
    FsInterceptSpec::Obj(obj) => obj,
  };
  if obj.deny_all == Some(true) {
    return Ok(FsIntercept::deny_all());
  }
  let norm_pfx = |raw: &str| -> Result<String, CoreError> {
    let t = raw.trim();
    if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
  };
  let perms = match obj.permissions {
    Some(p) => p.into_perms()?,
    None if obj.readonly == Some(true) => FsPermissionSet::READ_WATCH,
    None => FsPermissionSet::ALL,
  };
  let (mut icpt, mut has_base) = (FsIntercept::unrestricted(), false);
  if let Some(s) = obj.base_url {
    icpt = icpt.with_base_url(norm_fs_dir(&s)?);
    has_base = true;
  }
  if let Some(s) = obj.root {
    let url = norm_fs_dir(&s)?;
    icpt = icpt.with_rule(url.as_str(), perms);
    if !has_base {
      icpt = icpt.with_base_url(url);
    }
  }
  if let Some(s) = obj.prefix {
    icpt = icpt.with_rule(norm_pfx(&s)?, perms);
  }
  if let Some(s) = obj.scheme.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    icpt = icpt.with_scheme(s, perms);
  }
  for rule in obj.rules.unwrap_or_default() {
    let rperms = rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?;
    icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rperms);
  }
  Ok(icpt)
}

fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
  let entries = match decl.get("intercept") {
    None | Some(ConfigValue::Null) => return Ok(ctx.clone()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(cerr(format!("intercept must be object, got {}", o.kind()))),
  };
  let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> = Vec::with_capacity(entries.len() * 2);
  for (svc, meta) in entries {
    if svc.is_empty() || matches!(meta, ConfigValue::Null) {
      continue;
    }
    if svc == Fs::NAME {
      batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta)?)));
    } else {
      batch.push((svc.clone(), Arc::new(meta.clone())));
      batch.push((svc.clone(), Arc::new(Some(meta.clone()))));
    }
  }
  Ok(ctx.intercept_named_batch(batch))
}

fn validate_decl_target(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> Result<(), HostError> {
  let name = decl_name(decl);
  if is_native_dynamic_library(&name) {
    return Err(HostError::new("NATIVE_MODULE_REJECTED", format!("native dynamic library `{name}` is forbidden")));
  }
  let dis = anc_dis || is_decl_disabled(decl);
  if name == GROUP_NAME {
    for item in extract_group_items_slice(decl) {
      validate_decl_target(item, components, dis)?;
    }
    return Ok(());
  }
  if dis || components.contains(&name) {
    return Ok(());
  }
  if is_wasm_path(&name) {
    #[cfg(target_arch = "wasm32")]
    return Err(HostError::new("WASM_HOST_DISABLED", format!("WASM module `{name}` requires a native host")));
    #[cfg(not(target_arch = "wasm32"))]
    return Ok(());
  }
  if let Some(cap) = crate::config::builtin_service_feature(&name)
    && !cap.enabled
  {
    return Err(HostError::new("FEATURE_DISABLED", format!("built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature)));
  }
  Err(HostError::new("MODULE_NOT_FOUND", format!("component `{name}` is not registered")))
}

#[derive(Clone)]
struct SpecRuntimeEnv {
  components: ComponentMap,
  global_realms: GlobalRealmMap,
  #[cfg(not(target_arch = "wasm32"))]
  wasm: WasmSpawnerState,
}

pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
  build_spec_spawner_from_env(SpecRuntimeEnv {
    components,
    global_realms: Arc::new(Mutex::new(HashMap::new())),
    #[cfg(not(target_arch = "wasm32"))]
    wasm: WasmSpawnerState::new(None, None, Arc::new(HashMap::new())),
  })
}

fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
  Arc::new(move |parent_ctx, decl| spawn_decl_fiber(parent_ctx, decl, &env))
}

fn spawn_inner(ctx: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  let name = decl_name(decl);
  let inner_ctx = apply_decl_intercepts(ctx, decl)?;
  let decl_inject = parse_decl_inject(decl);
  let (comp, cfg): (Component, Arc<dyn Any + Send + Sync>) = if name == GROUP_NAME {
    let items = extract_group_items_slice(decl).to_vec();
    (Group::component(build_spec_spawner_from_env(env.clone())), Arc::new(items))
  } else if let Some(comp) = env.components.get(&name) {
    (comp, Arc::new(decl.get("config").cloned().unwrap_or(ConfigValue::Null)))
  } else {
    #[cfg(not(target_arch = "wasm32"))]
    if is_wasm_path(&name) {
      return spawn_wasm_inner_fiber(&inner_ctx, decl, &name, decl_inject, &env.wasm);
    }
    return Err(cerr(format!("MODULE_NOT_FOUND: component `{name}` not registered")));
  };
  let merged = merge_component_inject(comp.inject_deps(), decl_inject);
  inner_ctx.use_component_with(comp.with_inject(merged), cfg, FiberOptions::default())
}

async fn start_inner(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Option<Fiber>, CoreError> {
  if is_decl_disabled(decl) {
    return Ok(None);
  }
  let f = spawn_inner(iso, decl, env)?;
  f.await_active().await?;
  Ok(Some(f))
}

fn spawn_decl_fiber(parent_ctx: &Context, decl: ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  validate_decl_target(&decl, &env.components, false).map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
  let env = env.clone();
  let controller = Component::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
    let env = env.clone();
    Box::pin(async move {
      let init = (*initial_cfg).clone();
      let (base_ctx, mut realms) = (ctx.clone(), HashMap::new());
      let iso = apply_decl_isolates(&base_ctx, &init, &mut realms, &env.global_realms)?;
      let inner = start_inner(&iso, &init, &env).await?;
      let state = Arc::new(Mutex::new((init, realms, inner, false)));
      let (u_st, u_env, u_ctx) = (Arc::clone(&state), env, base_ctx);
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let (u_st, u_env, u_ctx) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone());
        Box::pin(async move {
          let next = (*next_cfg.downcast::<ConfigValue>().map_err(|_| cerr("spec update config type mismatch"))?).clone();
          let (old, iso) = {
            let mut st = lock(&u_st);
            if st.3 || st.0 == next {
              return Ok(());
            }
            let iso = apply_decl_isolates(&u_ctx, &next, &mut st.1, &u_env.global_realms)?;
            st.0 = next.clone();
            (st.2.take(), iso)
          };
          if let Some(prev) = old {
            let _ = prev.dispose().await;
          }
          lock(&u_st).2 = start_inner(&iso, &next, &u_env).await?;
          Ok(())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          let prev = {
            let mut st = lock(&state);
            st.3 = true;
            st.2.take()
          };
          if let Some(f) = prev {
            let _ = f.dispose().await;
          }
          Ok(())
        })
      }))
    })
  })
  .with_name(format!("spec:{}", decl_name(&decl)));
  parent_ctx.use_component_with(controller, Arc::new(decl), FiberOptions::default())
}

// ── Include hot-reload engine ───────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct IncludeConfig {
  pub path: String,
  pub mode: Option<String>,
  pub initial: Option<Vec<ConfigValue>>,
  pub patches: Vec<PatchOptions>,
  pub watch: bool,
  pub env: Option<Arc<HashMap<String, String>>>,
  pub env_prefix: Option<String>,
  pub env_separator: String,
  pub cli_overrides: Vec<(String, String)>,
  #[cfg(not(target_arch = "wasm32"))]
  pub wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>,
}

impl Default for IncludeConfig {
  fn default() -> Self {
    Self {
      path: String::new(),
      mode: None,
      initial: None,
      patches: Vec::new(),
      watch: false,
      env: None,
      env_prefix: None,
      env_separator: DEFAULT_ENV_SEPARATOR.to_owned(),
      cli_overrides: Vec::new(),
      #[cfg(not(target_arch = "wasm32"))]
      wasm_manifests: HashMap::new(),
    }
  }
}

impl IncludeConfig {
  #[must_use]
  pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
    self.env = Some(env);
    self
  }
  #[must_use]
  pub fn with_env_prefix(mut self, prefix: impl Into<String>) -> Self {
    self.env_prefix = Some(prefix.into());
    self
  }
  #[must_use]
  pub fn with_cli_overrides(mut self, cli_overrides: Vec<(String, String)>) -> Self {
    self.cli_overrides = cli_overrides;
    self
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[must_use]
  pub fn with_wasm_manifests(mut self, wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>) -> Self {
    self.wasm_manifests = wasm_manifests;
    self
  }
}

struct StagedReconcile {
  effective_tree: Vec<ConfigValue>,
  actions: Vec<GroupAction>,
}

struct StageInput<'a> {
  base_items: &'a [ConfigValue],
  overlay_layers: &'a [Vec<ConfigValue>],
  programmatic_patches: &'a [PatchOptions],
  env: &'a HashMap<String, String>,
  env_prefix: Option<&'a str>,
  env_separator: &'a str,
  cli_overrides: &'a [(String, String)],
  prev_effective_tree: &'a [ConfigValue],
  components: &'a ComponentMap,
}

fn stage_reconcile(input: StageInput<'_>) -> Result<StagedReconcile, IncludeError> {
  let overlay_patches = if input.overlay_layers.is_empty() {
    Vec::new()
  } else {
    let slices: Vec<&[ConfigValue]> = input.overlay_layers.iter().map(Vec::as_slice).collect();
    overlay_layers_to_patches(input.base_items, &slices)
  };

  let candidate_owned = if overlay_patches.is_empty() && input.programmatic_patches.is_empty() {
    None
  } else if overlay_patches.is_empty() {
    Some(apply_patches(input.base_items, input.programmatic_patches).data)
  } else if input.programmatic_patches.is_empty() {
    Some(apply_patches(input.base_items, &overlay_patches).data)
  } else {
    let mut combined = overlay_patches;
    combined.extend_from_slice(input.programmatic_patches);
    Some(apply_patches(input.base_items, &combined).data)
  };
  let candidate_slice = candidate_owned.as_deref().unwrap_or(input.base_items);

  let (mut interpolated, issues) = interpolate_env_items(candidate_slice, input.env, &[]);
  if !issues.is_empty() {
    return Err(LoadReconcileError::EnvInterpolation(issues).into());
  }

  if let Some(prefix) = input.env_prefix.filter(|p| !p.is_empty()) {
    let _ = bind_prefixed_env(&mut interpolated, input.env, prefix, input.env_separator);
  }

  if !input.cli_overrides.is_empty() {
    let _ = bind_cli_overrides(&mut interpolated, input.cli_overrides);
  }

  let actions = diff_group(input.prev_effective_tree, &interpolated);
  for a in &actions {
    if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
      validate_decl_target(config, input.components, false)?;
    }
  }

  Ok(StagedReconcile { effective_tree: interpolated, actions })
}

fn composite_digest(base: Blake3Hash, overlays: &[Option<Blake3Hash>; 3]) -> Blake3Hash {
  if overlays.iter().all(Option::is_none) {
    return base;
  }
  let mut buf = [0u8; 32 + 3 * 33];
  buf[..32].copy_from_slice(base.as_bytes());
  for (i, h) in overlays.iter().enumerate() {
    if let Some(h) = h {
      buf[32 + i * 33] = 1;
      buf[33 + i * 33..65 + i * 33].copy_from_slice(h.as_bytes());
    }
  }
  blake3_hash(&buf)
}

struct WatchGuard {
  watcher: Arc<Watcher>,
  unsub: Option<Box<dyn FnOnce() + Send>>,
  #[cfg(not(target_arch = "wasm32"))]
  task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for WatchGuard {
  fn drop(&mut self) {
    if let Some(u) = self.unsub.take() {
      u();
    }
    self.watcher.dispose();
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(t) = self.task.take() {
      t.abort();
    }
  }
}

struct IncludeInner {
  group: Group,
  components: ComponentMap,
  #[cfg(not(target_arch = "wasm32"))]
  wasm: WasmSpawnerState,
  effective_tree: Vec<ConfigValue>,
  programmatic_patches: Vec<PatchOptions>,
  patches_dirty: bool,
  env: Arc<HashMap<String, String>>,
  env_prefix: Option<String>,
  env_separator: String,
  cli_overrides: Vec<(String, String)>,
  env_dirty: bool,
  revision: u64,
  cached_digest: Option<Blake3Hash>,
  ledger: IntegrityLedger,
  watch: Option<WatchGuard>,
  disposed: bool,
}

impl IncludeInner {
  fn commit_staged(&mut self, staged: StagedReconcile) -> Result<(), IncludeError> {
    self.group.apply_actions_with_config(&staged.actions, staged.effective_tree.clone())?;
    self.effective_tree = staged.effective_tree;
    self.revision = self.revision.wrapping_add(1);
    Ok(())
  }

  fn reconcile_locked(&mut self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>]) -> Result<(), IncludeError> {
    let staged = stage_reconcile(StageInput {
      base_items,
      overlay_layers,
      programmatic_patches: &self.programmatic_patches,
      env: self.env.as_ref(),
      env_prefix: self.env_prefix.as_deref(),
      env_separator: &self.env_separator,
      cli_overrides: &self.cli_overrides,
      prev_effective_tree: &self.effective_tree,
      components: &self.components,
    })?;
    #[cfg(not(target_arch = "wasm32"))]
    {
      let loader = lock(&self.wasm.loader).clone();
      validate_wasm_actions_sync(&staged.actions, self.wasm.base_dir.as_deref(), loader.as_ref(), &self.components, &self.wasm.preloaded_manifests)?;
    }
    self.commit_staged(staged)
  }
}

struct IncludeState {
  fs: Fs,
  url: Url,
  overlay_urls: [Option<Url>; 3],
  dirty_read: AtomicBool,
  #[cfg(not(target_arch = "wasm32"))]
  watch_notify: Arc<tokio::sync::Notify>,
  #[cfg(not(target_arch = "wasm32"))]
  flush_lock: tokio::sync::Mutex<()>,
  inner: Mutex<IncludeInner>,
}

impl IncludeState {
  fn file(&self, u: &Url) -> Result<FileRef, IncludeError> {
    Ok(self.fs.file(PathInput::from(u.clone()))?)
  }
}

#[derive(Clone)]
pub struct Include {
  state: Arc<IncludeState>,
}

impl Include {
  pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
    Self::start_internal(
      ctx, fs, config, components, #[cfg(not(target_arch = "wasm32"))]
      None,
    )
    .await
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub async fn start_with_wasm_loader(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader)).await
  }

  async fn start_internal(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, #[cfg(not(target_arch = "wasm32"))] wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>,
  ) -> Result<Self, IncludeError> {
    let url = fs.resolve(PathInput::from(config.path.as_str()))?;
    let p = url.path();
    if !(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json")) {
      return Err(IncludeError::UnsupportedExtension(p.to_owned()));
    }
    let overlay_urls = resolve_overlay_paths(p, config.mode.as_deref()).map_err(|e| IncludeError::InvalidConfig(e.to_string()))?.map(|o| {
      o.map(|path| {
        let mut u = url.clone();
        u.set_path(&path);
        u
      })
    });
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    #[cfg(not(target_arch = "wasm32"))]
    let (wasm, spawner) = {
      let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
      let loader = match (wasm_loader, base_dir.as_ref()) {
        (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
        (l, _) => l,
      };
      let wasm = WasmSpawnerState::new(loader, base_dir, Arc::new(config.wasm_manifests));
      let env = SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone() };
      (wasm, build_spec_spawner_from_env(env))
    };
    #[cfg(target_arch = "wasm32")]
    let spawner = build_spec_spawner_from_env(SpecRuntimeEnv { components: components.clone(), global_realms });
    let env = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
    let group = Group::new(ctx, spawner);
    let include = Self {
      state: Arc::new(IncludeState {
        fs,
        url,
        overlay_urls,
        dirty_read: AtomicBool::new(false),
        #[cfg(not(target_arch = "wasm32"))]
        watch_notify: Arc::new(tokio::sync::Notify::new()),
        #[cfg(not(target_arch = "wasm32"))]
        flush_lock: tokio::sync::Mutex::new(()),
        inner: Mutex::new(IncludeInner {
          group,
          components,
          #[cfg(not(target_arch = "wasm32"))]
          wasm,
          effective_tree: Vec::new(),
          programmatic_patches: config.patches,
          patches_dirty: false,
          env,
          env_prefix: config.env_prefix,
          env_separator,
          cli_overrides: config.cli_overrides,
          env_dirty: false,
          revision: 0,
          cached_digest: None,
          ledger: IntegrityLedger::new(),
          watch: None,
          disposed: false,
        }),
      }),
    };
    if config.watch {
      include.setup_watch()?;
    }
    let init_res = match include.read_and_reconcile().await {
      Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
        Some(decls) => lock(&include.state.inner).reconcile_locked(&decls, &[]),
        None => Err(IncludeError::NotFound(include.state.url.as_str().to_owned())),
      },
      res => res,
    };
    if let Err(err) = init_res {
      let _ = include.dispose().await;
      return Err(err);
    }
    Ok(include)
  }

  fn setup_watch(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
    let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
    let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
    let watcher = st.fs.watch(PathInput::from(dir), WatchOptions { filter: Some(filter), debounce_ms: None })?;
    let weak = Arc::downgrade(&self.state);
    let unsub = watcher.on_event(move |_| {
      if let Some(s) = weak.upgrade() {
        s.dirty_read.store(true, Ordering::SeqCst);
        #[cfg(not(target_arch = "wasm32"))]
        s.watch_notify.notify_one();
      }
    });
    #[cfg(not(target_arch = "wasm32"))]
    let task = {
      let (bg, notify) = (self.clone(), Arc::clone(&st.watch_notify));
      Some(tokio::spawn(async move {
        loop {
          notify.notified().await;
          if lock(&bg.state.inner).disposed {
            break;
          }
          let _ = bg.flush().await;
        }
      }))
    };
    lock(&st.inner).watch = Some(WatchGuard {
      watcher,
      unsub: Some(unsub),
      #[cfg(not(target_arch = "wasm32"))]
      task,
    });
    Ok(())
  }

  async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let content = st.file(&st.url)?.text(None).await?;
    let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
    for (i, u) in st.overlay_urls.iter().enumerate() {
      let Some(url) = u else { continue };
      match st.file(url)?.text(None).await {
        Ok(t) => {
          ov_digests[i] = Some(blake3_hash(t.as_bytes()));
          ov_texts.push((i, url.as_str().to_owned(), t));
        }
        Err(e) if e.code == FsErrorCode::NotFound => {}
        Err(e) => return Err(IncludeError::Fs(e)),
      }
    }
    let digest = composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
    {
      let inner = lock(&st.inner);
      if !inner.env_dirty && !inner.patches_dirty && inner.cached_digest == Some(digest) {
        return Ok(());
      }
    }
    let base_items = parse_top_level_array(st.url.as_str(), &content).map_err(LoadReconcileError::Yaml)?;
    let overlay_layers = ov_texts.into_iter().map(|(_, path, text)| parse_overlay_yaml(&path, &text).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))).collect::<Result<Vec<_>, _>>()?;

    struct StageSnapshot {
      revision: u64,
      prev_tree: Vec<ConfigValue>,
      prog_patches: Vec<PatchOptions>,
      env: Arc<HashMap<String, String>>,
      env_prefix: Option<String>,
      env_separator: String,
      cli_overrides: Vec<(String, String)>,
      components: ComponentMap,
      #[cfg(not(target_arch = "wasm32"))]
      wasm_base_dir: Option<std::path::PathBuf>,
      #[cfg(not(target_arch = "wasm32"))]
      wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>,
      #[cfg(not(target_arch = "wasm32"))]
      wasm_manifests: Arc<HashMap<String, cordis_package_wasm::WasmPluginManifest>>,
    }

    let snap = {
      let inner = lock(&st.inner);
      if inner.disposed {
        return Ok(());
      }
      StageSnapshot {
        revision: inner.revision,
        prev_tree: inner.effective_tree.clone(),
        prog_patches: inner.programmatic_patches.clone(),
        env: Arc::clone(&inner.env),
        env_prefix: inner.env_prefix.clone(),
        env_separator: inner.env_separator.clone(),
        cli_overrides: inner.cli_overrides.clone(),
        components: inner.components.clone(),
        #[cfg(not(target_arch = "wasm32"))]
        wasm_base_dir: inner.wasm.base_dir.clone(),
        #[cfg(not(target_arch = "wasm32"))]
        wasm_loader: lock(&inner.wasm.loader).clone(),
        #[cfg(not(target_arch = "wasm32"))]
        wasm_manifests: Arc::clone(&inner.wasm.preloaded_manifests),
      }
    };

    let staged = stage_reconcile(StageInput {
      base_items: &base_items,
      overlay_layers: &overlay_layers,
      programmatic_patches: &snap.prog_patches,
      env: snap.env.as_ref(),
      env_prefix: snap.env_prefix.as_deref(),
      env_separator: &snap.env_separator,
      cli_overrides: &snap.cli_overrides,
      prev_effective_tree: &snap.prev_tree,
      components: &snap.components,
    })?;

    #[cfg(not(target_arch = "wasm32"))]
    prevalidate_wasm_actions_async(staged.actions.clone(), snap.wasm_base_dir, snap.wasm_loader, snap.components, snap.wasm_manifests).await?;

    let mut inner = lock(&st.inner);
    if inner.disposed {
      return Ok(());
    }
    if inner.revision != snap.revision {
      inner.reconcile_locked(&base_items, &overlay_layers)?;
    } else {
      inner.commit_staged(staged)?;
    }
    inner.cached_digest = Some(digest);
    inner.env_dirty = false;
    inner.patches_dirty = false;
    let _ = inner.ledger.append_postcard("include.read", &(st.url.as_str(), digest));
    Ok(())
  }

  pub fn url(&self) -> &Url {
    &self.state.url
  }
  pub fn watched_urls(&self) -> Vec<Url> {
    std::iter::once(&self.state.url).chain(self.state.overlay_urls.iter().flatten()).cloned().collect()
  }
  pub fn effective_tree(&self) -> Vec<ConfigValue> {
    lock(&self.state.inner).effective_tree.clone()
  }
  pub fn revision(&self) -> u64 {
    lock(&self.state.inner).revision
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    lock(&self.state.inner).group.children()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn wasm_plugins(&self) -> WasmPluginTable {
    lock(&self.state.inner).wasm.plugins.clone()
  }
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.state.inner).ledger.verify()
  }
  pub fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.state.inner).ledger.clone()
  }
  pub async fn refresh(&self) -> Result<(), IncludeError> {
    self.state.dirty_read.store(true, Ordering::SeqCst);
    self.flush().await
  }
  pub async fn refresh_with_env(&self, env: Arc<HashMap<String, String>>) -> Result<(), IncludeError> {
    {
      let mut i = lock(&self.state.inner);
      i.env = env;
      i.env_dirty = true;
      i.revision = i.revision.wrapping_add(1);
    }
    self.refresh().await
  }
  pub async fn refresh_with_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
    {
      let mut i = lock(&self.state.inner);
      i.programmatic_patches = patches;
      i.patches_dirty = true;
      i.revision = i.revision.wrapping_add(1);
    }
    self.refresh().await
  }
  pub async fn flush(&self) -> Result<(), IncludeError> {
    #[cfg(not(target_arch = "wasm32"))]
    let _guard = self.state.flush_lock.lock().await;
    if self.state.dirty_read.swap(false, Ordering::SeqCst) {
      self.read_and_reconcile().await?;
    }
    Ok(())
  }
  pub async fn settle(&self) -> Result<(), IncludeError> {
    let group = lock(&self.state.inner).group.clone();
    group.settle().await?;
    Ok(())
  }
  pub async fn dispose(&self) -> Result<(), IncludeError> {
    let group = {
      let mut i = lock(&self.state.inner);
      if i.disposed {
        return Ok(());
      }
      (i.disposed, i.watch) = (true, None);
      i.group.clone()
    };
    group.dispose().await;
    Ok(())
  }
}

mod wasm {
  use std::sync::OnceLock;

  use cordis_spec::{ObjectBuilder, SchemaType};

  fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
    for k in keys.split_whitespace() {
      b = b.field(k, SchemaType::Optional { inner: Box::new(ty()) }, false);
    }
    b
  }

  /// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
  pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
    static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
    SCHEMA.get_or_init(|| {
      let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
      let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
      let opt = |t| SchemaType::Optional { inner: Box::new(t) };
      let arr = || SchemaType::Array { items: Box::new(s()), max_items: None };
      let u8t = SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true };
      let limits = add_opt(
        SchemaType::object().field("max_event_hops", opt(u8t), false),
        "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes max_subscriptions max_provided_services maxProvidedServices max_routes_per_plugin max_head_hooks_per_plugin max_active_timers min_timer_interval_ms event_queue_capacity max_concurrent_instances max_table_elements max_instances max_tables max_memories init_fuel initial_fuel dispose_fuel epoch_deadline",
        u,
      )
      .build();
      let stdio = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["drop".into(), "bounded_logger".into()]) };
      let wasi = add_opt(
        add_opt(
          SchemaType::object().field("stdio_mode", opt(stdio), false).field("env", opt(SchemaType::Map { values: Box::new(s()) }), false).field("args", opt(arr()), false),
          "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
          || SchemaType::Boolean,
        ),
        "max_stdio_line_bytes max_stdio_buffer_bytes",
        u,
      )
      .build();
      let sig = add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
      let b = SchemaType::object()
        .field("inject", opt(SchemaType::Union { variants: vec![s(), arr(), SchemaType::object().lenient().build()] }), false)
        .field("limits", opt(limits), false)
        .field("wasi", opt(wasi), false)
        .field("signature", opt(sig), false);
      let b = add_opt(
        b,
        "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv allowed_kv_stores allowedKvStores allowed_variables allowedVariables allowed_provides allowedProvides",
        || SchemaType::Union { variants: vec![s(), arr()] },
      );
      let b = add_opt(b, "max_provided_services maxProvidedServices", u);
      let b = add_opt(b, "fs_root fsRoot profile blake3 expected_blake3 sha256 expected_sha256", s);
      add_opt(b, "config_schema configSchema", || SchemaType::object().lenient().build()).build()
    })
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use std::collections::{HashMap, HashSet};
    use std::path::{Component as PathComponent, Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use cordis_core::lock::lock;
    use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject};
    use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
    use cordis_package_wasm::wasm_policy::{is_wasm_path, strip_query_and_fragment};
    use cordis_package_wasm::{
      WasmConfigEntry, WasmConfigField, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmManifestLimits, WasmManifestSignature, WasmPluginAbiVersion,
      WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceProfile, WasmWasiPolicy, find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, parse_blake3_hex,
      parse_sha256_hex,
    };
    use cordis_spec::ConfigValue;
    use url::Url;

    use crate::env::{ConfineError, canonicalize_confined, has_traversal_or_abs};
    use crate::include::{ComponentMap, GROUP_NAME, GroupAction, HostError, decl_name, extract_group_items_slice, is_decl_disabled, merge_component_inject};

    fn cerr(m: impl std::fmt::Display) -> CoreError {
      CoreError::custom(m.to_string())
    }
    fn herr(c: &str, m: impl std::fmt::Display) -> HostError {
      HostError::new(c, m.to_string())
    }
    fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
      CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
    }

    // ── Declarative manifest parsing & config lowering ──────────────────────

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
      One(String),
      Many(Vec<String>),
    }

    impl StringOrVec {
      fn into_set(self) -> HashSet<String> {
        let items = match self {
          Self::One(s) => vec![s],
          Self::Many(v) => v,
        };
        items.into_iter().filter_map(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned())).collect()
      }
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum InjectSpec {
      List(StringOrVec),
      Map(HashMap<String, serde_json::Value>),
    }

    impl InjectSpec {
      fn into_set(self) -> HashSet<String> {
        match self {
          Self::List(l) => l.into_set(),
          Self::Map(m) => {
            m.into_iter().filter(|(_, v)| !matches!(v, serde_json::Value::Bool(false) | serde_json::Value::Null)).filter_map(|(k, _)| (!k.trim().is_empty()).then(|| k.trim().to_owned())).collect()
          }
        }
      }
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ConfigFieldSchemaObj {
      #[serde(rename = "type")]
      field_type: String,
      #[serde(default)]
      required: bool,
      #[serde(default)]
      secret: bool,
      #[serde(default)]
      default: Option<serde_json::Value>,
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum ConfigFieldSchemaSpec {
      Type(String),
      Obj(ConfigFieldSchemaObj),
    }

    impl ConfigFieldSchemaSpec {
      fn into_schema(self) -> Result<WasmConfigFieldSchema, String> {
        let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
        match self {
          Self::Type(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(&s)?)),
          Self::Obj(o) => {
            let ty = parse_ty(&o.field_type)?;
            let mut schema = if o.required { WasmConfigFieldSchema::required(ty) } else { WasmConfigFieldSchema::optional(ty) };
            schema.secret = o.secret;
            schema.default = o.default.map(crate::config::json_to_config_value);
            Ok(schema)
          }
        }
      }
    }

    fn strip_json_nulls(v: serde_json::Value) -> serde_json::Value {
      match v {
        serde_json::Value::Array(xs) => serde_json::Value::Array(xs.into_iter().map(strip_json_nulls).collect()),
        serde_json::Value::Object(m) => serde_json::Value::Object(m.into_iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k, strip_json_nulls(v))).collect()),
        other => other,
      }
    }

    fn parse_config_schema(mut map: HashMap<String, serde_json::Value>) -> Result<WasmConfigSchema, String> {
      let mut schema = WasmConfigSchema::new();
      if let Some(fields_val) = map.remove("fields") {
        let field_map: HashMap<String, ConfigFieldSchemaSpec> = serde_json::from_value(fields_val).map_err(|e| format!("`config_schema.fields`: {e}"))?;
        if let Some(strict_val) = map.remove("strict") {
          schema.strict = serde_json::from_value(strict_val).map_err(|_| "`config_schema.strict` must be a boolean".to_owned())?;
        }
        for (k, v) in field_map {
          schema.fields.insert(k, v.into_schema()?);
        }
      } else {
        for (k, v) in map {
          if k == "strict"
            && let serde_json::Value::Bool(b) = v
          {
            schema.strict = b;
            continue;
          }
          let spec: ConfigFieldSchemaSpec = serde_json::from_value(v).map_err(|e| format!("config_schema field `{k}`: {e}"))?;
          schema.fields.insert(k, spec.into_schema()?);
        }
      }
      Ok(schema)
    }

    #[derive(Default, serde::Deserialize)]
    struct DeclManifestOverlayRaw {
      #[serde(default)]
      inject: Option<InjectSpec>,
      #[serde(default, alias = "allowed_events")]
      events: Option<StringOrVec>,
      #[serde(default, alias = "allowedOutboundHosts")]
      allowed_outbound_hosts: Option<StringOrVec>,
      #[serde(default, alias = "allowedEnv")]
      allowed_env: Option<StringOrVec>,
      #[serde(default, alias = "allowedKvStores")]
      allowed_kv_stores: Option<StringOrVec>,
      #[serde(default, alias = "allowedVariables")]
      allowed_variables: Option<StringOrVec>,
      #[serde(default, alias = "allowedProvides")]
      allowed_provides: Option<StringOrVec>,
      #[serde(default, alias = "maxProvidedServices")]
      max_provided_services: Option<usize>,
      #[serde(default, alias = "fsRoot")]
      fs_root: Option<String>,
      #[serde(default)]
      profile: Option<String>,
      #[serde(default)]
      limits: Option<serde_json::Value>,
      #[serde(default)]
      wasi: Option<serde_json::Value>,
      #[serde(default, alias = "configSchema")]
      config_schema: Option<HashMap<String, serde_json::Value>>,
      #[serde(default)]
      signature: Option<WasmManifestSignature>,
      #[serde(default, alias = "expected_blake3")]
      blake3: Option<String>,
      #[serde(default, alias = "expected_sha256")]
      sha256: Option<String>,
    }

    #[derive(Default)]
    struct DeclManifestOverlay {
      inject: Option<HashSet<String>>,
      events: Option<HashSet<String>>,
      allowed_outbound_hosts: Option<HashSet<String>>,
      allowed_env: Option<HashSet<String>>,
      allowed_kv_stores: Option<HashSet<String>>,
      allowed_variables: Option<HashSet<String>>,
      allowed_provides: Option<HashSet<String>>,
      max_provided_services: Option<usize>,
      fs_root: Option<String>,
      profile: Option<WasmResourceProfile>,
      limits: Option<WasmManifestLimits>,
      wasi: Option<WasmWasiPolicy>,
      config_schema: Option<WasmConfigSchema>,
      signature: Option<WasmManifestSignature>,
      blake3: Option<String>,
      sha256: Option<String>,
    }

    impl DeclManifestOverlay {
      fn from_config_value(decl: &ConfigValue) -> Result<Self, String> {
        if !matches!(decl, ConfigValue::Object(_)) {
          return Ok(Self::default());
        }
        let raw: DeclManifestOverlayRaw = crate::config::deserialize_config_value(decl, false, false).map_err(|e| e.to_string())?;
        Ok(Self {
          inject: raw.inject.map(InjectSpec::into_set),
          events: raw.events.map(StringOrVec::into_set),
          allowed_outbound_hosts: raw.allowed_outbound_hosts.map(StringOrVec::into_set),
          allowed_env: raw.allowed_env.map(StringOrVec::into_set),
          allowed_kv_stores: raw.allowed_kv_stores.map(StringOrVec::into_set),
          allowed_variables: raw.allowed_variables.map(StringOrVec::into_set),
          allowed_provides: raw.allowed_provides.map(StringOrVec::into_set),
          max_provided_services: raw.max_provided_services,
          fs_root: raw.fs_root,
          profile: raw.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| format!("unknown profile `{s}`"))).transpose()?,
          limits: raw.limits.map(|v| serde_json::from_value(crate::config::normalize_json_keys(strip_json_nulls(v))).map_err(|e| e.to_string())).transpose()?,
          wasi: raw.wasi.map(|v| serde_json::from_value(strip_json_nulls(v)).map_err(|e| e.to_string())).transpose()?,
          config_schema: raw.config_schema.map(parse_config_schema).transpose()?,
          signature: raw.signature,
          blake3: raw.blake3,
          sha256: raw.sha256,
        })
      }
    }

    pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
      resolve_decl_wasm_manifest_with_sidecar(decl, None)
    }

    fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>) -> Result<WasmPluginManifest, CoreError> {
      let spec = decl_name(decl);
      let logical = decl.spec_id().filter(|s| !s.trim().is_empty()).unwrap_or(&spec).to_owned();
      let (mut m, signed, sc_path) = match sidecar {
        Some((p, m)) => {
          let s = m.signature.is_some();
          (m, s, Some(p))
        }
        None => (WasmPluginManifest::new(logical.clone()), false, None),
      };
      let overlay = DeclManifestOverlay::from_config_value(decl).map_err(|e| merr(&spec, e))?;
      let deny = |k: &str| {
        let p = sc_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        merr(&spec, format!("inline `{k}` cannot alter signed sidecar {p}"))
      };
      let set = |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
        if let Some(v) = v {
          if signed && v != *dst {
            return Err(deny(k));
          }
          if !signed {
            *dst = v;
          }
        }
        Ok(())
      };
      set("inject", overlay.inject, &mut m.inject)?;
      set("events", overlay.events, &mut m.allowed_events)?;
      set("allowed_outbound_hosts", overlay.allowed_outbound_hosts, &mut m.allowed_outbound_hosts)?;
      set("allowed_env", overlay.allowed_env, &mut m.allowed_env)?;
      set("allowed_kv_stores", overlay.allowed_kv_stores, &mut m.allowed_kv_stores)?;
      set("allowed_variables", overlay.allowed_variables, &mut m.allowed_variables)?;
      set("allowed_provides", overlay.allowed_provides, &mut m.allowed_provides)?;
      macro_rules! opt {
        ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
          if let Some(v) = $val {
            if signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none()) {
              return Err(deny($k));
            }
            $dst = Some(v);
          }
        };
      }
      opt!("fs_root", overlay.fs_root => m.fs_root; false);
      opt!("profile", overlay.profile => m.profile; false);
      opt!("limits", overlay.limits => m.limits; false);
      if let Some(v) = overlay.max_provided_services {
        let existing = m.limits.as_ref().and_then(|l| l.max_provided_services);
        if signed && existing != Some(v) {
          return Err(deny("max_provided_services"));
        }
        m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
      }
      opt!("wasi", overlay.wasi => m.wasi; false);
      opt!("config_schema", overlay.config_schema => m.config_schema; false);
      opt!("signature", overlay.signature => m.signature; false);
      if let Some(raw) = overlay.blake3 {
        parse_blake3_hex(&raw).map_err(|e| merr(&spec, e))?;
        opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
      }
      if let Some(raw) = overlay.sha256 {
        parse_sha256_hex(&raw).map_err(|e| merr(&spec, e))?;
        opt!("sha256", Some(raw.trim().to_ascii_lowercase()) => m.expected_sha256; true);
      }
      if m.name.trim().is_empty() {
        m.name = logical;
      }
      m.validate().map_err(|e| merr(&spec, e))?;
      Ok(m)
    }

    pub fn lower_config_value_to_entries(value: &ConfigValue) -> Result<Vec<WasmConfigEntry>, CoreError> {
      let ConfigValue::Object(entries) = value else { return Ok(Vec::new()) };
      entries
        .iter()
        .map(|(k, v)| {
          let mut nodes = Vec::new();
          let value = lower_val(v, 0, &mut nodes)?;
          Ok(WasmConfigEntry { key: k.clone(), value, nodes })
        })
        .collect()
    }

    fn lower_val(val: &ConfigValue, depth: usize, nodes: &mut Vec<WasmConfigValue>) -> Result<WasmConfigValue, CoreError> {
      if depth > 32 || nodes.len() >= 2_048 {
        return Err(CoreError::custom("WASM config exceeds depth or node limit"));
      }
      let push = |v, ns: &mut Vec<WasmConfigValue>| -> Result<u32, CoreError> {
        let lv = lower_val(v, depth + 1, ns)?;
        let idx = ns.len() as u32;
        ns.push(lv);
        Ok(idx)
      };
      match val {
        ConfigValue::Null => Ok(WasmConfigValue::Null),
        ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
        ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
        ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
        ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
        ConfigValue::Array(items) => Ok(WasmConfigValue::Array(items.iter().map(|it| push(it, nodes)).collect::<Result<_, _>>()?)),
        ConfigValue::Object(entries) => Ok(WasmConfigValue::Object(entries.iter().map(|(k, v)| Ok(WasmConfigField { key: k.clone(), node: push(v, nodes)? })).collect::<Result<_, CoreError>>()?)),
      }
    }

    pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
      let entries = match cfg {
        Some(v) if !matches!(v, ConfigValue::Null) => lower_config_value_to_entries(v)?,
        _ => Vec::new(),
      };
      schema.validate_config_entries(spec, &entries).map_err(|e| merr(spec, e))
    }

    // ── Runtime WASM plugin table & spawner ─────────────────────────────────

    #[derive(Clone)]
    pub struct ActiveWasmPlugin {
      pub path: PathBuf,
      pub specifier: String,
      pub component: Component,
      pub manifest: Arc<WasmPluginManifest>,
      pub observer: WasmPluginObserver,
      pub digest: Blake3Hash,
      pub signer_key_id: Option<Blake3Hash>,
    }

    #[derive(Default)]
    struct TableInner {
      by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
      by_fiber: HashMap<u64, PathBuf>,
      ledger: IntegrityLedger,
    }

    impl TableInner {
      fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
        if let Some((_, refs)) = self.by_path.get_mut(path)
          && *refs > 1
        {
          *refs -= 1;
          return None;
        }
        let (p, _) = self.by_path.remove(path)?;
        let _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
        Some(p)
      }
    }

    #[derive(Clone, Default)]
    pub struct WasmPluginTable {
      inner: Arc<Mutex<TableInner>>,
    }

    impl WasmPluginTable {
      pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        lock(&self.inner).ledger.verify()
      }
      pub fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.inner).ledger.clone()
      }
      pub fn all(&self) -> Vec<ActiveWasmPlugin> {
        lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
      }
      pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        let st = lock(&self.inner);
        st.by_path.get(path).or_else(|| std::fs::canonicalize(path).ok().and_then(|c| st.by_path.get(&c))).map(|(p, _)| p.clone())
      }
      pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let mut st = lock(&self.inner);
        let p = st.by_fiber.remove(&fiber_id)?;
        st.evict(&p)
      }
      pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
        let mut st = lock(&self.inner);
        let path = plugin.path.clone();
        let rec = (path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id);
        let _ = st.ledger.append_postcard("include.wasm.load", &rec);
        if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
          if prev == path
            && let Some((slot, _)) = st.by_path.get_mut(&path)
          {
            *slot = plugin;
            return;
          }
          st.evict(&prev);
        }
        st.by_path
          .entry(path)
          .and_modify(|(slot, refs)| {
            *slot = plugin.clone();
            *refs += 1;
          })
          .or_insert((plugin, 1));
      }
    }

    fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
      canonicalize_confined(base, path, false).map_err(|e| match e {
        ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
        ConfineError::TargetIo(io) => format!("canonicalize `{label}`: {io}"),
        ConfineError::Escapes => format!("`{label}` escapes {}", base.display()),
      })
    }

    fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
      let clean = strip_query_and_fragment(spec).trim();
      let Some(base) = base_dir else {
        return if clean.starts_with("file://") {
          Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
        } else {
          Ok(PathBuf::from(clean))
        };
      };
      let is_file = clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:");
      let p = Path::new(clean);
      if clean.is_empty() || clean.contains('\0') || is_file || p.is_absolute() {
        return Err(format!("wasm `{spec}` must be relative to {}", base.display()));
      }
      if has_traversal_or_abs(p) {
        return Err(format!("wasm `{spec}` escapes {}", base.display()));
      }
      if !p.components().any(|c| matches!(c, PathComponent::Normal(_))) {
        return Err(format!("wasm `{spec}` has no file component"));
      }
      ensure_confined(&base.join(clean), base, spec)
    }

    fn load_confined_sidecar(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
      let Some(sp) = find_wasm_sidecar_manifest(wasm_path) else { return Ok(None) };
      if let Some(base) = base_dir {
        ensure_confined(&sp, base, &sp.display().to_string())?;
      }
      load_wasm_sidecar_manifest(wasm_path).map_err(|e| e.to_string())
    }

    #[derive(Clone)]
    pub(in crate::include) struct WasmSpawnerState {
      pub(in crate::include) loader: Arc<Mutex<Option<WasmPluginLoader>>>,
      profile: WasmResourceProfile,
      pub(in crate::include) plugins: WasmPluginTable,
      pub(in crate::include) base_dir: Option<PathBuf>,
      pub(in crate::include) preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
    }

    impl WasmSpawnerState {
      pub(in crate::include) fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
        Self { loader: Arc::new(Mutex::new(loader)), profile: WasmResourceProfile::Minimal, plugins: WasmPluginTable::default(), base_dir, preloaded_manifests }
      }
      fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
        let mut g = lock(&self.loader);
        if let Some(ref l) = *g {
          return Ok(l.clone());
        }
        let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
        *g = Some(l.clone());
        Ok(l)
      }
    }

    fn prepare_wasm_decl(
      decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
    ) -> Result<(PathBuf, WasmPluginManifest), HostError> {
      let path = resolve_confined_wasm_path(name, base_dir).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
      let disk_sidecar = load_confined_sidecar(&path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
      let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id)).cloned();
      let effective_sidecar = match (disk_sidecar, preloaded) {
        (Some((sp, sc)), Some(pm)) => {
          if sc.signature.is_some() {
            if pm != sc {
              return Err(herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}", sp.display())));
            }
            Some((sp, sc))
          } else {
            Some((PathBuf::from("<cli-manifest>"), pm))
          }
        }
        (Some(sc), None) => Some(sc),
        (None, Some(pm)) => Some((PathBuf::from("<cli-manifest>"), pm)),
        (None, None) => None,
      };
      let manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
      if let Some(ref s) = manifest.config_schema {
        validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
      }
      if let Some(l) = loader {
        let pe = |e| herr("WASM_POLICY_DENIED", e);
        l.resolve_manifest_limits(&manifest).map_err(pe)?;
        l.resolve_manifest_wasi_policy(&manifest).map_err(pe)?;
        l.resolve_manifest_fs_root(&manifest).map_err(pe)?;
      }
      Ok((path, manifest))
    }

    pub(in crate::include) fn validate_wasm_actions_sync(
      actions: &[GroupAction], base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, components: &ComponentMap, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
    ) -> Result<(), HostError> {
      let ctx = (base_dir, loader, components, preloaded_manifests);
      fn walk(decl: &ConfigValue, ctx: (Option<&Path>, Option<&WasmPluginLoader>, &ComponentMap, &HashMap<String, WasmPluginManifest>), anc_dis: bool) -> Result<(), HostError> {
        let (dis, name) = (anc_dis || is_decl_disabled(decl), decl_name(decl));
        if name == GROUP_NAME {
          for item in extract_group_items_slice(decl) {
            walk(item, ctx, dis)?;
          }
        } else if !dis && !ctx.2.contains(&name) && is_wasm_path(&name) {
          let _ = prepare_wasm_decl(decl, &name, ctx.0, ctx.1, ctx.3)?;
        }
        Ok(())
      }
      for a in actions {
        if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
          walk(config, ctx, false)?;
        }
      }
      Ok(())
    }

    pub(in crate::include) async fn prevalidate_wasm_actions_async(
      actions: Vec<GroupAction>, base_dir: Option<PathBuf>, loader: Option<WasmPluginLoader>, components: ComponentMap, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
    ) -> Result<(), HostError> {
      if !actions.iter().any(|a| matches!(a, GroupAction::Create { .. } | GroupAction::Update { .. })) {
        return Ok(());
      }
      tokio::task::spawn_blocking(move || validate_wasm_actions_sync(&actions, base_dir.as_deref(), loader.as_ref(), &components, &preloaded_manifests))
        .await
        .map_err(|e| herr("WASM_PREVALIDATE_JOIN_ERROR", e))?
    }

    pub(in crate::include) fn spawn_wasm_inner_fiber(inner_ctx: &Context, decl: &ConfigValue, name: &str, decl_inject: Inject, wasm: &WasmSpawnerState) -> Result<Fiber, CoreError> {
      let loader = wasm.loader()?;
      let (path, manifest) = prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader), &wasm.preloaded_manifests).map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
      let manifest = Arc::new(manifest);
      let inject = merge_component_inject(&manifest.to_inject(), decl_inject);
      let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), name.to_owned()));
      let wrapper = Component::from_executor(Arc::new(move |ctx, raw_cfg| {
        let shared = Arc::clone(&shared);
        Box::pin(async move {
          let (path, manifest, loader, table, spec) = &*shared;
          let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
          if is_decl_disabled(&cur) {
            return Ok(EffectOutput::None);
          }
          let compiled = loader.compile_file_with_manifest_async(path, manifest).await.map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?;
          let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
          let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
            (WasmPluginAbiVersion::V1_0_0, Some(v)) => WasmPluginConfig::from_entries(&lower_config_value_to_entries(v)?).map_err(|e| cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
            _ => WasmPluginConfig::empty(),
          };
          let observer = WasmPluginObserver::new();
          let component = loader.into_component_with_manifest(compiled, manifest, Some(observer.clone())).map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?;
          let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
          child.await_active().await?;
          let fid = ctx.fiber().id();
          table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), specifier: spec.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id });
          let tbl = table.clone();
          Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
              let _ = child.dispose().await;
              let _ = tbl.remove_by_fiber(fid);
              Ok(())
            })
          }))
        })
      }))
      .with_name(format!("wasm:{name}"))
      .with_inject(inject);
      inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub use native::{WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) use native::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber, validate_wasm_actions_sync};
}
