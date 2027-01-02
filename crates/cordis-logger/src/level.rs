use std::collections::HashMap;
use std::ops::ControlFlow;

use cordis_integrity::fxhash::FxBuildHasher;
use serde::{Deserialize, Serialize};

use crate::message::LogValue;
use crate::trace::{Span, SpanMeta};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum LoggerType {
  Error,
  Warn,
  Info,
  Debug,
  Trace,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LoggerLevel {
  Off = u8::MAX,
  Error = 0,
  Warn = 1,
  Info = 2,
  Debug = 3,
  Trace = 4,
}
impl LoggerLevel {
  pub const fn as_u8(self) -> u8 {
    self as u8
  }
  pub fn parse(value: &str) -> Option<Self> {
    use LoggerLevel::*;
    let s = value.trim();
    [("off", Off), ("silent", Off), ("error", Error), ("warn", Warn), ("info", Info), ("debug", Debug), ("trace", Trace)].into_iter().find_map(|(k, v)| s.eq_ignore_ascii_case(k).then_some(v))
  }
}
#[inline(always)]
fn rfind_colon_prefix(nb: &[u8], mut p: usize) -> Option<usize> {
  while p > 0 {
    p -= 1;
    if nb[p] == b':' {
      while p > 0 && nb[p - 1] == b':' {
        p -= 1;
      }
      return Some(p);
    }
  }
  None
}
#[derive(Debug, Clone)]
struct PrefixMap {
  entries: HashMap<Box<str>, u8, FxBuildHasher>,
  min_len: usize,
  max_len: usize,
  len_mask: u64,
  first_mask: u128,
  has_non_ascii: bool,
}
impl Default for PrefixMap {
  fn default() -> Self {
    Self { entries: HashMap::default(), min_len: usize::MAX, max_len: 0, len_mask: 0, first_mask: 0, has_non_ascii: false }
  }
}
impl PartialEq for PrefixMap {
  fn eq(&self, other: &Self) -> bool {
    self.entries == other.entries
  }
}
impl Eq for PrefixMap {}
impl PrefixMap {
  fn recompute_meta(&mut self) {
    (self.min_len, self.max_len, self.len_mask, self.first_mask, self.has_non_ascii) = (usize::MAX, 0, 0, 0, false);
    for k in self.entries.keys() {
      let len = k.len();
      (self.min_len, self.max_len) = (self.min_len.min(len), self.max_len.max(len));
      self.len_mask |= if len < 64 { 1u64 << len } else { 0 };
      match k.as_bytes().first().copied() {
        Some(b0) if b0 < 128 => self.first_mask |= 1u128 << b0,
        Some(_) => self.has_non_ascii = true,
        None => self.first_mask |= 1u128 << b':',
      }
    }
  }
  #[inline]
  fn lookup_prefix_with_len(&self, name: &str) -> Option<(usize, u8)> {
    let (nb, nlen) = (name.as_bytes(), name.len());
    if nlen < self.min_len || (nlen > 0 && !if nb[0] < 128 { (self.first_mask & (1u128 << nb[0])) != 0 } else { self.has_non_ascii }) {
      return None;
    }
    let mut end = if nlen <= self.max_len { nlen } else { rfind_colon_prefix(nb, self.max_len + 1)? };
    while end >= self.min_len {
      if (end >= 64 || (self.len_mask & (1u64 << end)) != 0)
        && let Some(&level) = self.entries.get(&name[..end])
      {
        return Some((end, level));
      }
      end = rfind_colon_prefix(nb, end)?;
    }
    None
  }
  #[inline]
  fn lookup_prefix(&self, name: &str) -> Option<u8> {
    self.lookup_prefix_with_len(name).map(|(_, l)| l)
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanFieldDirective {
  pub key: Box<str>,
  pub value: Option<Box<str>>,
}

#[derive(Debug, Clone)]
pub struct SpanDirective {
  pub target: Option<Box<str>>,
  pub span_name: Option<Box<str>>,
  pub fields: Box<[SpanFieldDirective]>,
  pub level: u8,
  order: u32,
}

impl PartialEq for SpanDirective {
  fn eq(&self, other: &Self) -> bool {
    self.target == other.target && self.span_name == other.span_name && self.fields == other.fields && self.level == other.level
  }
}
impl Eq for SpanDirective {}

#[inline]
pub(crate) const fn max_non_off_level(a: u8, b: u8) -> u8 {
  if a == u8::MAX {
    b
  } else if b == u8::MAX || a >= b {
    a
  } else {
    b
  }
}

#[inline]
fn target_prefix_matches(prefix: Option<&str>, target: &str) -> bool {
  let Some(p) = prefix else { return true };
  if p.is_empty() {
    return target.is_empty() || target.starts_with(':');
  }
  target == p || (target.starts_with(p) && target.as_bytes().get(p.len()) == Some(&b':'))
}

#[inline]
fn log_value_matches(val: &LogValue, expected: &str) -> bool {
  match val {
    LogValue::String(s) => s == expected,
    LogValue::Bool(b) => expected == if *b { "true" } else { "false" },
    LogValue::Null => expected == "null",
    LogValue::Int(i) => expected.parse::<i64>().is_ok_and(|p| p == *i),
    LogValue::Uint(u) => expected.parse::<u64>().is_ok_and(|p| p == *u),
    LogValue::Float(f) => expected.parse::<f64>().is_ok_and(|p| p.to_bits() == f.to_bits() || (!f.is_nan() && p == *f)),
    LogValue::Array(_) | LogValue::Object(_) => false,
  }
}

fn scan_top_level<B>(input: &str, mut on_top_byte: impl FnMut(usize, u8) -> ControlFlow<B>) -> Result<Option<B>, String> {
  let (mut brackets, mut braces, mut in_quote, mut escaped) = (0usize, 0usize, false, false);
  for (i, &b) in input.as_bytes().iter().enumerate() {
    if in_quote {
      if escaped {
        escaped = false;
      } else if b == b'\\' {
        escaped = true;
      } else if b == b'"' {
        in_quote = false;
      }
      continue;
    }
    match b {
      b'"' => in_quote = true,
      b'[' => brackets += 1,
      b']' => brackets = brackets.checked_sub(1).ok_or_else(|| format!("unmatched ']' in {input:?}"))?,
      b'{' => braces += 1,
      b'}' => braces = braces.checked_sub(1).ok_or_else(|| format!("unmatched '}}' in {input:?}"))?,
      c if brackets == 0 && braces == 0 => {
        if let ControlFlow::Break(found) = on_top_byte(i, c) {
          return Ok(Some(found));
        }
      }
      _ => {}
    }
  }
  if in_quote || brackets != 0 || braces != 0 {
    return Err(format!("unclosed delimiter in {input:?}"));
  }
  Ok(None)
}

fn split_top_level(input: &str, delim: u8) -> Result<Vec<&str>, String> {
  let (mut out, mut start) = (Vec::new(), 0usize);
  scan_top_level(input, |i, b| {
    if b == delim {
      out.push(&input[start..i]);
      start = i + 1;
    }
    ControlFlow::<()>::Continue(())
  })?;
  out.push(&input[start..]);
  Ok(out)
}

fn find_top_level_eq(part: &str) -> Result<Option<usize>, String> {
  scan_top_level(part, |i, b| if b == b'=' { ControlFlow::Break(i) } else { ControlFlow::Continue(()) })
}

fn unquote_field_value(raw: &str) -> Result<Box<str>, String> {
  let trimmed = raw.trim();
  if !trimmed.starts_with('"') {
    if trimmed.contains('"') {
      return Err(format!("unexpected quote in field value {raw:?}"));
    }
    return Ok(trimmed.into());
  }
  if trimmed.len() < 2 || !trimmed.ends_with('"') {
    return Err(format!("unclosed quote in field value {raw:?}"));
  }
  let inner = &trimmed[1..trimmed.len() - 1];
  let mut out = String::with_capacity(inner.len());
  let mut chars = inner.chars();
  while let Some(ch) = chars.next() {
    if ch == '\\' {
      let next = chars.next().ok_or_else(|| format!("trailing escape in field value {raw:?}"))?;
      out.push(match next {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        '"' => '"',
        '\\' => '\\',
        other => other,
      });
    } else if ch == '"' {
      return Err(format!("unescaped quote in field value {raw:?}"));
    } else {
      out.push(ch);
    }
  }
  Ok(out.into_boxed_str())
}

fn parse_span_fields(raw: &str) -> Result<Box<[SpanFieldDirective]>, String> {
  if raw.is_empty() {
    return Err("empty span field list".into());
  }
  let parts = split_top_level(raw, b',')?;
  let mut out: Vec<SpanFieldDirective> = Vec::with_capacity(parts.len());
  for item in parts {
    let item = item.trim();
    if item.is_empty() {
      return Err(format!("empty field predicate in {raw:?}"));
    }
    let (key, value) = match find_top_level_eq(item)? {
      Some(eq) => (item[..eq].trim(), Some(unquote_field_value(&item[eq + 1..])?)),
      None => (item, None),
    };
    if key.is_empty() || key.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b'[' | b']' | b'{' | b'}' | b'"')) {
      return Err(format!("invalid span field key {key:?}"));
    }
    if out.iter().any(|f| f.key.as_ref() == key) {
      return Err(format!("duplicate span field key {key:?}"));
    }
    out.push(SpanFieldDirective { key: key.into(), value });
  }
  Ok(out.into_boxed_slice())
}

fn parse_span_directive(selector: &str, level: u8, order: u32) -> Result<SpanDirective, String> {
  let open = selector.find('[').ok_or_else(|| format!("missing '[' in {selector:?}"))?;
  if !selector.ends_with(']') {
    return Err(format!("trailing characters after ']' in {selector:?}"));
  }
  let target_raw = selector[..open].trim();
  let target = (!target_raw.is_empty() && target_raw != "*" && !target_raw.eq_ignore_ascii_case("default")).then(|| target_raw.into());
  let inner = selector[open + 1..selector.len() - 1].trim();
  if inner.is_empty() {
    return Err(format!("empty span selector in {selector:?}"));
  }
  let (span_name, fields) = if let Some(brace_open) = inner.find('{') {
    if !inner.ends_with('}') {
      return Err(format!("trailing characters after '}}' in {selector:?}"));
    }
    let name_raw = inner[..brace_open].trim();
    if name_raw.bytes().any(|b| matches!(b, b'[' | b']' | b'{' | b'}')) {
      return Err(format!("invalid span name in {selector:?}"));
    }
    let fields = parse_span_fields(inner[brace_open + 1..inner.len() - 1].trim())?;
    let span_name = (!name_raw.is_empty()).then(|| name_raw.into());
    if span_name.is_none() && fields.is_empty() {
      return Err(format!("empty span selector in {selector:?}"));
    }
    (span_name, fields)
  } else {
    if inner.bytes().any(|b| matches!(b, b'[' | b']' | b'{' | b'}')) {
      return Err(format!("invalid span name in {selector:?}"));
    }
    (Some(inner.into()), Box::new([]) as Box<[SpanFieldDirective]>)
  };
  Ok(SpanDirective { target, span_name, fields, level, order })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SpanDirectiveIndex {
  by_span: HashMap<Box<str>, Vec<SpanDirective>, FxBuildHasher>,
  any_span: Vec<SpanDirective>,
  max_level: u8,
  next_order: u32,
}

impl Default for SpanDirectiveIndex {
  fn default() -> Self {
    Self { by_span: HashMap::default(), any_span: Vec::new(), max_level: u8::MAX, next_order: 0 }
  }
}

impl SpanDirectiveIndex {
  fn push(&mut self, mut dir: SpanDirective) {
    dir.order = self.next_order;
    self.next_order = self.next_order.wrapping_add(1);
    self.max_level = max_non_off_level(self.max_level, dir.level);
    if let Some(name) = dir.span_name.clone() {
      self.by_span.entry(name).or_default().push(dir);
    } else {
      self.any_span.push(dir);
    }
  }

  fn count(&self) -> usize {
    self.any_span.len() + self.by_span.values().map(Vec::len).sum::<usize>()
  }

  #[inline]
  fn lookup(&self, target: &str, meta: &SpanMeta) -> Option<(usize, u8)> {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    struct SpanMatchRank {
      target_len: usize,
      has_span_name: bool,
      field_count: usize,
      depth: usize,
      order: u32,
    }
    let mut best: Option<(SpanMatchRank, u8)> = None;
    let mut eval_list = |list: &[SpanDirective], depth: usize| {
      for dir in list {
        if !target_prefix_matches(dir.target.as_deref(), target) {
          continue;
        }
        let rank = SpanMatchRank { target_len: dir.target.as_deref().map_or(0, str::len), has_span_name: dir.span_name.is_some(), field_count: dir.fields.len(), depth, order: dir.order };
        if best.is_some_and(|(br, _)| rank <= br) {
          continue;
        }
        let fields_ok = dir.fields.is_empty()
          || meta.with_fields(|sf| {
            let Some(node) = sf else { return false };
            dir.fields.iter().all(|f| node.get(&f.key).is_some_and(|val| f.value.as_deref().is_none_or(|exp| log_value_matches(val, exp))))
          });
        if fields_ok {
          best = Some((rank, dir.level));
        }
      }
    };
    if !self.by_span.is_empty() {
      for (depth, span_name) in meta.names.iter().enumerate() {
        if let Some(list) = self.by_span.get(span_name.as_ref()) {
          eval_list(list, depth + 1);
        }
      }
    }
    if !self.any_span.is_empty() {
      eval_list(&self.any_span, 0);
    }
    best.map(|(rank, lvl)| (rank.target_len, lvl))
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogLevelFilter {
  default_level: Option<u8>,
  targets: PrefixMap,
  spans: Option<Box<SpanDirectiveIndex>>,
}
impl LogLevelFilter {
  pub fn parse_strict(value: &str) -> Result<Self, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
      return Err("empty log level filter".into());
    }
    let (mut f, mut saw) = (Self::default(), false);
    for raw_part in split_top_level(trimmed, b',')? {
      let part = raw_part.trim();
      if part.is_empty() {
        continue;
      }
      saw = true;
      let eq = find_top_level_eq(part)?;
      let (t, raw) = match eq {
        Some(pos) => (part[..pos].trim(), part[pos + 1..].trim()),
        None if part.contains('[') => (part, "trace"),
        None => ("*", part),
      };
      if t.is_empty() {
        return Err(format!("empty target in {part:?}"));
      }
      let lvl = LoggerLevel::parse(raw).map(LoggerLevel::as_u8).or_else(|| raw.parse::<u8>().ok().filter(|&l| l <= u8::MAX - 2)).ok_or_else(|| format!("invalid level in {part:?}"))?;
      if t.contains('[') {
        let dir = parse_span_directive(t, lvl, 0)?;
        f.spans.get_or_insert_with(Default::default).push(dir);
      } else if t == "*" || t.eq_ignore_ascii_case("default") {
        f.default_level = Some(lvl);
      } else {
        f.set_target(t, lvl);
      }
    }
    saw.then_some(f).ok_or_else(|| "empty log level filter".into())
  }
  pub fn parse(value: &str) -> Option<Self> {
    Self::parse_strict(value).ok()
  }
  pub const fn default_level(&self) -> Option<u8> {
    self.default_level
  }
  pub(crate) fn is_empty(&self) -> bool {
    self.default_level.is_none() && self.targets.entries.is_empty() && !self.has_span_directives()
  }
  pub(crate) fn has_targets(&self) -> bool {
    !self.targets.entries.is_empty()
  }
  pub fn has_span_directives(&self) -> bool {
    self.spans.as_ref().is_some_and(|s| !s.by_span.is_empty() || !s.any_span.is_empty())
  }
  pub fn span_directive_count(&self) -> usize {
    self.spans.as_ref().map_or(0, |s| s.count())
  }
  pub(crate) fn max_span_level(&self) -> u8 {
    self.spans.as_ref().map_or(u8::MAX, |s| s.max_level)
  }
  pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
    self.targets.entries.iter().map(|(k, &v)| (k.as_ref(), v))
  }
  pub fn effective_level(&self, name: &str) -> Option<u8> {
    self.targets.lookup_prefix(name).or(self.default_level)
  }
  pub fn effective_level_in_span(&self, name: &str, span: Option<&Span>) -> Option<u8> {
    self.effective_level_with_meta(name, span.and_then(Span::meta))
  }
  #[inline]
  pub(crate) fn effective_level_with_meta(&self, name: &str, meta: Option<&SpanMeta>) -> Option<u8> {
    let target = self.targets.lookup_prefix_with_len(name);
    if let (Some(spans), Some(meta)) = (self.spans.as_deref(), meta)
      && let Some((span_len, span_lvl)) = spans.lookup(name, meta)
    {
      return Some(match target {
        Some((target_len, target_lvl)) if target_len > span_len => target_lvl,
        _ => span_lvl,
      });
    }
    target.map(|(_, lvl)| lvl).or(self.default_level)
  }
  pub fn set_default_level(&mut self, level: Option<u8>) {
    self.default_level = level;
  }
  pub fn set_target(&mut self, target: impl Into<String>, level: u8) {
    self.targets.entries.insert(target.into().into_boxed_str(), level);
    self.targets.recompute_meta();
  }
  pub fn remove_target(&mut self, target: &str) -> Option<u8> {
    let old = self.targets.entries.remove(target)?;
    self.targets.recompute_meta();
    Some(old)
  }
}
