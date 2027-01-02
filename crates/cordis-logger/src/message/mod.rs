mod decode;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
use serde::Serialize;

use crate::level::LoggerType;
use crate::trace::{MAX_SPAN_CHAIN_DEPTH, SpanContext, SpanFieldNode, SpanFieldsArc, TraceState};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum LogValue {
  String(String),
  Int(i64),
  Uint(u64),
  Float(f64),
  Bool(bool),
  Null,
  Array(Vec<LogValue>),
  Object(BTreeMap<String, LogValue>),
}
const _: () = assert!(size_of::<LogValue>() <= 32);
impl LogValue {
  pub fn as_str(&self) -> Option<&str> {
    if let Self::String(x) = self { Some(x) } else { None }
  }

  pub fn as_array(&self) -> Option<&[LogValue]> {
    if let Self::Array(x) = self { Some(x) } else { None }
  }

  pub fn as_object(&self) -> Option<&BTreeMap<String, LogValue>> {
    if let Self::Object(x) = self { Some(x) } else { None }
  }

  pub fn from_error(err: &dyn std::error::Error) -> Self {
    let mut map = BTreeMap::new();
    map.insert("message".to_owned(), Self::String(err.to_string()));
    let mut cur = err.source();
    if cur.is_some() {
      let mut visited: Vec<*const dyn std::error::Error> = vec![std::ptr::from_ref(err)];
      let mut causes = Vec::new();
      let mut truncated = false;
      while let Some(source) = cur {
        let ptr: *const dyn std::error::Error = std::ptr::from_ref(source);
        if visited.iter().any(|&prev| std::ptr::eq(prev, ptr)) || causes.len() >= MAX_LOG_ARRAY_LEN {
          truncated = true;
          break;
        }
        visited.push(ptr);
        causes.push(Self::String(source.to_string()));
        cur = source.source();
      }
      if !causes.is_empty() {
        map.insert("causes".to_owned(), Self::Array(causes));
      }
      if truncated {
        map.insert("causes_truncated".to_owned(), Self::Bool(true));
      }
    }
    Self::Object(map)
  }
  fn fmt_bounded(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
    match self {
      Self::String(s) => f.write_str(s),
      Self::Int(v) => write!(f, "{v}"),
      Self::Uint(v) => write!(f, "{v}"),
      Self::Float(v) => write!(f, "{v}"),
      Self::Bool(v) => write!(f, "{v}"),
      Self::Null => f.write_str("null"),
      Self::Array(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => f.write_str("[...]"),
      Self::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => f.write_str("{...}"),
      Self::Array(items) => {
        f.write_str("[")?;
        items.iter().enumerate().try_for_each(|(i, x)| f.write_str(if i > 0 { ", " } else { "" }).and_then(|()| x.fmt_bounded(f, depth + 1)))?;
        f.write_str("]")
      }
      Self::Object(map) => {
        f.write_str("{")?;
        map.iter().enumerate().try_for_each(|(i, (k, v))| write!(f, "{}{k}: ", if i > 0 { ", " } else { "" }).and_then(|()| v.fmt_bounded(f, depth + 1)))?;
        f.write_str("}")
      }
    }
  }
}
impl fmt::Display for LogValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.fmt_bounded(f, 0)
  }
}
macro_rules! impl_log_value_from {
  ($v:ident: $($t:ty),+) => {
    $(
      impl From<$t> for LogValue {
        fn from(x: $t) -> Self {
          Self::$v(x.into())
        }
      }
    )+
  };
  ($v:ident as $to:ty: $($t:ty),+) => {
    $(
      impl From<$t> for LogValue {
        fn from(x: $t) -> Self {
          Self::$v(x as $to)
        }
      }
    )+
  };
}
impl_log_value_from!(String: String, &str);
impl_log_value_from!(Int: i8, i16, i32, i64);
impl_log_value_from!(Int as i64: isize);
impl_log_value_from!(Uint: u8, u16, u32, u64);
impl_log_value_from!(Uint as u64: usize);
impl_log_value_from!(Float: f32, f64);
impl_log_value_from!(Bool: bool);

impl<T: Into<LogValue>> From<Option<T>> for LogValue {
  fn from(v: Option<T>) -> Self {
    v.map_or(Self::Null, Into::into)
  }
}

impl<T: Into<LogValue>> From<Vec<T>> for LogValue {
  fn from(v: Vec<T>) -> Self {
    Self::Array(v.into_iter().map(Into::into).collect())
  }
}

impl<T: Into<LogValue>> From<BTreeMap<String, T>> for LogValue {
  fn from(m: BTreeMap<String, T>) -> Self {
    Self::Object(m.into_iter().map(|(k, v)| (k, v.into())).collect())
  }
}
pub const MAX_TLS_POOL_BINDING_ENTRIES: usize = 16;
pub const MAX_TLS_POOL_BINDING_BYTES: usize = 4096;
pub const MAX_LOG_STRING_BYTES: usize = 16 * 1024;
pub const MAX_LOG_KEY_BYTES: usize = 128;
pub const MAX_LOG_FILE_BYTES: usize = 1024;
pub const MAX_LOG_STACKTRACE_BYTES: usize = 16 * 1024;
pub const MAX_LOG_VALUE_DEPTH: usize = 16;
pub const MAX_LOG_ARRAY_LEN: usize = 64;
pub const MAX_LOG_OBJECT_ENTRIES: usize = 64;
pub const MAX_LOG_BINDINGS: usize = 64;
pub const MAX_LOG_ARGS: usize = 32;
pub const MAX_LOG_TOTAL_BYTES: usize = 64 * 1024;

const LOG_VALUE_BASE_BYTES: usize = size_of::<LogValue>();
const LOG_ENTRY_BASE_BYTES: usize = size_of::<(String, LogValue)>();
const MESSAGE_FIELDS: &[&str] = &[
  "sn", "ts", "name", "type", "level", "args", "bindings", "trace_id", "span_id", "parent_span_id", "trace_flags", "span_name", "span_names", "tracestate", "file", "line", "thread_id", "thread_name",
  "stacktrace",
];

#[inline]
fn clamp_string_in_place(s: &mut String, max_bytes: usize) {
  if s.len() > max_bytes {
    s.truncate(s.floor_char_boundary(max_bytes));
    s.shrink_to_fit();
  } else if s.capacity() > max_bytes.max(MAX_LOG_STRING_BYTES) {
    s.shrink_to_fit();
  }
}

#[cold]
fn clamp_log_value_nested(val: LogValue, depth: usize, budget: &mut usize) -> LogValue {
  if depth >= MAX_LOG_VALUE_DEPTH || *budget < LOG_VALUE_BASE_BYTES {
    *budget = budget.saturating_sub(LOG_VALUE_BASE_BYTES);
    return LogValue::Null;
  }
  *budget -= LOG_VALUE_BASE_BYTES;
  match val {
    LogValue::Array(items) => {
      let mut out = Vec::with_capacity(items.len().min(MAX_LOG_ARRAY_LEN));
      for item in items.into_iter().take(MAX_LOG_ARRAY_LEN) {
        if *budget < LOG_VALUE_BASE_BYTES {
          break;
        }
        out.push(clamp_log_value(item, depth + 1, budget));
      }
      LogValue::Array(out)
    }
    LogValue::Object(map) => {
      let mut out = BTreeMap::new();
      for (k, v) in map.into_iter().take(MAX_LOG_OBJECT_ENTRIES) {
        if *budget < LOG_ENTRY_BASE_BYTES {
          break;
        }
        if k.len() > MAX_LOG_KEY_BYTES || *budget < LOG_ENTRY_BASE_BYTES.saturating_add(k.len()) {
          continue;
        }
        *budget = budget.saturating_sub(size_of::<String>().saturating_add(k.len()));
        let clamped_v = clamp_log_value(v, depth + 1, budget);
        out.insert(k, clamped_v);
      }
      LogValue::Object(out)
    }
    other => other,
  }
}

#[inline]
fn clamp_log_value(val: LogValue, depth: usize, budget: &mut usize) -> LogValue {
  match val {
    LogValue::String(mut s) => {
      let max_len = MAX_LOG_STRING_BYTES.min(budget.saturating_sub(LOG_VALUE_BASE_BYTES));
      clamp_string_in_place(&mut s, max_len);
      *budget = budget.saturating_sub(LOG_VALUE_BASE_BYTES.saturating_add(s.len()));
      LogValue::String(s)
    }
    LogValue::Array(_) | LogValue::Object(_) => clamp_log_value_nested(val, depth, budget),
    other => {
      *budget = budget.saturating_sub(LOG_VALUE_BASE_BYTES);
      other
    }
  }
}

pub(crate) fn clamp_entries_into_sorted<K: Into<String>>(
  dst: &mut Vec<(String, LogValue)>, extra: impl IntoIterator<Item = (K, LogValue)>, max_entries: usize, budget: &mut usize, mut approx_bytes: Option<&mut usize>,
) -> bool {
  let mut changed = false;
  for (k, v) in extra {
    let key = k.into();
    if key.len() > MAX_LOG_KEY_BYTES {
      continue;
    }
    let pos = if dst.last().is_none_or(|(ek, _)| ek.as_str() < key.as_str()) { Err(dst.len()) } else { dst.binary_search_by(|(ek, _)| ek.as_str().cmp(key.as_str())) };
    match pos {
      Ok(idx) => {
        let old_val_bytes = approx_log_value_bytes(&dst[idx].1, 0);
        *budget = budget.saturating_add(old_val_bytes).min(MAX_LOG_TOTAL_BYTES);
        let new_val = clamp_log_value(v, 0, budget);
        if let Some(ab) = approx_bytes.as_deref_mut() {
          *ab = ab.saturating_sub(old_val_bytes).saturating_add(approx_log_value_bytes(&new_val, 0));
        }
        dst[idx].1 = new_val;
        changed = true;
      }
      Err(idx) if dst.len() < max_entries && *budget >= LOG_ENTRY_BASE_BYTES.saturating_add(key.len()) => {
        *budget = budget.saturating_sub(size_of::<String>().saturating_add(key.len()));
        let entry = (key, clamp_log_value(v, 0, budget));
        if let Some(ab) = approx_bytes.as_deref_mut() {
          *ab = ab.saturating_add(approx_entry_bytes(&entry));
        }
        if idx == dst.len() {
          dst.push(entry);
        } else {
          dst.insert(idx, entry);
        }
        changed = true;
      }
      Err(_) => {}
    }
  }
  changed
}

#[inline]
pub(crate) fn clamp_args(mut args: Vec<LogValue>) -> Vec<LogValue> {
  if args.is_empty() {
    return args;
  }
  if args.len() > MAX_LOG_ARGS {
    args.truncate(MAX_LOG_ARGS);
    args.shrink_to_fit();
  } else if args.capacity() > MAX_LOG_ARGS {
    args.shrink_to_fit();
  }
  let (mut budget, mut keep) = (MAX_LOG_TOTAL_BYTES, 0usize);
  for slot in &mut args {
    if budget < LOG_VALUE_BASE_BYTES {
      break;
    }
    let val = std::mem::replace(slot, LogValue::Null);
    *slot = clamp_log_value(val, 0, &mut budget);
    keep += 1;
  }
  if keep < args.len() {
    args.truncate(keep);
  }
  args
}

fn approx_log_value_bytes(v: &LogValue, depth: usize) -> usize {
  const BASE: usize = size_of::<LogValue>();
  match v {
    _ if depth >= DEFAULT_MAX_POSTCARD_DEPTH => BASE,
    LogValue::String(s) => BASE.saturating_add(s.capacity()),
    LogValue::Array(items) => items.iter().fold(BASE.saturating_add(items.capacity().saturating_mul(BASE)), |a, x| a.saturating_add(approx_log_value_bytes(x, depth + 1))),
    LogValue::Object(map) => map.iter().fold(BASE, |a, (k, x)| a.saturating_add(size_of::<String>()).saturating_add(k.capacity()).saturating_add(approx_log_value_bytes(x, depth + 1))),
    _ => BASE,
  }
}
#[inline]
fn approx_entry_bytes(entry: &(String, LogValue)) -> usize {
  LOG_ENTRY_BASE_BYTES.saturating_add(entry.0.capacity()).saturating_add(approx_log_value_bytes(&entry.1, 0))
}
pub(crate) fn approx_entries_bytes(entries: &[(String, LogValue)]) -> usize {
  entries.iter().fold(0usize, |acc, entry| acc.saturating_add(approx_entry_bytes(entry)))
}
#[derive(Debug)]
pub(crate) struct FlatBindings {
  entries: Vec<(String, LogValue)>,
  approx_bytes: usize,
  map: OnceLock<BTreeMap<String, LogValue>>,
}
impl PartialEq for FlatBindings {
  fn eq(&self, other: &Self) -> bool {
    self.entries == other.entries && self.approx_bytes == other.approx_bytes
  }
}
impl FlatBindings {
  pub(crate) fn new(entries: Vec<(String, LogValue)>) -> Self {
    let approx_bytes = approx_entries_bytes(&entries);
    Self { entries, approx_bytes, map: OnceLock::new() }
  }
  #[inline]
  pub(crate) const fn approx_bytes(&self) -> usize {
    self.approx_bytes
  }
  #[inline]
  pub(crate) fn entries(&self) -> &[(String, LogValue)] {
    &self.entries
  }
  pub(crate) fn as_map(&self) -> &BTreeMap<String, LogValue> {
    self.map.get_or_init(|| self.entries.iter().cloned().collect())
  }
}
pub(crate) fn assign_arc<T: ?Sized>(slot: &mut Option<Arc<T>>, next: Option<&Arc<T>>) {
  match next {
    Some(f) if !matches!(slot, Some(cur) if Arc::ptr_eq(cur, f)) => *slot = Some(Arc::clone(f)),
    None if slot.is_some() => *slot = None,
    _ => {}
  }
}
#[derive(Debug, Clone, Default)]
pub struct Bindings {
  span: Option<SpanFieldsArc>,
  parent: Option<Arc<FlatBindings>>,
  overlay: Vec<(String, LogValue)>,
}
impl Bindings {
  fn from_flat(flat: Vec<(String, LogValue)>) -> Self {
    if flat.is_empty() { Self::default() } else { Self { span: None, parent: Some(Arc::new(FlatBindings::new(flat))), overlay: Vec::new() } }
  }
  #[allow(clippy::needless_pass_by_value)]
  pub fn from_parent(parent: Arc<BTreeMap<String, LogValue>>) -> Self {
    Self::from_flat(parent.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
  }
  pub(crate) fn set_or_clear_flat_parents(&mut self, span: Option<&SpanFieldsArc>, parent: Option<&Arc<FlatBindings>>) {
    assign_arc(&mut self.span, span);
    assign_arc(&mut self.parent, parent.filter(|p| !p.entries.is_empty()));
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn clear_keep_capacity(&mut self) {
    self.span.take_if(|f| f.exceeds_pool_limits());
    self.parent.take_if(|f| f.entries.len() > MAX_TLS_POOL_BINDING_ENTRIES || f.approx_bytes > MAX_TLS_POOL_BINDING_BYTES);
    if self.overlay.capacity() > MAX_TLS_POOL_BINDING_ENTRIES { self.overlay = Vec::new() } else { self.overlay.clear() }
  }
  pub(crate) fn fill_flat_overlay<K: Into<String>>(&mut self, span: Option<&SpanFieldsArc>, parent: Option<&Arc<FlatBindings>>, extra: impl IntoIterator<Item = (K, LogValue)>) {
    self.overlay.clear();
    let mut budget = MAX_LOG_TOTAL_BYTES;
    clamp_entries_into_sorted(&mut self.overlay, extra, MAX_LOG_BINDINGS, &mut budget, None);
    self.set_or_clear_flat_parents(span, parent);
  }
  fn approx_bytes(&self) -> usize {
    self.span.as_deref().map_or(0, SpanFieldNode::approx_bytes).saturating_add(self.parent.as_deref().map_or(0, FlatBindings::approx_bytes)).saturating_add(approx_entries_bytes(&self.overlay))
  }
  #[inline]
  fn single_slice(&self) -> Option<&[(String, LogValue)]> {
    match (self.span.as_deref(), self.parent.as_deref(), self.overlay.is_empty()) {
      (None, None, _) => Some(&self.overlay),
      (Some(s), None, true) => s.single_entries(),
      (None, Some(p), true) => Some(&p.entries),
      _ => None,
    }
  }
  pub(crate) fn try_for_each_entry<E>(&self, mut f: impl FnMut(&str, &LogValue) -> Result<(), E>) -> Result<(), E> {
    if let Some(entries) = self.single_slice() { entries.iter().try_for_each(|(k, v)| f(k, v)) } else { self.iter().try_for_each(|(k, v)| f(k, v)) }
  }
  fn prepare_validated<E>(&self, mut check: impl FnMut(&LogValue) -> Result<(), E>) -> Result<PreparedBindings<'_>, E> {
    if let Some(entries) = self.single_slice() {
      for (_, v) in entries {
        check(v)?;
      }
      return Ok(PreparedBindings::Single(entries));
    }
    let cap = self.overlay.len().saturating_add(self.parent.as_deref().map_or(0, |p| p.entries.len())).saturating_add(if self.span.is_some() { 16 } else { 0 }).min(MAX_LOG_BINDINGS);
    let mut merged = Vec::with_capacity(cap);
    for (k, v) in self {
      check(v)?;
      merged.push((k, v));
    }
    Ok(PreparedBindings::Merged(merged))
  }
  pub fn insert(&mut self, key: impl Into<String>, value: LogValue) {
    let mut budget = MAX_LOG_TOTAL_BYTES.saturating_sub(approx_entries_bytes(&self.overlay));
    clamp_entries_into_sorted(&mut self.overlay, [(key, value)], MAX_LOG_BINDINGS, &mut budget, None);
  }
  pub fn get(&self, key: &str) -> Option<&LogValue> {
    [Some(self.overlay.as_slice()), self.parent.as_deref().map(|p| p.entries.as_slice())]
      .into_iter()
      .flatten()
      .find_map(|s| s.binary_search_by(|(k, _)| k.as_str().cmp(key)).ok().map(|i| &s[i].1))
      .or_else(|| self.span.as_deref().and_then(|s| s.get(key)))
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.span.is_none() && self.parent.is_none() && self.overlay.is_empty()
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.single_slice().map_or_else(|| self.iter().count(), <[_]>::len)
  }
  #[inline]
  pub fn iter(&self) -> BindingsIter<'_> {
    let (mut layers, mut count) = ([&[][..]; MAX_ITER_LAYERS], 0usize);
    if let Some(s) = self.span.as_deref() {
      count = if let Some(e) = s.single_entries() { (!e.is_empty()).then(|| layers[0] = e).map_or(0, |()| 1) } else { s.collect_layers(&mut layers[..MAX_SPAN_CHAIN_DEPTH]) };
    }
    count +=
      [self.parent.as_deref().map(|p| p.entries.as_slice()), Some(self.overlay.as_slice())].into_iter().flatten().filter(|s| !s.is_empty()).zip(&mut layers[count..]).map(|(s, dst)| *dst = s).count();
    BindingsIter::from_layers(layers, count as u8)
  }
}
const MAX_ITER_LAYERS: usize = MAX_SPAN_CHAIN_DEPTH + 2;
pub struct MergedLayersIter<'a, const N: usize> {
  layers: [&'a [(String, LogValue)]; N],
  active: u32,
}
impl<'a, const N: usize> MergedLayersIter<'a, N> {
  #[inline]
  pub(crate) const fn from_layers(layers: [&'a [(String, LogValue)]; N], count: u8) -> Self {
    const { assert!(N <= u32::BITS as usize) };
    let active = match 1u32.checked_shl(count as u32) {
      Some(bit) => bit - 1,
      None => u32::MAX,
    };
    Self { layers, active }
  }
}
impl<'a, const N: usize> Iterator for MergedLayersIter<'a, N> {
  type Item = (&'a str, &'a LogValue);
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let mut rem = self.active;
    if rem == 0 {
      return None;
    }
    let mut best: Option<(&'a str, &'a LogValue)> = None;
    let mut mask = 0u32;
    while rem != 0 {
      let i = rem.trailing_zeros() as usize;
      rem &= rem - 1;
      let Some((k, v)) = self.layers[i].first() else {
        self.active &= !(1u32 << i);
        continue;
      };
      let k = k.as_str();
      match best {
        None => {
          best = Some((k, v));
          mask = 1u32 << i;
        }
        Some((cur, _)) => match k.cmp(cur) {
          std::cmp::Ordering::Less => {
            best = Some((k, v));
            mask = 1u32 << i;
          }
          std::cmp::Ordering::Equal => {
            best = Some((cur, v));
            mask |= 1u32 << i;
          }
          std::cmp::Ordering::Greater => {}
        },
      }
    }
    let (key, val) = best?;
    while mask != 0 {
      let i = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      if let Some((_, rest)) = self.layers[i].split_first() {
        self.layers[i] = rest;
        if rest.is_empty() {
          self.active &= !(1u32 << i);
        }
      }
    }
    Some((key, val))
  }
}
pub type BindingsIter<'a> = MergedLayersIter<'a, MAX_ITER_LAYERS>;
impl<'a> IntoIterator for &'a Bindings {
  type Item = (&'a str, &'a LogValue);
  type IntoIter = BindingsIter<'a>;

  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}

impl PartialEq for Bindings {
  fn eq(&self, other: &Self) -> bool {
    (self.is_empty() && other.is_empty())
      || (self.len() == other.len()
        && match (self.single_slice(), other.single_slice()) {
          (Some(a), Some(b)) => std::ptr::eq(a, b) || a == b,
          _ => self.iter().eq(other.iter()),
        })
  }
}

impl From<BTreeMap<String, LogValue>> for Bindings {
  fn from(map: BTreeMap<String, LogValue>) -> Self {
    Self::from_flat(map.into_iter().collect())
  }
}

impl From<Arc<BTreeMap<String, LogValue>>> for Bindings {
  fn from(parent: Arc<BTreeMap<String, LogValue>>) -> Self {
    Self::from_parent(parent)
  }
}

impl<K: Into<String>> FromIterator<(K, LogValue)> for Bindings {
  fn from_iter<T: IntoIterator<Item = (K, LogValue)>>(iter: T) -> Self {
    Self::from(iter.into_iter().map(|(k, v)| (k.into(), v)).collect::<BTreeMap<_, _>>())
  }
}

enum PreparedBindings<'a> {
  Single(&'a [(String, LogValue)]),
  Merged(Vec<(&'a str, &'a LogValue)>),
}
impl Serialize for PreparedBindings<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    match self {
      Self::Single(entries) => serializer.collect_map(entries.iter().map(|(k, v)| (k.as_str(), v))),
      Self::Merged(entries) => serializer.collect_map(entries.iter().copied()),
    }
  }
}

impl Serialize for Bindings {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let prepared = match self.single_slice() {
      Some(entries) => PreparedBindings::Single(entries),
      None => PreparedBindings::Merged(self.iter().collect()),
    };
    prepared.serialize(serializer)
  }
}
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
  pub sn: u64,
  pub ts: u64,
  pub name: Arc<str>,
  pub kind: LoggerType,
  pub level: u8,
  pub args: Vec<LogValue>,
  pub bindings: Bindings,
  pub trace_id: Option<[u8; 16]>,
  pub span_id: Option<[u8; 8]>,
  pub parent_span_id: Option<[u8; 8]>,
  pub trace_flags: u8,
  pub span_name: Option<Arc<str>>,
  pub span_names: Option<Arc<[Arc<str>]>>,
  pub tracestate: Option<Arc<TraceState>>,
  pub file: Option<Cow<'static, str>>,
  pub line: Option<u32>,
  pub thread_id: Option<u64>,
  pub thread_name: Option<Arc<str>>,
  pub stacktrace: Option<Arc<str>>,
}
#[derive(Serialize)]
struct MessageWire<'a, B> {
  sn: u64,
  ts: u64,
  name: &'a Arc<str>,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  args: &'a [LogValue],
  bindings: B,
  trace_id: Option<[u8; 16]>,
  span_id: Option<[u8; 8]>,
  parent_span_id: Option<[u8; 8]>,
  trace_flags: u8,
  span_name: &'a Option<Arc<str>>,
  span_names: &'a Option<Arc<[Arc<str>]>>,
  tracestate: &'a Option<Arc<TraceState>>,
  file: Option<&'a str>,
  line: Option<u32>,
  thread_id: Option<u64>,
  thread_name: Option<&'a str>,
  stacktrace: Option<&'a str>,
}
impl Serialize for Message {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    self.wire_with_bindings(&self.bindings).serialize(serializer)
  }
}
impl Message {
  #[inline]
  fn wire_with_bindings<B: Serialize>(&self, bindings: B) -> MessageWire<'_, B> {
    MessageWire {
      sn: self.sn,
      ts: self.ts,
      name: &self.name,
      kind: self.kind,
      level: self.level,
      args: self.args.as_slice(),
      bindings,
      trace_id: self.trace_id,
      span_id: self.span_id,
      parent_span_id: self.parent_span_id,
      trace_flags: self.trace_flags,
      span_name: &self.span_name,
      span_names: &self.span_names,
      tracestate: &self.tracestate,
      file: self.file.as_deref(),
      line: self.line,
      thread_id: self.thread_id,
      thread_name: self.thread_name.as_deref(),
      stacktrace: self.stacktrace.as_deref(),
    }
  }
  pub(crate) fn prepare_postcard_wire<E>(&self, mut check: impl FnMut(&LogValue) -> Result<(), E>) -> Result<impl Serialize + '_, E> {
    self.args.iter().try_for_each(&mut check)?;
    Ok(self.wire_with_bindings(self.bindings.prepare_validated(check)?))
  }
  #[inline]
  pub fn span_names(&self) -> &[Arc<str>] {
    self.span_names.as_deref().filter(|ns| !ns.is_empty()).unwrap_or(self.span_name.as_slice())
  }
  #[inline]
  pub const fn thread_id(&self) -> Option<u64> {
    self.thread_id
  }
  #[inline]
  pub fn thread_name(&self) -> Option<&str> {
    self.thread_name.as_deref()
  }
  pub fn with_thread_id(mut self, thread_id: Option<u64>) -> Self {
    self.thread_id = thread_id;
    self
  }
  pub fn with_thread_name(mut self, thread_name: Option<impl Into<Arc<str>>>) -> Self {
    self.thread_name = thread_name.map(Into::into);
    self
  }
  #[inline]
  pub fn stacktrace(&self) -> Option<&str> {
    self.stacktrace.as_deref()
  }
  pub fn with_stacktrace(mut self, stacktrace: Option<impl Into<Arc<str>>>) -> Self {
    self.stacktrace = stacktrace.map(Into::into);
    self
  }
  #[inline]
  pub(crate) fn valid_span_context(&self) -> Option<SpanContext> {
    let ctx = SpanContext::new(self.trace_id?, self.span_id?, self.trace_flags).with_parent_span_id(self.parent_span_id);
    ctx.is_valid().then_some(ctx)
  }
  pub(crate) fn approx_bytes(&self) -> usize {
    let args_bytes = self.args.iter().fold(self.args.capacity().saturating_sub(self.args.len()).saturating_mul(LOG_VALUE_BASE_BYTES), |a, v| a.saturating_add(approx_log_value_bytes(v, 0)));
    let span_names_bytes = self.span_names.as_deref().map_or(0, |ns| ns.len().saturating_mul(size_of::<Arc<str>>()).saturating_add(ns.iter().map(|s| s.len()).sum::<usize>()));
    let file_bytes = match &self.file {
      Some(Cow::Owned(s)) => s.capacity(),
      _ => 0,
    };
    size_of::<Self>()
      .saturating_add(self.name.len())
      .saturating_add(self.span_name.as_deref().map_or(0, str::len))
      .saturating_add(self.tracestate.as_deref().map_or(0, TraceState::approx_bytes))
      .saturating_add(file_bytes)
      .saturating_add(self.thread_name.as_deref().map_or(0, str::len))
      .saturating_add(self.stacktrace.as_deref().map_or(0, str::len))
      .saturating_add(span_names_bytes)
      .saturating_add(args_bytes)
      .saturating_add(self.bindings.approx_bytes())
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    let wire = self.prepare_postcard_wire(crate::format::check_val_depth).map_err(|_| postcard::Error::SerdeSerCustom)?;
    let mut out = Vec::with_capacity(128);
    cordis_integrity::codec::encode_postcard_into_bounded(&wire, &mut out, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES).map(|()| out).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
      PostcardDecodeError::Postcard(err) => err,
      _ => postcard::Error::SerdeSerCustom,
    })
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_bounded(bytes)
  }
  pub fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth)
  }
}
