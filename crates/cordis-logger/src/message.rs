use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::level::LoggerType;
use crate::trace::{MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_NAME_BYTES, SpanContext, SpanFieldsArc};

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
pub const MAX_LOG_VALUE_DEPTH: usize = 16;
pub const MAX_LOG_ARRAY_LEN: usize = 64;
pub const MAX_LOG_OBJECT_ENTRIES: usize = 64;
pub const MAX_LOG_BINDINGS: usize = 64;
pub const MAX_LOG_ARGS: usize = 32;
pub const MAX_LOG_TOTAL_BYTES: usize = 64 * 1024;

const LOG_VALUE_BASE_BYTES: usize = size_of::<LogValue>();
const LOG_ENTRY_BASE_BYTES: usize = size_of::<(String, LogValue)>();
const MESSAGE_FIELDS: &[&str] = &["sn", "ts", "name", "type", "level", "args", "bindings", "trace_id", "span_id", "trace_flags", "span_name", "span_names"];

thread_local! {
  static DECODE_STATE: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) };
}
struct BudgetGuard(bool);
impl BudgetGuard {
  #[inline]
  fn enter() -> Self {
    let owned = DECODE_STATE.get().is_none();
    if owned {
      DECODE_STATE.set(Some((MAX_LOG_TOTAL_BYTES, 0)));
    }
    Self(owned)
  }
}
impl Drop for BudgetGuard {
  fn drop(&mut self) {
    if self.0 {
      DECODE_STATE.set(None);
    }
  }
}
struct DepthGuard(usize);
impl DepthGuard {
  #[inline]
  fn enter<E: de::Error>(msg: &str) -> Result<Self, E> {
    let (rem, depth) = DECODE_STATE.get().unwrap_or((MAX_LOG_TOTAL_BYTES, 0));
    if depth >= MAX_LOG_VALUE_DEPTH {
      return Err(E::custom(msg));
    }
    DECODE_STATE.set(Some((rem, depth + 1)));
    Ok(Self(depth))
  }
}
impl Drop for DepthGuard {
  fn drop(&mut self) {
    if let Some((rem, _)) = DECODE_STATE.get() {
      DECODE_STATE.set(Some((rem, self.0)));
    }
  }
}
#[inline]
fn charge_budget<E: de::Error>(bytes: usize) -> Result<(), E> {
  let (rem, depth) = DECODE_STATE.get().unwrap_or((MAX_LOG_TOTAL_BYTES, 0));
  let next = rem.checked_sub(bytes).ok_or_else(|| E::custom("log payload exceeds maximum total byte budget"))?;
  DECODE_STATE.set(Some((next, depth)));
  Ok(())
}
#[inline]
fn cap_budget_hint(hint: Option<usize>, max_len: usize, elem_bytes: usize) -> usize {
  let rem = DECODE_STATE.get().map_or(MAX_LOG_TOTAL_BYTES, |(r, _)| r);
  hint.unwrap_or(0).min(max_len).min(rem.checked_div(elem_bytes).unwrap_or(max_len))
}
struct RejectExcess;
impl<'de> Deserialize<'de> for RejectExcess {
  fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
    Err(de::Error::custom("log collection exceeds maximum length"))
  }
}
struct BoundedStr<T, const MAX: usize, const BASE: usize>(T);
impl<'de, T: From<String> + for<'s> From<&'s str>, const MAX: usize, const BASE: usize> Deserialize<'de> for BoundedStr<T, MAX, BASE> {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V<T, const MAX: usize, const BASE: usize>(std::marker::PhantomData<T>);
    impl<T: From<String> + for<'s> From<&'s str>, const MAX: usize, const BASE: usize> Visitor<'_> for V<T, MAX, BASE> {
      type Value = BoundedStr<T, MAX, BASE>;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded string")
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.len() > MAX {
          return Err(E::custom("log string exceeds maximum byte length"));
        }
        charge_budget(BASE.saturating_add(v.len()))?;
        Ok(BoundedStr(T::from(v)))
      }
      fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        if v.len() > MAX {
          return Err(E::custom("log string exceeds maximum byte length"));
        }
        charge_budget(BASE.saturating_add(v.len()))?;
        Ok(BoundedStr(T::from(v)))
      }
    }
    d.deserialize_str(V(std::marker::PhantomData))
  }
}
type BoundedKey = BoundedStr<String, MAX_LOG_KEY_BYTES, { size_of::<String>() }>;
type BoundedSpanItem = BoundedStr<Arc<str>, MAX_SPAN_NAME_BYTES, { size_of::<Arc<str>>() }>;
struct BoundedVec<T, const MAX: usize, const ITEM_BASE: usize>(Vec<T>);
impl<'de, T: Deserialize<'de>, const MAX: usize, const ITEM_BASE: usize> Deserialize<'de> for BoundedVec<T, MAX, ITEM_BASE> {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V<T, const MAX: usize, const ITEM_BASE: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const MAX: usize, const ITEM_BASE: usize> Visitor<'de> for V<T, MAX, ITEM_BASE> {
      type Value = BoundedVec<T, MAX, ITEM_BASE>;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded sequence")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(cap_budget_hint(seq.size_hint(), MAX, ITEM_BASE));
        while items.len() < MAX {
          let Some(item) = seq.next_element()? else { return Ok(BoundedVec(items)) };
          items.push(item);
        }
        let _ = seq.next_element::<RejectExcess>()?;
        Ok(BoundedVec(items))
      }
    }
    d.deserialize_seq(V(std::marker::PhantomData))
  }
}
struct BoundedLogArray(Vec<LogValue>);
impl<'de> Deserialize<'de> for BoundedLogArray {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _depth = DepthGuard::enter("log value exceeds maximum nesting depth")?;
    BoundedVec::<LogValue, MAX_LOG_ARRAY_LEN, LOG_VALUE_BASE_BYTES>::deserialize(d).map(|v| Self(v.0))
  }
}
struct BoundedLogObject(BTreeMap<String, LogValue>);
impl<'de> Deserialize<'de> for BoundedLogObject {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _depth = DepthGuard::enter("log value exceeds maximum nesting depth")?;
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = BoundedLogObject;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded map of log object entries")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        for _ in 0..MAX_LOG_OBJECT_ENTRIES {
          let Some((k, v)) = map.next_entry::<BoundedKey, LogValue>()? else { return Ok(BoundedLogObject(out)) };
          out.insert(k.0, v);
        }
        let _ = map.next_key::<RejectExcess>()?;
        Ok(BoundedLogObject(out))
      }
    }
    d.deserialize_map(V)
  }
}
#[derive(Deserialize)]
#[serde(rename = "LogValue")]
enum LogValueWire {
  String(BoundedStr<String, MAX_LOG_STRING_BYTES, 0>),
  Int(i64),
  Uint(u64),
  Float(f64),
  Bool(bool),
  Null,
  Array(BoundedLogArray),
  Object(BoundedLogObject),
}
impl<'de> Deserialize<'de> for LogValue {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let _guard = BudgetGuard::enter();
    charge_budget(LOG_VALUE_BASE_BYTES)?;
    Ok(match LogValueWire::deserialize(deserializer)? {
      LogValueWire::String(s) => Self::String(s.0),
      LogValueWire::Int(v) => Self::Int(v),
      LogValueWire::Uint(v) => Self::Uint(v),
      LogValueWire::Float(v) => Self::Float(v),
      LogValueWire::Bool(v) => Self::Bool(v),
      LogValueWire::Null => Self::Null,
      LogValueWire::Array(a) => Self::Array(a.0),
      LogValueWire::Object(o) => Self::Object(o.0),
    })
  }
}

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

pub(crate) fn clamp_entries_into<K: Into<String>>(dst: &mut Vec<(String, LogValue)>, extra: impl IntoIterator<Item = (K, LogValue)>, max_entries: usize, budget: &mut usize) {
  for (k, v) in extra {
    let key = k.into();
    if key.len() > MAX_LOG_KEY_BYTES {
      continue;
    }
    if let Some(ex) = dst.iter_mut().find(|(ek, _)| *ek == key) {
      *budget = budget.saturating_add(approx_log_value_bytes(&ex.1, 0)).min(MAX_LOG_TOTAL_BYTES);
      ex.1 = clamp_log_value(v, 0, budget);
    } else if dst.len() < max_entries && *budget >= LOG_ENTRY_BASE_BYTES.saturating_add(key.len()) {
      *budget = budget.saturating_sub(size_of::<String>().saturating_add(key.len()));
      dst.push((key, clamp_log_value(v, 0, budget)));
    }
  }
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
pub(crate) fn approx_entries_bytes(entries: &[(String, LogValue)]) -> usize {
  entries.iter().fold(0usize, |acc, (k, v)| acc.saturating_add(size_of::<(String, LogValue)>()).saturating_add(k.capacity()).saturating_add(approx_log_value_bytes(v, 0)))
}
#[derive(Debug, PartialEq)]
pub(crate) struct FlatBindings {
  entries: Vec<(String, LogValue)>,
  approx_bytes: usize,
}
impl FlatBindings {
  pub(crate) fn new(entries: Vec<(String, LogValue)>) -> Self {
    let approx_bytes = approx_entries_bytes(&entries);
    Self { entries, approx_bytes }
  }
  #[inline]
  pub(crate) const fn approx_bytes(&self) -> usize {
    self.approx_bytes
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
  pub(crate) span_names: Option<Arc<[Arc<str>]>>,
}
impl Bindings {
  fn from_flat(flat: Vec<(String, LogValue)>) -> Self {
    if flat.is_empty() { Self::default() } else { Self { span: None, parent: Some(Arc::new(FlatBindings::new(flat))), overlay: Vec::new(), span_names: None } }
  }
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
    if self.overlay.capacity() > MAX_TLS_POOL_BINDING_ENTRIES {
      self.overlay = Vec::new()
    } else {
      self.overlay.clear()
    }
    self.span_names = None;
  }
  pub(crate) fn fill_flat_overlay<K: Into<String>>(&mut self, span: Option<&SpanFieldsArc>, parent: Option<&Arc<FlatBindings>>, extra: impl IntoIterator<Item = (K, LogValue)>) {
    self.overlay.clear();
    let mut budget = MAX_LOG_TOTAL_BYTES;
    clamp_entries_into(&mut self.overlay, extra, MAX_LOG_BINDINGS, &mut budget);
    if self.overlay.len() >= 2 {
      self.overlay.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }
    self.set_or_clear_flat_parents(span, parent);
  }
  pub(crate) fn approx_bytes(&self) -> usize {
    self.span.as_deref().map_or(0, |s| s.approx_bytes()).saturating_add(self.parent.as_deref().map_or(0, |p| p.approx_bytes())).saturating_add(approx_entries_bytes(&self.overlay))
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
    self.single_slice().map_or_else(|| self.iter().count(), |s| s.len())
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
  count: u8,
}
impl<'a, const N: usize> MergedLayersIter<'a, N> {
  #[inline]
  pub(crate) const fn from_layers(layers: [&'a [(String, LogValue)]; N], count: u8) -> Self {
    Self { layers, count }
  }
}
impl<'a, const N: usize> Iterator for MergedLayersIter<'a, N> {
  type Item = (&'a str, &'a LogValue);
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let layers = &mut self.layers[..self.count as usize];
    let key = layers.iter().filter_map(|l| l.first().map(|e| e.0.as_str())).min()?;
    let mut val = None;
    for layer in layers.iter_mut() {
      if let Some((first, rest)) = layer.split_first()
        && first.0.as_str() == key
      {
        (*layer, val) = (rest, Some(&first.1));
      }
    }
    val.map(|v| (key, v))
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

impl<'de> Deserialize<'de> for Bindings {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _guard = BudgetGuard::enter();
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = Bindings;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded bindings map")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::with_capacity(cap_budget_hint(map.size_hint(), MAX_LOG_BINDINGS, LOG_ENTRY_BASE_BYTES));
        while entries.len() < MAX_LOG_BINDINGS {
          let Some((k, v)) = map.next_entry::<BoundedKey, LogValue>()? else { break };
          entries.push((k.0, v));
        }
        if entries.len() >= MAX_LOG_BINDINGS {
          let _ = map.next_key::<RejectExcess>()?;
        }
        if entries.len() >= 2 {
          entries.sort_by(|a, b| a.0.cmp(&b.0));
          let mut w = 0usize;
          for r in 0..entries.len() {
            if w > 0 && entries[w - 1].0 == entries[r].0 {
              entries[w - 1].1 = std::mem::replace(&mut entries[r].1, LogValue::Null);
            } else {
              if w != r {
                entries.swap(w, r);
              }
              w += 1;
            }
          }
          entries.truncate(w);
        }
        Ok(Bindings::from_flat(entries))
      }
    }
    d.deserialize_map(V)
  }
}

impl Serialize for Bindings {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    let mut map = serializer.serialize_map(Some(self.len()))?;
    self.try_for_each_entry(|k, v| map.serialize_entry(k, v))?;
    map.end()
  }
}
#[derive(Debug, Clone)]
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
  pub trace_flags: u8,
  pub span_name: Option<Arc<str>>,
}
impl PartialEq for Message {
  fn eq(&self, other: &Self) -> bool {
    self.sn == other.sn
      && self.ts == other.ts
      && self.name == other.name
      && self.kind == other.kind
      && self.level == other.level
      && self.args == other.args
      && self.bindings == other.bindings
      && self.trace_id == other.trace_id
      && self.span_id == other.span_id
      && self.trace_flags == other.trace_flags
      && self.span_name == other.span_name
      && self.bindings.span_names == other.bindings.span_names
  }
}
#[derive(Serialize)]
struct MessageWire<N, A, B, SN, SNS> {
  sn: u64,
  ts: u64,
  name: N,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  args: A,
  bindings: B,
  trace_id: Option<[u8; 16]>,
  span_id: Option<[u8; 8]>,
  trace_flags: u8,
  span_name: SN,
  span_names: SNS,
}
impl Serialize for Message {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    MessageWire {
      sn: self.sn,
      ts: self.ts,
      name: &self.name,
      kind: self.kind,
      level: self.level,
      args: self.args.as_slice(),
      bindings: &self.bindings,
      trace_id: self.trace_id,
      span_id: self.span_id,
      trace_flags: self.trace_flags,
      span_name: &self.span_name,
      span_names: &self.bindings.span_names,
    }
    .serialize(serializer)
  }
}
type BoundedName = BoundedStr<Arc<str>, MAX_SPAN_NAME_BYTES, 0>;
type BoundedArgs = BoundedVec<LogValue, MAX_LOG_ARGS, LOG_VALUE_BASE_BYTES>;
type BoundedSpanNames = BoundedVec<BoundedSpanItem, MAX_SPAN_CHAIN_DEPTH, { size_of::<Arc<str>>() }>;

#[derive(Deserialize)]
#[serde(rename = "MessageWire")]
struct MessageWireDe {
  sn: u64,
  ts: u64,
  name: BoundedName,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  args: BoundedArgs,
  #[serde(default)]
  bindings: Bindings,
  #[serde(default)]
  trace_id: Option<[u8; 16]>,
  #[serde(default)]
  span_id: Option<[u8; 8]>,
  #[serde(default)]
  trace_flags: u8,
  #[serde(default)]
  span_name: Option<BoundedName>,
  #[serde(default)]
  span_names: Option<BoundedSpanNames>,
}
impl From<MessageWireDe> for Message {
  fn from(mut w: MessageWireDe) -> Self {
    w.bindings.span_names = w.span_names.map(|v| v.0.into_iter().map(|s| s.0).collect::<Vec<_>>().into());
    Self {
      sn: w.sn,
      ts: w.ts,
      name: w.name.0,
      kind: w.kind,
      level: w.level,
      args: w.args.0,
      bindings: w.bindings,
      trace_id: w.trace_id,
      span_id: w.span_id,
      trace_flags: w.trace_flags,
      span_name: w.span_name.map(|s| s.0),
    }
  }
}
struct BoundedIgnored;
macro_rules! ignore_scalars { ($($m:ident($($t:ty)?));* $(;)?) => { $(fn $m<E: de::Error>(self $(, _: $t)?) -> Result<Self::Value, E> { charge_budget(LOG_VALUE_BASE_BYTES).map(|()| BoundedIgnored) })* }; }
impl<'de> Deserialize<'de> for BoundedIgnored {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = BoundedIgnored;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded ignored value")
      }
      ignore_scalars!(visit_bool(bool); visit_i64(i64); visit_i128(i128); visit_u64(u64); visit_u128(u128); visit_f64(f64); visit_none(); visit_unit());
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        charge_budget(LOG_VALUE_BASE_BYTES.saturating_add(v.len())).map(|()| BoundedIgnored)
      }
      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        charge_budget(LOG_VALUE_BASE_BYTES.saturating_add(v.len())).map(|()| BoundedIgnored)
      }
      fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        BoundedIgnored::deserialize(d)
      }
      fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        BoundedIgnored::deserialize(d)
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        charge_budget(LOG_VALUE_BASE_BYTES)?;
        while seq.next_element::<BoundedIgnored>()?.is_some() {}
        Ok(BoundedIgnored)
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        charge_budget(LOG_VALUE_BASE_BYTES)?;
        while map.next_entry::<BoundedIgnored, BoundedIgnored>()?.is_some() {}
        Ok(BoundedIgnored)
      }
    }
    d.deserialize_any(V)
  }
}
struct FieldKey(Option<&'static str>);
impl<'de> Deserialize<'de> for FieldKey {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V;
    impl Visitor<'_> for V {
      type Value = FieldKey;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Message field identifier")
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if let Some(&known) = MESSAGE_FIELDS.iter().find(|&&f| f == v) {
          return Ok(FieldKey(Some(known)));
        }
        charge_budget(size_of::<String>().saturating_add(v.len())).map(|()| FieldKey(None))
      }
      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        std::str::from_utf8(v).map_or_else(|_| charge_budget(size_of::<String>().saturating_add(v.len())).map(|()| FieldKey(None)), |s| self.visit_str(s))
      }
      fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        charge_budget(LOG_VALUE_BASE_BYTES).map(|()| FieldKey(None))
      }
    }
    d.deserialize_identifier(V)
  }
}
impl<'de> Deserialize<'de> for Message {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let _guard = BudgetGuard::enter();
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = Message;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct MessageWire")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        MessageWireDe::deserialize(de::value::SeqAccessDeserializer::new(seq)).map(Into::into)
      }
      fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        struct BudgetMap<A>(A, bool);
        impl<'de, A: MapAccess<'de>> MapAccess<'de> for BudgetMap<A> {
          type Error = A::Error;
          fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
            let Some(FieldKey(known)) = self.0.next_key::<FieldKey>()? else { return Ok(None) };
            self.1 = known.is_none();
            seed.deserialize(de::IntoDeserializer::into_deserializer(known.unwrap_or(""))).map(Some)
          }
          fn next_value_seed<Val: de::DeserializeSeed<'de>>(&mut self, seed: Val) -> Result<Val::Value, Self::Error> {
            if self.1 {
              let _ = self.0.next_value::<BoundedIgnored>()?;
              seed.deserialize(de::value::UnitDeserializer::new())
            } else {
              self.0.next_value_seed(seed)
            }
          }
        }
        MessageWireDe::deserialize(de::value::MapAccessDeserializer::new(BudgetMap(map, false))).map(Into::into)
      }
    }
    deserializer.deserialize_struct("MessageWire", MESSAGE_FIELDS, V)
  }
}
impl Message {
  #[inline]
  pub fn span_names(&self) -> &[Arc<str>] {
    self.bindings.span_names.as_deref().filter(|ns| !ns.is_empty()).unwrap_or(self.span_name.as_slice())
  }
  #[inline]
  pub(crate) fn valid_span_context(&self) -> Option<SpanContext> {
    let ctx = SpanContext::new(self.trace_id?, self.span_id?, self.trace_flags);
    ctx.is_valid().then_some(ctx)
  }
  pub(crate) fn approx_bytes(&self) -> usize {
    let args_bytes = self.args.iter().fold(self.args.capacity().saturating_sub(self.args.len()).saturating_mul(LOG_VALUE_BASE_BYTES), |a, v| a.saturating_add(approx_log_value_bytes(v, 0)));
    let span_names_bytes = self.bindings.span_names.as_deref().map_or(0, |ns| ns.len().saturating_mul(size_of::<Arc<str>>()).saturating_add(ns.iter().map(|s| s.len()).sum::<usize>()));
    size_of::<Self>()
      .saturating_add(self.name.len())
      .saturating_add(self.span_name.as_deref().map_or(0, str::len))
      .saturating_add(span_names_bytes)
      .saturating_add(args_bytes)
      .saturating_add(self.bindings.approx_bytes())
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    crate::format::check_msg_depth(self).map_err(|_| postcard::Error::SerdeSerCustom)?;
    let mut out = Vec::with_capacity(128);
    cordis_integrity::codec::encode_postcard_into_bounded(self, &mut out, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES).map(|()| out).map_err(|e| match e {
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
