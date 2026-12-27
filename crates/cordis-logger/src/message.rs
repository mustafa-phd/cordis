use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
use serde::{Deserialize, Serialize};

use crate::level::LoggerType;
use crate::trace::{MAX_SPAN_CHAIN_DEPTH, SpanContext, SpanFieldsArc};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
const _: () = assert!(std::mem::size_of::<LogValue>() <= 32);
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
fn approx_log_value_bytes(v: &LogValue, depth: usize) -> usize {
  const BASE: usize = std::mem::size_of::<LogValue>();
  match v {
    _ if depth >= DEFAULT_MAX_POSTCARD_DEPTH => BASE,
    LogValue::String(s) => BASE.saturating_add(s.capacity()),
    LogValue::Array(items) => items.iter().fold(BASE.saturating_add(items.capacity().saturating_mul(BASE)), |a, x| a.saturating_add(approx_log_value_bytes(x, depth + 1))),
    LogValue::Object(map) => map.iter().fold(BASE, |a, (k, x)| a.saturating_add(std::mem::size_of::<String>()).saturating_add(k.capacity()).saturating_add(approx_log_value_bytes(x, depth + 1))),
    _ => BASE,
  }
}
pub(crate) fn approx_entries_bytes(entries: &[(String, LogValue)]) -> usize {
  entries.iter().fold(0usize, |acc, (k, v)| acc.saturating_add(std::mem::size_of::<(String, LogValue)>()).saturating_add(k.capacity()).saturating_add(approx_log_value_bytes(v, 0)))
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
    self.overlay.extend(extra.into_iter().map(|(k, v)| (k.into(), v)));
    if self.overlay.len() >= 2 {
      self.overlay.sort_by(|a, b| a.0.cmp(&b.0));
      self.overlay.dedup_by(|later, earlier| (later.0 == earlier.0).then(|| std::mem::swap(earlier, later)).is_some());
    }
    self.set_or_clear_flat_parents(span, parent);
  }
  #[inline]
  pub(crate) fn single_slice(&self) -> Option<&[(String, LogValue)]> {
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
    BTreeMap::<String, LogValue>::deserialize(d).map(Self::from)
  }
}

fn ser_arc_str<S: serde::Serializer>(s: &Arc<str>, ser: S) -> Result<S::Ok, S::Error> {
  ser.serialize_str(s)
}

fn de_arc_str<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Arc<str>, D::Error> {
  String::deserialize(de).map(Arc::from)
}

fn ser_opt_arc_str<S: serde::Serializer>(s: &Option<Arc<str>>, ser: S) -> Result<S::Ok, S::Error> {
  s.as_deref().serialize(ser)
}

fn de_opt_arc_str<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Arc<str>>, D::Error> {
  Option::<String>::deserialize(de).map(|opt| opt.map(Arc::from))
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
  pub sn: u64,
  pub ts: u64,
  #[serde(serialize_with = "ser_arc_str", deserialize_with = "de_arc_str")]
  pub name: Arc<str>,
  #[serde(rename = "type")]
  pub kind: LoggerType,
  pub level: u8,
  pub args: Vec<LogValue>,
  #[serde(default)]
  pub bindings: Bindings,
  #[serde(default)]
  pub trace_id: Option<[u8; 16]>,
  #[serde(default)]
  pub span_id: Option<[u8; 8]>,
  #[serde(default)]
  pub trace_flags: u8,
  #[serde(default, serialize_with = "ser_opt_arc_str", deserialize_with = "de_opt_arc_str")]
  pub span_name: Option<Arc<str>>,
}
impl Message {
  #[inline]
  pub(crate) fn valid_span_context(&self) -> Option<SpanContext> {
    let ctx = SpanContext::new(self.trace_id?, self.span_id?, self.trace_flags);
    ctx.is_valid().then_some(ctx)
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    let mut out = Vec::with_capacity(128);
    crate::format::encode_message_postcard_into(&mut out, self).map(|()| out).map_err(|()| postcard::Error::SerdeSerCustom)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_bounded(bytes)
  }
  pub fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth)
  }
}
