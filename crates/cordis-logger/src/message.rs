use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
use serde::{Deserialize, Serialize};

use crate::level::LoggerType;
use crate::trace::SpanContext;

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
    if let Self::String(s) = self { Some(s) } else { None }
  }
  pub fn as_array(&self) -> Option<&[LogValue]> {
    if let Self::Array(a) = self { Some(a) } else { None }
  }
  pub fn as_object(&self) -> Option<&BTreeMap<String, LogValue>> {
    if let Self::Object(m) = self { Some(m) } else { None }
  }
  fn fmt_bounded(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
    match self {
      Self::String(s) => f.write_str(s),
      Self::Int(v) => fmt::Display::fmt(v, f),
      Self::Uint(v) => fmt::Display::fmt(v, f),
      Self::Float(v) => fmt::Display::fmt(v, f),
      Self::Bool(v) => fmt::Display::fmt(v, f),
      Self::Null => f.write_str("null"),
      Self::Array(items) => {
        if depth >= DEFAULT_MAX_POSTCARD_DEPTH {
          return f.write_str("[...]");
        }
        f.write_str("[")?;
        for (i, item) in items.iter().enumerate() {
          if i > 0 {
            f.write_str(", ")?;
          }
          item.fmt_bounded(f, depth + 1)?;
        }
        f.write_str("]")
      }
      Self::Object(map) => {
        if depth >= DEFAULT_MAX_POSTCARD_DEPTH {
          return f.write_str("{...}");
        }
        f.write_str("{")?;
        for (i, (k, v)) in map.iter().enumerate() {
          if i > 0 {
            f.write_str(", ")?;
          }
          f.write_str(k)?;
          f.write_str(": ")?;
          v.fmt_bounded(f, depth + 1)?;
        }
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
  ($v:ident: $($t:ty),+ $(,)?) => { $(impl From<$t> for LogValue { fn from(x: $t) -> Self { Self::$v(x.into()) } })+ };
  ($v:ident as $to:ty: $($t:ty),+ $(,)?) => { $(impl From<$t> for LogValue { fn from(x: $t) -> Self { Self::$v(x as $to) } })+ };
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

pub(crate) type BindingsArc = Arc<BTreeMap<String, LogValue>>;
pub(crate) type FlatBindingsArc = Arc<Vec<(String, LogValue)>>;

#[derive(Debug, Default)]
pub struct Bindings {
  span: Option<FlatBindingsArc>,
  parent: Option<FlatBindingsArc>,
  overlay: Vec<(String, LogValue)>,
  len: AtomicUsize,
}
impl Clone for Bindings {
  fn clone(&self) -> Self {
    Self { span: self.span.clone(), parent: self.parent.clone(), overlay: self.overlay.clone(), len: AtomicUsize::new(self.len.load(Ordering::Relaxed)) }
  }
}
impl Bindings {
  fn from_flat(flat: Vec<(String, LogValue)>) -> Self {
    if flat.is_empty() {
      Self::default()
    } else {
      let len = flat.len();
      Self { span: None, parent: Some(Arc::new(flat)), overlay: Vec::new(), len: AtomicUsize::new(len) }
    }
  }
  pub fn from_parent(parent: BindingsArc) -> Self {
    Self::from_flat(parent.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
  }
  #[inline]
  fn assign_flat(slot: &mut Option<FlatBindingsArc>, flat: Option<&FlatBindingsArc>) {
    match flat {
      Some(f) if !f.is_empty() => {
        if !matches!(slot, Some(cur) if Arc::ptr_eq(cur, f)) {
          *slot = Some(Arc::clone(f));
        }
      }
      _ if slot.is_some() => *slot = None,
      _ => {}
    }
  }
  #[inline]
  fn set_flat_parents(&mut self, span: Option<&FlatBindingsArc>, parent: Option<&FlatBindingsArc>, len: usize) {
    Self::assign_flat(&mut self.span, span);
    Self::assign_flat(&mut self.parent, parent);
    *self.len.get_mut() = len;
  }
  #[inline]
  pub(crate) fn set_or_clear_flat_parents(&mut self, span: Option<&FlatBindingsArc>, parent: Option<&FlatBindingsArc>) {
    let span = span.filter(|s| !s.is_empty());
    let parent = parent.filter(|p| !p.is_empty());
    let len = match (span, parent) {
      (None, None) => 0,
      (Some(s), None) => s.len(),
      (None, Some(p)) => p.len(),
      (Some(_), Some(_)) => usize::MAX,
    };
    self.set_flat_parents(span, parent, len);
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn clear_keep_capacity(&mut self) {
    if !matches!(&self.span, Some(f) if f.len() <= 16) {
      self.span = None;
    }
    if !matches!(&self.parent, Some(f) if f.len() <= 16) {
      self.parent = None;
    }
    self.overlay.clear();
    if self.overlay.capacity() > 16 {
      self.overlay = Vec::new();
    }
    *self.len.get_mut() = 0;
  }
  pub(crate) fn fill_flat_overlay<K: Into<String>>(&mut self, span: Option<&FlatBindingsArc>, parent: Option<&FlatBindingsArc>, extra: impl IntoIterator<Item = (K, LogValue)>) {
    let span = span.filter(|s| !s.is_empty());
    let parent = parent.filter(|p| !p.is_empty());
    let items = &mut self.overlay;
    items.extend(extra.into_iter().map(|(k, v)| (k.into(), v)));
    if items.is_empty() {
      return self.set_or_clear_flat_parents(span, parent);
    }
    if items.len() >= 2 {
      items.sort_by(|a, b| a.0.cmp(&b.0));
      items.dedup_by(|later, earlier| {
        let eq = later.0 == earlier.0;
        if eq {
          std::mem::swap(earlier, later);
        }
        eq
      });
    }
    let len = if span.is_some() || parent.is_some() { usize::MAX } else { items.len() };
    self.set_flat_parents(span, parent, len);
  }
  #[inline]
  pub(crate) fn try_for_each_entry<E>(&self, mut f: impl FnMut(&str, &LogValue) -> Result<(), E>) -> Result<(), E> {
    match (self.span.as_ref(), self.parent.as_ref(), self.overlay.is_empty()) {
      (None, None, _) => self.overlay.iter().try_for_each(|(k, v)| f(k, v)),
      (Some(s), None, true) => s.iter().try_for_each(|(k, v)| f(k, v)),
      (None, Some(p), true) => p.iter().try_for_each(|(k, v)| f(k, v)),
      _ => self.iter().try_for_each(|(k, v)| f(k, v)),
    }
  }
  fn find_in<'a>(slice: &'a [(String, LogValue)], key: &str) -> Option<&'a LogValue> {
    slice.binary_search_by(|(k, _)| k.as_str().cmp(key)).ok().map(|i| &slice[i].1)
  }
  pub fn get(&self, key: &str) -> Option<&LogValue> {
    Self::find_in(&self.overlay, key).or_else(|| self.parent.as_deref().and_then(|p| Self::find_in(p, key))).or_else(|| self.span.as_deref().and_then(|s| Self::find_in(s, key)))
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.span.is_none() && self.parent.is_none() && self.overlay.is_empty()
  }
  #[inline]
  pub fn len(&self) -> usize {
    match self.len.load(Ordering::Relaxed) {
      usize::MAX => self.compute_len(),
      n => n,
    }
  }
  #[cold]
  fn compute_len(&self) -> usize {
    let n = match (self.span.as_deref(), self.parent.as_deref(), self.overlay.is_empty()) {
      (None, None, _) => self.overlay.len(),
      (Some(s), None, true) => s.len(),
      (None, Some(p), true) => p.len(),
      (None, Some(p), false) => p.len() + self.overlay.iter().filter(|(k, _)| Self::find_in(p, k).is_none()).count(),
      (Some(s), None, false) => s.len() + self.overlay.iter().filter(|(k, _)| Self::find_in(s, k).is_none()).count(),
      (Some(s), Some(p), true) => s.len() + p.iter().filter(|(k, _)| Self::find_in(s, k).is_none()).count(),
      (Some(_), Some(_), false) => self.iter().count(),
    };
    self.len.store(n, Ordering::Relaxed);
    n
  }
  #[inline]
  pub fn iter(&self) -> BindingsIter<'_> {
    BindingsIter { span: self.span.as_deref().map_or(&[], Vec::as_slice), parent: self.parent.as_deref().map_or(&[], Vec::as_slice), overlay: &self.overlay }
  }
}

pub struct BindingsIter<'a> {
  span: &'a [(String, LogValue)],
  parent: &'a [(String, LogValue)],
  overlay: &'a [(String, LogValue)],
}
impl<'a> Iterator for BindingsIter<'a> {
  type Item = (&'a str, &'a LogValue);
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let mut min_key: Option<&'a str> = None;
    if let Some(e) = self.span.first() {
      min_key = Some(e.0.as_str());
    }
    if let Some(e) = self.parent.first() {
      let k = e.0.as_str();
      if min_key.is_none_or(|m| k < m) {
        min_key = Some(k);
      }
    }
    if let Some(e) = self.overlay.first() {
      let k = e.0.as_str();
      if min_key.is_none_or(|m| k < m) {
        min_key = Some(k);
      }
    }
    let key = min_key?;
    let mut val: Option<&'a LogValue> = None;
    if let Some((first, rest)) = self.span.split_first()
      && first.0.as_str() == key
    {
      self.span = rest;
      val = Some(&first.1);
    }
    if let Some((first, rest)) = self.parent.split_first()
      && first.0.as_str() == key
    {
      self.parent = rest;
      val = Some(&first.1);
    }
    if let Some((first, rest)) = self.overlay.split_first()
      && first.0.as_str() == key
    {
      self.overlay = rest;
      val = Some(&first.1);
    }
    val.map(|v| (key, v))
  }
}
impl<'a> IntoIterator for &'a Bindings {
  type Item = (&'a str, &'a LogValue);
  type IntoIter = BindingsIter<'a>;
  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}
impl PartialEq for Bindings {
  fn eq(&self, other: &Self) -> bool {
    if self.is_empty() && other.is_empty() {
      return true;
    }
    if self.len() != other.len() {
      return false;
    }
    if self.span.is_none()
      && other.span.is_none()
      && self.overlay.is_empty()
      && other.overlay.is_empty()
      && let (Some(a), Some(b)) = (&self.parent, &other.parent)
    {
      return Arc::ptr_eq(a, b) || a == b;
    }
    self.iter().eq(other.iter())
  }
}
impl From<BTreeMap<String, LogValue>> for Bindings {
  fn from(map: BTreeMap<String, LogValue>) -> Self {
    Self::from_flat(map.into_iter().collect())
  }
}
impl From<BindingsArc> for Bindings {
  fn from(parent: BindingsArc) -> Self {
    Self::from_parent(parent)
  }
}
impl<K: Into<String>> FromIterator<(K, LogValue)> for Bindings {
  fn from_iter<T: IntoIterator<Item = (K, LogValue)>>(iter: T) -> Self {
    Self::from(iter.into_iter().map(|(k, v)| (k.into(), v)).collect::<BTreeMap<_, _>>())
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
impl<'de> Deserialize<'de> for Bindings {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    BTreeMap::<String, LogValue>::deserialize(deserializer).map(Self::from)
  }
}

#[inline]
fn ser_arc_str<S: serde::Serializer>(s: &Arc<str>, ser: S) -> Result<S::Ok, S::Error> {
  ser.serialize_str(s)
}
fn de_arc_str<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Arc<str>, D::Error> {
  String::deserialize(de).map(Arc::from)
}
#[inline]
fn ser_opt_arc_str<S: serde::Serializer>(s: &Option<Arc<str>>, ser: S) -> Result<S::Ok, S::Error> {
  match s {
    Some(v) => ser.serialize_some(v.as_ref()),
    None => ser.serialize_none(),
  }
}
fn de_opt_arc_str<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Arc<str>>, D::Error> {
  Option::<String>::deserialize(de).map(|opt| opt.map(Arc::from))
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
    crate::format::encode_message_postcard_into(&mut out, self).map_err(|()| postcard::Error::SerdeSerCustom)?;
    Ok(out)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_bounded(bytes)
  }
  pub fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth)
  }
}
