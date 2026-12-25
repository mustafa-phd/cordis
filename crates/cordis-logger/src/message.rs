use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use cordis_integrity::codec::PostcardDecodeError;
use serde::{Deserialize, Serialize};

use crate::level::LoggerType;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogValue {
  String(String),
  Int(i64),
  Uint(u64),
  Float(f64),
  Bool(bool),
  Null,
}
impl LogValue {
  pub fn as_str(&self) -> Option<&str> {
    if let Self::String(s) = self { Some(s) } else { None }
  }
}
impl fmt::Display for LogValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::String(s) => f.write_str(s),
      Self::Int(v) => v.fmt(f),
      Self::Uint(v) => v.fmt(f),
      Self::Float(v) => v.fmt(f),
      Self::Bool(v) => v.fmt(f),
      Self::Null => f.write_str("null"),
    }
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

pub(crate) type BindingsArc = Arc<BTreeMap<String, LogValue>>;

#[derive(Debug, Clone, Default)]
pub struct Bindings {
  parent: BindingsArc,
  overlay: Vec<(String, LogValue)>,
  #[cfg(feature = "json")]
  parent_clean_floats: bool,
}
impl Bindings {
  pub fn from_parent(parent: BindingsArc) -> Self {
    Self {
      parent,
      overlay: Vec::new(),
      #[cfg(feature = "json")]
      parent_clean_floats: false,
    }
  }
  pub(crate) fn from_parent_hint(parent: BindingsArc, parent_clean_floats: bool) -> Self {
    #[cfg(not(feature = "json"))]
    let _ = parent_clean_floats;
    Self {
      parent,
      overlay: Vec::new(),
      #[cfg(feature = "json")]
      parent_clean_floats,
    }
  }
  pub(crate) fn with_overlay_hint<K: Into<String>>(parent: BindingsArc, parent_clean_floats: bool, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let mut items: Vec<(String, LogValue)> = extra.into_iter().map(|(k, v)| (k.into(), v)).collect();
    match items.len() {
      0 => return Self::from_parent_hint(parent, parent_clean_floats),
      1 => {}
      2 => match items[0].0.cmp(&items[1].0) {
        std::cmp::Ordering::Less => {}
        std::cmp::Ordering::Greater => items.swap(0, 1),
        std::cmp::Ordering::Equal => {
          items.swap_remove(0);
        }
      },
      _ => {
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items.dedup_by(|later, earlier| {
          let eq = later.0 == earlier.0;
          if eq {
            std::mem::swap(earlier, later);
          }
          eq
        });
      }
    }
    #[cfg(not(feature = "json"))]
    let _ = parent_clean_floats;
    Self {
      parent,
      overlay: items,
      #[cfg(feature = "json")]
      parent_clean_floats,
    }
  }
  pub(crate) fn for_each_entry(&self, mut f: impl FnMut(&str, &LogValue)) {
    if self.overlay.is_empty() {
      for (k, v) in self.parent.iter() {
        f(k.as_str(), v);
      }
      return;
    }
    if self.parent.is_empty() {
      for (k, v) in &self.overlay {
        f(k.as_str(), v);
      }
      return;
    }
    let mut p_iter = self.parent.iter();
    let mut o_iter = self.overlay.iter();
    let mut p_cur = p_iter.next();
    let mut o_cur = o_iter.next();
    while let (Some((pk, pv)), Some((ok, ov))) = (p_cur, o_cur) {
      match pk.as_str().cmp(ok.as_str()) {
        std::cmp::Ordering::Less => {
          f(pk.as_str(), pv);
          p_cur = p_iter.next();
        }
        std::cmp::Ordering::Greater => {
          f(ok.as_str(), ov);
          o_cur = o_iter.next();
        }
        std::cmp::Ordering::Equal => {
          f(ok.as_str(), ov);
          p_cur = p_iter.next();
          o_cur = o_iter.next();
        }
      }
    }
    if let Some((pk, pv)) = p_cur {
      f(pk.as_str(), pv);
      for (k, v) in p_iter {
        f(k.as_str(), v);
      }
    }
    if let Some((ok, ov)) = o_cur {
      f(ok.as_str(), ov);
      for (k, v) in o_iter {
        f(k.as_str(), v);
      }
    }
  }
  #[cfg(feature = "json")]
  pub(crate) fn has_non_finite_float(&self) -> bool {
    let is_bad = |v: &LogValue| matches!(v, LogValue::Float(f) if !f.is_finite());
    if self.overlay.iter().any(|(_, v)| is_bad(v)) {
      return true;
    }
    if self.parent_clean_floats || self.parent.is_empty() {
      return false;
    }
    if self.overlay.is_empty() {
      return self.parent.values().any(is_bad);
    }
    if !self.parent.values().any(is_bad) {
      return false;
    }
    self.iter().any(|(_, v)| is_bad(v))
  }
  pub fn get(&self, key: &str) -> Option<&LogValue> {
    if !self.overlay.is_empty()
      && let Ok(idx) = self.overlay.binary_search_by(|(k, _)| k.as_str().cmp(key))
    {
      return Some(&self.overlay[idx].1);
    }
    self.parent.get(key)
  }
  pub fn is_empty(&self) -> bool {
    self.parent.is_empty() && self.overlay.is_empty()
  }
  pub fn len(&self) -> usize {
    if self.overlay.is_empty() {
      return self.parent.len();
    }
    if self.parent.is_empty() {
      return self.overlay.len();
    }
    self.parent.len() + self.overlay.iter().filter(|(k, _)| !self.parent.contains_key(k.as_str())).count()
  }
  pub fn iter(&self) -> BindingsIter<'_> {
    BindingsIter { parent: self.parent.iter().peekable(), overlay: self.overlay.iter().peekable() }
  }
}

pub struct BindingsIter<'a> {
  parent: std::iter::Peekable<std::collections::btree_map::Iter<'a, String, LogValue>>,
  overlay: std::iter::Peekable<std::slice::Iter<'a, (String, LogValue)>>,
}
impl<'a> Iterator for BindingsIter<'a> {
  type Item = (&'a str, &'a LogValue);
  fn next(&mut self) -> Option<Self::Item> {
    match (self.parent.peek(), self.overlay.peek()) {
      (Some(&(pk, _)), Some(&(ok, _))) => match pk.as_str().cmp(ok.as_str()) {
        std::cmp::Ordering::Less => self.parent.next().map(|(k, v)| (k.as_str(), v)),
        std::cmp::Ordering::Greater => self.overlay.next().map(|(k, v)| (k.as_str(), v)),
        std::cmp::Ordering::Equal => {
          let _ = self.parent.next();
          self.overlay.next().map(|(k, v)| (k.as_str(), v))
        }
      },
      (Some(_), None) => self.parent.next().map(|(k, v)| (k.as_str(), v)),
      (None, Some(_)) => self.overlay.next().map(|(k, v)| (k.as_str(), v)),
      (None, None) => None,
    }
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
    if self.overlay.is_empty() && other.overlay.is_empty() {
      return Arc::ptr_eq(&self.parent, &other.parent) || self.parent == other.parent;
    }
    self.len() == other.len() && self.iter().eq(other.iter())
  }
}
impl From<BTreeMap<String, LogValue>> for Bindings {
  fn from(map: BTreeMap<String, LogValue>) -> Self {
    #[cfg(feature = "json")]
    let clean = !map.values().any(|v| matches!(v, LogValue::Float(f) if !f.is_finite()));
    #[cfg(not(feature = "json"))]
    let clean = true;
    Self::from_parent_hint(Arc::new(map), clean)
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
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    if self.overlay.is_empty() {
      let mut map = serializer.serialize_map(Some(self.parent.len()))?;
      for (k, v) in self.parent.iter() {
        map.serialize_entry(k.as_str(), v)?;
      }
      return map.end();
    }
    if self.parent.is_empty() {
      let mut map = serializer.serialize_map(Some(self.overlay.len()))?;
      for (k, v) in &self.overlay {
        map.serialize_entry(k.as_str(), v)?;
      }
      return map.end();
    }
    let mut map = serializer.serialize_map(Some(self.len()))?;
    for (k, v) in self.iter() {
      map.serialize_entry(k, v)?;
    }
    map.end()
  }
}
impl<'de> Deserialize<'de> for Bindings {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    BTreeMap::<String, LogValue>::deserialize(deserializer).map(Self::from)
  }
}

fn ser_arc_str<S: serde::Serializer>(s: &Arc<str>, ser: S) -> Result<S::Ok, S::Error> {
  ser.serialize_str(s)
}
fn de_arc_str<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Arc<str>, D::Error> {
  String::deserialize(de).map(Arc::from)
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
}
impl Message {
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    cordis_integrity::codec::encode_postcard(self)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_bounded(bytes)
  }
  pub fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth)
  }
}
