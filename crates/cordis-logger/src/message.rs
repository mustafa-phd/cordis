use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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
pub(crate) type FlatBindingsArc = Arc<Vec<(String, LogValue)>>;

#[derive(Debug, Clone)]
enum BindingsParent {
  Flat(FlatBindingsArc),
  Map(BindingsArc),
}
impl BindingsParent {
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Flat(s) => s.len(),
      Self::Map(m) => m.len(),
    }
  }
  #[inline]
  fn get(&self, key: &str) -> Option<&LogValue> {
    match self {
      Self::Flat(s) => s.binary_search_by(|(k, _)| k.as_str().cmp(key)).ok().map(|i| &s[i].1),
      Self::Map(m) => m.get(key),
    }
  }
  #[inline]
  fn contains_key(&self, key: &str) -> bool {
    match self {
      Self::Flat(s) => s.binary_search_by(|(k, _)| k.as_str().cmp(key)).is_ok(),
      Self::Map(m) => m.contains_key(key),
    }
  }
}

#[derive(Debug, Default)]
pub struct Bindings {
  parent: Option<BindingsParent>,
  overlay: Vec<(String, LogValue)>,
  len: AtomicUsize,
}
impl Clone for Bindings {
  fn clone(&self) -> Self {
    Self { parent: self.parent.clone(), overlay: self.overlay.clone(), len: AtomicUsize::new(self.len.load(Ordering::Relaxed)) }
  }
}
impl Bindings {
  pub fn from_parent(parent: BindingsArc) -> Self {
    let len = parent.len();
    if len == 0 { Self::default() } else { Self { parent: Some(BindingsParent::Map(parent)), overlay: Vec::new(), len: AtomicUsize::new(len) } }
  }
  #[inline]
  pub(crate) fn set_or_clear_flat_parent(&mut self, flat: Option<&FlatBindingsArc>) {
    match flat {
      Some(f) if !f.is_empty() => {
        let len = f.len();
        if !matches!(&self.parent, Some(BindingsParent::Flat(cur)) if Arc::ptr_eq(cur, f)) {
          self.parent = Some(BindingsParent::Flat(Arc::clone(f)));
        }
        *self.len.get_mut() = len;
      }
      _ => {
        if self.parent.is_some() {
          self.parent = None;
        }
        *self.len.get_mut() = 0;
      }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn clear_keep_capacity(&mut self) {
    if !matches!(&self.parent, Some(BindingsParent::Flat(f)) if f.len() <= 16) {
      self.parent = None;
    }
    if !self.overlay.is_empty() {
      self.overlay.clear();
    }
    if self.overlay.capacity() > 16 {
      self.overlay = Vec::new();
    }
    *self.len.get_mut() = 0;
  }
  pub(crate) fn fill_flat_overlay<K: Into<String>>(&mut self, parent: Option<&FlatBindingsArc>, extra: impl IntoIterator<Item = (K, LogValue)>) {
    let parent = parent.filter(|p| !p.is_empty());
    let iter = extra.into_iter();
    let (lower, _) = iter.size_hint();
    let items = &mut self.overlay;
    if items.capacity() < lower {
      items.reserve(lower - items.len());
    }
    for (k, v) in iter {
      items.push((k.into(), v));
    }
    match items.len() {
      0 => {
        self.set_or_clear_flat_parent(parent);
        return;
      }
      1 => {}
      2 => match items[0].0.cmp(&items[1].0) {
        std::cmp::Ordering::Less => {}
        std::cmp::Ordering::Greater => items.swap(0, 1),
        std::cmp::Ordering::Equal => {
          items.swap_remove(0);
        }
      },
      3 => {
        let mut has_dup = false;
        match items[0].0.cmp(&items[1].0) {
          std::cmp::Ordering::Greater => items.swap(0, 1),
          std::cmp::Ordering::Equal => has_dup = true,
          std::cmp::Ordering::Less => {}
        }
        match items[1].0.cmp(&items[2].0) {
          std::cmp::Ordering::Greater => {
            items.swap(1, 2);
            match items[0].0.cmp(&items[1].0) {
              std::cmp::Ordering::Greater => items.swap(0, 1),
              std::cmp::Ordering::Equal => has_dup = true,
              std::cmp::Ordering::Less => {}
            }
          }
          std::cmp::Ordering::Equal => has_dup = true,
          std::cmp::Ordering::Less => {}
        }
        if has_dup {
          Self::dedup_keep_last(items);
        }
      }
      n if n <= 16 => {
        let mut has_dup = false;
        for i in 1..n {
          let mut j = i;
          while j > 0 {
            match items[j - 1].0.cmp(&items[j].0) {
              std::cmp::Ordering::Greater => {
                items.swap(j - 1, j);
                j -= 1;
              }
              std::cmp::Ordering::Equal => {
                has_dup = true;
                break;
              }
              std::cmp::Ordering::Less => break,
            }
          }
        }
        if has_dup {
          Self::dedup_keep_last(items);
        }
      }
      _ => {
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Self::dedup_keep_last(items);
      }
    }
    match parent {
      Some(f) => {
        if !matches!(&self.parent, Some(BindingsParent::Flat(cur)) if Arc::ptr_eq(cur, f)) {
          self.parent = Some(BindingsParent::Flat(Arc::clone(f)));
        }
        *self.len.get_mut() = usize::MAX;
      }
      None => {
        if self.parent.is_some() {
          self.parent = None;
        }
        *self.len.get_mut() = items.len();
      }
    }
  }
  fn dedup_keep_last(items: &mut Vec<(String, LogValue)>) {
    items.dedup_by(|later, earlier| {
      let eq = later.0 == earlier.0;
      if eq {
        std::mem::swap(earlier, later);
      }
      eq
    });
  }
  #[inline]
  pub(crate) fn try_for_each_entry<E>(&self, mut f: impl FnMut(&str, &LogValue) -> Result<(), E>) -> Result<(), E> {
    let Some(parent) = self.parent.as_ref() else {
      for (k, v) in &self.overlay {
        f(k.as_str(), v)?;
      }
      return Ok(());
    };
    match parent {
      BindingsParent::Flat(slice) => {
        if self.overlay.is_empty() {
          for (k, v) in slice.iter() {
            f(k.as_str(), v)?;
          }
          return Ok(());
        }
        Self::merge_slices(slice, &self.overlay, f)
      }
      BindingsParent::Map(map) => {
        if self.overlay.is_empty() {
          for (k, v) in map.iter() {
            f(k.as_str(), v)?;
          }
          return Ok(());
        }
        Self::merge_map_slice(map, &self.overlay, f)
      }
    }
  }
  fn merge_slices<E>(parent: &[(String, LogValue)], overlay: &[(String, LogValue)], mut f: impl FnMut(&str, &LogValue) -> Result<(), E>) -> Result<(), E> {
    let (mut pi, mut oi) = (0usize, 0usize);
    while pi < parent.len() && oi < overlay.len() {
      let (pk, pv) = (&parent[pi].0, &parent[pi].1);
      let (ok, ov) = (&overlay[oi].0, &overlay[oi].1);
      match pk.as_str().cmp(ok.as_str()) {
        std::cmp::Ordering::Less => {
          f(pk.as_str(), pv)?;
          pi += 1;
        }
        std::cmp::Ordering::Greater => {
          f(ok.as_str(), ov)?;
          oi += 1;
        }
        std::cmp::Ordering::Equal => {
          f(ok.as_str(), ov)?;
          pi += 1;
          oi += 1;
        }
      }
    }
    for (k, v) in &parent[pi..] {
      f(k.as_str(), v)?;
    }
    for (k, v) in &overlay[oi..] {
      f(k.as_str(), v)?;
    }
    Ok(())
  }
  fn merge_map_slice<E>(parent: &BTreeMap<String, LogValue>, overlay: &[(String, LogValue)], mut f: impl FnMut(&str, &LogValue) -> Result<(), E>) -> Result<(), E> {
    let mut p_iter = parent.iter();
    let mut o_iter = overlay.iter();
    let mut p_cur = p_iter.next();
    let mut o_cur = o_iter.next();
    while let (Some((pk, pv)), Some((ok, ov))) = (p_cur, o_cur) {
      match pk.as_str().cmp(ok.as_str()) {
        std::cmp::Ordering::Less => {
          f(pk.as_str(), pv)?;
          p_cur = p_iter.next();
        }
        std::cmp::Ordering::Greater => {
          f(ok.as_str(), ov)?;
          o_cur = o_iter.next();
        }
        std::cmp::Ordering::Equal => {
          f(ok.as_str(), ov)?;
          p_cur = p_iter.next();
          o_cur = o_iter.next();
        }
      }
    }
    if let Some((pk, pv)) = p_cur {
      f(pk.as_str(), pv)?;
      for (k, v) in p_iter {
        f(k.as_str(), v)?;
      }
    }
    if let Some((ok, ov)) = o_cur {
      f(ok.as_str(), ov)?;
      for (k, v) in o_iter {
        f(k.as_str(), v)?;
      }
    }
    Ok(())
  }
  #[inline]
  pub(crate) fn for_each_entry(&self, mut f: impl FnMut(&str, &LogValue)) {
    let _ = self.try_for_each_entry::<std::convert::Infallible>(|k, v| {
      f(k, v);
      Ok(())
    });
  }
  pub fn get(&self, key: &str) -> Option<&LogValue> {
    if !self.overlay.is_empty()
      && let Ok(idx) = self.overlay.binary_search_by(|(k, _)| k.as_str().cmp(key))
    {
      return Some(&self.overlay[idx].1);
    }
    self.parent.as_ref().and_then(|p| p.get(key))
  }
  #[inline]
  pub(crate) fn len_hint(&self) -> usize {
    self.parent.as_ref().map_or(0, BindingsParent::len) + self.overlay.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.parent.is_none() && self.overlay.is_empty()
  }
  #[inline]
  pub fn len(&self) -> usize {
    let cached = self.len.load(Ordering::Relaxed);
    if cached != usize::MAX {
      return cached;
    }
    self.compute_len()
  }
  #[cold]
  fn compute_len(&self) -> usize {
    let computed = match self.parent.as_ref() {
      None => self.overlay.len(),
      Some(p) => p.len() + self.overlay.iter().filter(|(k, _)| !p.contains_key(k.as_str())).count(),
    };
    self.len.store(computed, Ordering::Relaxed);
    computed
  }
  #[inline]
  pub fn iter(&self) -> BindingsIter<'_> {
    let (flat, mut map) = match self.parent.as_ref() {
      Some(BindingsParent::Flat(s)) => (s.as_slice(), None),
      Some(BindingsParent::Map(m)) => (&[][..], Some(m.iter())),
      None => (&[][..], None),
    };
    let (p_cur, flat) =
      if let Some((first, rest)) = flat.split_first() { (Some((first.0.as_str(), &first.1)), rest) } else { (map.as_mut().and_then(Iterator::next).map(|(k, v)| (k.as_str(), v)), flat) };
    BindingsIter { flat, map, p_cur, overlay: &self.overlay }
  }
}

pub struct BindingsIter<'a> {
  flat: &'a [(String, LogValue)],
  map: Option<std::collections::btree_map::Iter<'a, String, LogValue>>,
  p_cur: Option<(&'a str, &'a LogValue)>,
  overlay: &'a [(String, LogValue)],
}
impl<'a> BindingsIter<'a> {
  #[inline]
  fn next_parent(&mut self) -> Option<(&'a str, &'a LogValue)> {
    if let Some((first, rest)) = self.flat.split_first() {
      self.flat = rest;
      return Some((first.0.as_str(), &first.1));
    }
    self.map.as_mut()?.next().map(|(k, v)| (k.as_str(), v))
  }
}
impl<'a> Iterator for BindingsIter<'a> {
  type Item = (&'a str, &'a LogValue);
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    if self.overlay.is_empty() {
      if let Some(p) = self.p_cur.take() {
        return Some(p);
      }
      return self.next_parent();
    }
    let Some((pk, pv)) = self.p_cur else {
      let (first, rest) = self.overlay.split_first()?;
      self.overlay = rest;
      return Some((first.0.as_str(), &first.1));
    };
    let (ok, ov) = (&self.overlay[0].0, &self.overlay[0].1);
    match pk.cmp(ok.as_str()) {
      std::cmp::Ordering::Less => {
        self.p_cur = self.next_parent();
        Some((pk, pv))
      }
      std::cmp::Ordering::Greater => {
        self.overlay = &self.overlay[1..];
        Some((ok.as_str(), ov))
      }
      std::cmp::Ordering::Equal => {
        self.p_cur = self.next_parent();
        self.overlay = &self.overlay[1..];
        Some((ok.as_str(), ov))
      }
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
    if self.is_empty() && other.is_empty() {
      return true;
    }
    if self.len() != other.len() {
      return false;
    }
    if self.overlay.is_empty() && other.overlay.is_empty() {
      return match (&self.parent, &other.parent) {
        (Some(BindingsParent::Flat(a)), Some(BindingsParent::Flat(b))) => Arc::ptr_eq(a, b) || a == b,
        (Some(BindingsParent::Map(a)), Some(BindingsParent::Map(b))) => Arc::ptr_eq(a, b) || a == b,
        (None, None) => true,
        _ => self.iter().eq(other.iter()),
      };
    }
    self.iter().eq(other.iter())
  }
}
impl From<BTreeMap<String, LogValue>> for Bindings {
  fn from(map: BTreeMap<String, LogValue>) -> Self {
    if map.is_empty() {
      Self::default()
    } else {
      let flat: FlatBindingsArc = Arc::new(map.into_iter().collect());
      let len = flat.len();
      Self { parent: Some(BindingsParent::Flat(flat)), overlay: Vec::new(), len: AtomicUsize::new(len) }
    }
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
