use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize, de};

pub const MAX_TRACESTATE_ENTRIES: usize = 32;
pub const MAX_TRACESTATE_BYTES: usize = 4096;

#[inline]
const fn is_key_char(b: u8) -> bool {
  b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'*' | b'/')
}

pub(crate) fn is_valid_key(key: &str) -> bool {
  let bytes = key.as_bytes();
  if bytes.is_empty() || bytes.len() > 256 {
    return false;
  }
  match bytes.iter().position(|&b| b == b'@') {
    None => bytes[0].is_ascii_lowercase() && bytes[1..].iter().all(|&b| is_key_char(b)),
    Some(at) => {
      let (tenant, system) = (&bytes[..at], &bytes[at + 1..]);
      !tenant.is_empty()
        && tenant.len() <= 241
        && (tenant[0].is_ascii_lowercase() || tenant[0].is_ascii_digit())
        && tenant[1..].iter().all(|&b| is_key_char(b))
        && !system.is_empty()
        && system.len() <= 14
        && system[0].is_ascii_lowercase()
        && system[1..].iter().all(|&b| is_key_char(b))
    }
  }
}

pub(crate) fn is_valid_value(value: &str) -> bool {
  let bytes = value.as_bytes();
  !bytes.is_empty() && bytes.len() <= 256 && bytes[bytes.len() - 1] != b' ' && bytes.iter().all(|&b| (0x20..=0x7E).contains(&b) && b != b',' && b != b'=')
}

/// Bounded W3C Trace Context `tracestate` list stored in canonical header form.
#[derive(Debug, Clone, Default)]
pub struct TraceState {
  raw: Box<str>,
  entries: Box<[(u16, u16, u16)]>,
}

impl PartialEq for TraceState {
  fn eq(&self, other: &Self) -> bool {
    self.raw == other.raw
  }
}
impl Eq for TraceState {}
impl std::hash::Hash for TraceState {
  fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
    self.raw.hash(state);
  }
}

impl TraceState {
  pub fn empty() -> Self {
    Self::default()
  }

  fn from_pairs<'a>(pairs: &[(&'a str, &'a str)]) -> Option<Self> {
    if pairs.is_empty() {
      return Some(Self::empty());
    }
    let total_len = pairs.iter().fold(pairs.len() - 1, |acc, (k, v)| acc + k.len() + 1 + v.len());
    if pairs.len() > MAX_TRACESTATE_ENTRIES || total_len > MAX_TRACESTATE_BYTES {
      return None;
    }
    let mut raw = String::with_capacity(total_len);
    let mut entries = Vec::with_capacity(pairs.len());
    for (i, &(k, v)) in pairs.iter().enumerate() {
      if i > 0 {
        raw.push(',');
      }
      let start = raw.len() as u16;
      raw.push_str(k);
      let eq = raw.len() as u16;
      raw.push('=');
      raw.push_str(v);
      let end = raw.len() as u16;
      entries.push((start, eq, end));
    }
    Some(Self { raw: raw.into_boxed_str(), entries: entries.into_boxed_slice() })
  }

  pub fn parse(header: &str) -> Option<Self> {
    if header.len() > MAX_TRACESTATE_BYTES {
      return None;
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for member in header.split(',') {
      let trimmed = member.trim_matches([' ', '\t']);
      if trimmed.is_empty() {
        continue;
      }
      if pairs.len() >= MAX_TRACESTATE_ENTRIES {
        return None;
      }
      let (k, v) = trimmed.split_once('=')?;
      if !is_valid_key(k) || !is_valid_value(v) || pairs.iter().any(|&(ek, _)| ek == k) {
        return None;
      }
      pairs.push((k, v));
    }
    Self::from_pairs(&pairs)
  }

  pub fn insert(&self, key: &str, value: &str) -> Option<Self> {
    if !is_valid_key(key) || !is_valid_value(value) {
      return None;
    }
    let mut pairs: Vec<(&str, &str)> = Vec::with_capacity((self.entries.len() + 1).min(MAX_TRACESTATE_ENTRIES));
    pairs.push((key, value));
    let mut total_len = key.len() + 1 + value.len();
    for (k, v) in self.iter() {
      if k == key {
        continue;
      }
      if pairs.len() >= MAX_TRACESTATE_ENTRIES {
        break;
      }
      let next_len = total_len + 1 + k.len() + 1 + v.len();
      if next_len > MAX_TRACESTATE_BYTES {
        break;
      }
      total_len = next_len;
      pairs.push((k, v));
    }
    Self::from_pairs(&pairs)
  }

  pub fn delete(&self, key: &str) -> Self {
    if self.get(key).is_none() {
      return self.clone();
    }
    let pairs: Vec<(&str, &str)> = self.iter().filter(|&(k, _)| k != key).collect();
    Self::from_pairs(&pairs).unwrap_or_default()
  }

  #[inline]
  pub fn get(&self, key: &str) -> Option<&str> {
    self.entries.iter().find_map(|&(s, eq, e)| (&self.raw[usize::from(s)..usize::from(eq)] == key).then_some(&self.raw[usize::from(eq) + 1..usize::from(e)]))
  }

  #[inline]
  pub fn len(&self) -> usize {
    self.entries.len()
  }

  #[inline]
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  #[inline]
  pub fn as_str(&self) -> &str {
    &self.raw
  }

  #[inline]
  pub fn iter(&self) -> TraceStateIter<'_> {
    TraceStateIter { raw: &self.raw, entries: &self.entries }
  }

  #[inline]
  pub(crate) fn approx_bytes(&self) -> usize {
    size_of::<Self>().saturating_add(self.raw.len()).saturating_add(self.entries.len().saturating_mul(size_of::<(u16, u16, u16)>()))
  }
}

pub struct TraceStateIter<'a> {
  raw: &'a str,
  entries: &'a [(u16, u16, u16)],
}

impl<'a> Iterator for TraceStateIter<'a> {
  type Item = (&'a str, &'a str);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let (&(s, eq, e), rest) = self.entries.split_first()?;
    self.entries = rest;
    Some((&self.raw[usize::from(s)..usize::from(eq)], &self.raw[usize::from(eq) + 1..usize::from(e)]))
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    (self.entries.len(), Some(self.entries.len()))
  }
}
impl ExactSizeIterator for TraceStateIter<'_> {}

impl<'a> IntoIterator for &'a TraceState {
  type Item = (&'a str, &'a str);
  type IntoIter = TraceStateIter<'a>;

  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}

impl fmt::Display for TraceState {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.raw)
  }
}

impl FromStr for TraceState {
  type Err = &'static str;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s).ok_or("invalid W3C tracestate header")
  }
}

impl Serialize for TraceState {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&self.raw)
  }
}

impl<'de> Deserialize<'de> for TraceState {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct V;
    impl de::Visitor<'_> for V {
      type Value = TraceState;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded W3C tracestate header string")
      }

      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        TraceState::parse(v).ok_or_else(|| E::custom("invalid or oversized W3C tracestate header"))
      }
    }
    deserializer.deserialize_str(V)
  }
}
