use std::collections::HashMap;

use cordis_integrity::fxhash::FxBuildHasher;
use serde::{Deserialize, Serialize};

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
pub(crate) struct PrefixMap {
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
  pub(crate) fn from_hash_map(map: &HashMap<String, u8>, skip_default: bool) -> Self {
    let entries = map.iter().filter(|(k, _)| !(skip_default && k.as_str() == "default")).map(|(k, &v)| (Box::<str>::from(k.as_str()), v)).collect();
    let mut pm = Self { entries, ..Self::default() };
    pm.recompute_meta();
    pm
  }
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
  pub(crate) fn lookup_prefix(&self, name: &str) -> Option<u8> {
    let (nb, nlen) = (name.as_bytes(), name.len());
    if nlen < self.min_len || (nlen > 0 && !if nb[0] < 128 { (self.first_mask & (1u128 << nb[0])) != 0 } else { self.has_non_ascii }) {
      return None;
    }
    let mut end = if nlen <= self.max_len { nlen } else { rfind_colon_prefix(nb, self.max_len + 1)? };
    while end >= self.min_len {
      if (end >= 64 || (self.len_mask & (1u64 << end)) != 0)
        && let Some(&level) = self.entries.get(&name[..end])
      {
        return Some(level);
      }
      end = rfind_colon_prefix(nb, end)?;
    }
    None
  }
}

pub(crate) fn lookup_prefix_with_default(map: &HashMap<String, u8>, name: &str) -> Option<u8> {
  std::iter::successors(Some(name), |c| c.rsplit_once(':').map(|(p, _)| p.trim_end_matches(':')).filter(|p| !p.is_empty())).find_map(|c| map.get(c).copied()).or_else(|| map.get("default").copied())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogLevelFilter {
  default_level: Option<u8>,
  targets: PrefixMap,
}
impl LogLevelFilter {
  pub fn parse_strict(value: &str) -> Result<Self, String> {
    let (mut f, mut saw) = (Self::default(), false);
    for part in value.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
      saw = true;
      let (t, raw) = part.split_once('=').map_or(("*", part), |(a, b)| (a.trim(), b.trim()));
      if t.is_empty() {
        return Err(format!("empty target in {part:?}"));
      }
      let lvl = LoggerLevel::parse(raw).map(LoggerLevel::as_u8).or_else(|| raw.parse::<u8>().ok().filter(|&l| l <= u8::MAX - 2)).ok_or_else(|| format!("invalid level in {part:?}"))?;
      if t == "*" || t.eq_ignore_ascii_case("default") { f.default_level = Some(lvl) } else { f.set_target(t, lvl) }
    }
    saw.then_some(f).ok_or_else(|| "empty log level filter".into())
  }
  pub fn parse(value: &str) -> Option<Self> {
    Self::parse_strict(value).ok()
  }
  pub const fn default_level(&self) -> Option<u8> {
    self.default_level
  }
  pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
    self.targets.entries.iter().map(|(k, &v)| (k.as_ref(), v))
  }
  pub fn effective_level(&self, name: &str) -> Option<u8> {
    self.targets.lookup_prefix(name).or(self.default_level)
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
