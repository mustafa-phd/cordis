use std::collections::HashMap;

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
impl LoggerType {
  #[cfg(feature = "json")]
  #[inline]
  pub(crate) const fn as_str(self) -> &'static str {
    ["error", "warn", "info", "debug", "trace"][self as usize]
  }
  #[inline]
  pub(crate) const fn pretty_badge(self, ansi: bool) -> &'static str {
    if ansi {
      ["\x1b[1;31m[E]\x1b[0m ", "\x1b[33m[W]\x1b[0m ", "\x1b[32m[I]\x1b[0m ", "\x1b[36m[D]\x1b[0m ", "\x1b[90m[T]\x1b[0m "][self as usize]
    } else {
      ["[E] ", "[W] ", "[I] ", "[D] ", "[T] "][self as usize]
    }
  }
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

#[inline]
pub(crate) const fn level_allows(limit: u8, level: u8) -> bool {
  level < limit.wrapping_add(1)
}

#[inline]
fn fx_hash_bytes(bytes: &[u8]) -> u64 {
  const K: u64 = 0x517c_c1b7_2722_0a95;
  let mut h = bytes.len() as u64;
  let (chunks, rem) = bytes.as_chunks::<8>();
  for chunk in chunks {
    h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(K);
  }
  for &b in rem {
    h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
  }
  h
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PrefixMap {
  entries: Vec<(Box<str>, u8, u8, bool)>,
  max_len: usize,
  len_mask: u64,
  table: Box<[u32]>,
}
impl PartialEq for PrefixMap {
  fn eq(&self, other: &Self) -> bool {
    self.entries == other.entries
  }
}
impl Eq for PrefixMap {}

impl PrefixMap {
  const LINEAR_THRESHOLD: usize = 16;

  #[inline]
  fn make_entry(key: Box<str>, level: u8) -> (Box<str>, u8, u8, bool) {
    let b = key.as_bytes();
    let first = b.first().copied().unwrap_or(0);
    let ends_colon = b.last().copied() == Some(b':');
    (key, level, first, ends_colon)
  }

  pub(crate) fn from_hash_map(map: &HashMap<String, u8>, skip_default: bool) -> Self {
    let mut pm = Self::default();
    pm.entries.reserve(map.len());
    for (k, &v) in map {
      if skip_default && k == "default" {
        continue;
      }
      pm.entries.push(Self::make_entry(k.as_str().into(), v));
    }
    pm.entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    pm.rebuild_meta();
    pm
  }

  fn rebuild_meta(&mut self) {
    self.max_len = 0;
    self.len_mask = 0;
    for (k, _, _, _) in &self.entries {
      let len = k.len();
      if len > self.max_len {
        self.max_len = len;
      }
      if len < 64 {
        self.len_mask |= 1u64 << len;
      }
    }
    if self.entries.len() > Self::LINEAR_THRESHOLD {
      let cap = (self.entries.len() * 2).next_power_of_two();
      let mask = cap - 1;
      let mut table = vec![u32::MAX; cap];
      for (idx, (k, _, _, _)) in self.entries.iter().enumerate() {
        let mut slot = (fx_hash_bytes(k.as_bytes()) as usize) & mask;
        while table[slot] != u32::MAX {
          slot = (slot + 1) & mask;
        }
        table[slot] = idx as u32;
      }
      self.table = table.into_boxed_slice();
    } else {
      self.table = Box::new([]);
    }
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  pub(crate) fn len(&self) -> usize {
    self.entries.len()
  }

  pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, u8)> {
    self.entries.iter().map(|(k, v, _, _)| (k.as_ref(), *v))
  }

  pub(crate) fn insert(&mut self, key: String, level: u8) {
    match self.entries.binary_search_by(|(k, _, _, _)| k.as_ref().cmp(key.as_str())) {
      Ok(idx) => self.entries[idx].1 = level,
      Err(idx) => {
        self.entries.insert(idx, Self::make_entry(key.into_boxed_str(), level));
        self.rebuild_meta();
      }
    }
  }

  pub(crate) fn remove(&mut self, key: &str) -> Option<u8> {
    let idx = self.entries.binary_search_by(|(k, _, _, _)| k.as_ref().cmp(key)).ok()?;
    let (_, old, _, _) = self.entries.remove(idx);
    self.rebuild_meta();
    Some(old)
  }

  #[inline]
  fn get_hashed(&self, key: &str) -> Option<u8> {
    let len = key.len();
    if len < 64 && (self.len_mask & (1u64 << len)) == 0 {
      return None;
    }
    let mask = self.table.len() - 1;
    let mut slot = (fx_hash_bytes(key.as_bytes()) as usize) & mask;
    loop {
      let idx = self.table[slot];
      if idx == u32::MAX {
        return None;
      }
      let (k, v, _, _) = &self.entries[idx as usize];
      if k.as_ref() == key {
        return Some(*v);
      }
      slot = (slot + 1) & mask;
    }
  }

  #[inline]
  pub(crate) fn lookup_prefix(&self, name: &str) -> Option<u8> {
    if self.entries.is_empty() {
      return None;
    }
    let nb = name.as_bytes();
    if self.table.is_empty() {
      let n0 = nb.first().copied().unwrap_or(0);
      let mut best_len = 0usize;
      let mut best = None;
      for (k, lvl, first, ends_colon) in &self.entries {
        if *first != n0 {
          continue;
        }
        let kl = k.len();
        if kl == nb.len() {
          if k.as_bytes() == nb {
            return Some(*lvl);
          }
        } else if kl > best_len && kl < nb.len() && nb[kl] == b':' && !*ends_colon && nb[..kl] == *k.as_bytes() {
          best_len = kl;
          best = Some(*lvl);
        }
      }
      return best;
    }
    let mut cur = if nb.len() <= self.max_len {
      name
    } else {
      let mut cut = self.max_len;
      while cut > 0 && nb[cut] != b':' {
        cut -= 1;
      }
      if cut == 0 {
        return None;
      }
      while cut > 0 && nb[cut - 1] == b':' {
        cut -= 1;
      }
      if cut == 0 {
        return None;
      }
      &name[..cut]
    };
    loop {
      if let Some(level) = self.get_hashed(cur) {
        return Some(level);
      }
      cur = cur.rsplit_once(':')?.0.trim_end_matches(':');
      if cur.is_empty() {
        return None;
      }
    }
  }
}

#[inline]
pub(crate) fn lookup_prefix_with_default(map: &HashMap<String, u8>, name: &str) -> Option<u8> {
  if map.len() <= 8 {
    let nb = name.as_bytes();
    let mut best_len = 0usize;
    let mut best = None;
    let mut default_lvl = None;
    for (k, &lvl) in map {
      let kl = k.len();
      if kl == nb.len() && k.as_bytes() == nb {
        return Some(lvl);
      }
      if kl == 7 && k == "default" {
        default_lvl = Some(lvl);
      }
      if kl > best_len && kl < nb.len() && nb[kl] == b':' && !k.ends_with(':') && nb[..kl] == *k.as_bytes() {
        best_len = kl;
        best = Some(lvl);
      }
    }
    return best.or(default_lvl);
  }
  lookup_prefix(map, name).or_else(|| map.get("default").copied())
}

pub(crate) fn lookup_prefix(map: &HashMap<String, u8>, mut name: &str) -> Option<u8> {
  loop {
    if let Some(&level) = map.get(name) {
      return Some(level);
    }
    name = name.rsplit_once(':')?.0.trim_end_matches(':');
    if name.is_empty() {
      return None;
    }
  }
}

pub(crate) fn env_filter(get: impl Fn(&str) -> Option<String>) -> Option<LogLevelFilter> {
  ["CORDIS_LOG_LEVEL", "LOG_LEVEL", "RUST_LOG"].into_iter().find_map(|k| get(k).and_then(|v| LogLevelFilter::parse(&v)))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogLevelFilter {
  default_level: Option<u8>,
  targets: PrefixMap,
}
impl LogLevelFilter {
  pub fn parse(value: &str) -> Option<Self> {
    Self::parse_strict(value).ok()
  }
  pub fn parse_strict(value: &str) -> Result<Self, String> {
    let (mut f, mut saw) = (Self::default(), false);
    for part in value.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
      saw = true;
      let (t, raw) = part.split_once('=').map_or(("*", part), |(a, b)| (a.trim(), b));
      if t.is_empty() {
        return Err(format!("empty target in {part:?}"));
      }
      let r = raw.trim();
      let lvl = LoggerLevel::parse(r).map(LoggerLevel::as_u8).or_else(|| r.parse::<u8>().ok().filter(|&l| l <= u8::MAX - 2)).ok_or_else(|| format!("invalid level in {part:?}"))?;
      if t == "*" || t.eq_ignore_ascii_case("default") {
        f.default_level = Some(lvl);
      } else {
        f.targets.insert(t.to_owned(), lvl);
      }
    }
    saw.then_some(f).ok_or_else(|| "empty log level filter".into())
  }
  pub const fn default_level(&self) -> Option<u8> {
    self.default_level
  }
  pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
    self.targets.iter()
  }
  pub(crate) fn targets_len(&self) -> usize {
    self.targets.len()
  }
  pub(crate) fn has_targets(&self) -> bool {
    !self.targets.is_empty()
  }
  pub fn set_default_level(&mut self, level: Option<u8>) {
    self.default_level = level;
  }
  pub fn set_target(&mut self, target: impl Into<String>, level: u8) {
    self.targets.insert(target.into(), level);
  }
  pub fn remove_target(&mut self, target: &str) -> Option<u8> {
    self.targets.remove(target)
  }
  #[inline]
  pub fn effective_level(&self, name: &str) -> Option<u8> {
    if self.targets.is_empty() {
      return self.default_level;
    }
    self.targets.lookup_prefix(name).or(self.default_level)
  }
}
