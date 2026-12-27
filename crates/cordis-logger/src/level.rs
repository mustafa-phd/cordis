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
impl LoggerType {
  #[cfg(feature = "json")]
  #[inline]
  pub(crate) const fn as_str(self) -> &'static str {
    ["error", "warn", "info", "debug", "trace"][self as usize]
  }
  #[inline]
  pub(crate) const fn pretty_badge(self, ansi: bool) -> &'static str {
    const ANSI: [&str; 5] = ["\x1b[1;31m[E]\x1b[0m ", "\x1b[33m[W]\x1b[0m ", "\x1b[32m[I]\x1b[0m ", "\x1b[36m[D]\x1b[0m ", "\x1b[90m[T]\x1b[0m "];
    const PLAIN: [&str; 5] = ["[E] ", "[W] ", "[I] ", "[D] ", "[T] "];
    (if ansi { ANSI } else { PLAIN })[self as usize]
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
pub(crate) const fn level_allows(limit: u8, level: u8) -> bool {
  level < limit.wrapping_add(1)
}
#[derive(Debug, Clone, Default)]
pub(crate) struct PrefixMap {
  entries: HashMap<Box<str>, u8, FxBuildHasher>,
  min_len: usize,
  max_len: usize,
  len_mask: u64,
  first_mask: u128,
  has_non_ascii: bool,
}
impl PartialEq for PrefixMap {
  fn eq(&self, other: &Self) -> bool {
    self.entries == other.entries
  }
}
impl Eq for PrefixMap {}
fn skip_colons_back(nb: &[u8], mut p: usize) -> usize {
  while p > 0 && nb[p - 1] == b':' {
    p -= 1;
  }
  p
}
impl PrefixMap {
  pub(crate) fn from_hash_map(map: &HashMap<String, u8>, skip_default: bool) -> Self {
    let entries = map.iter().filter(|(k, _)| !(skip_default && k.as_str() == "default")).map(|(k, &v)| (k.as_str().into(), v)).collect();
    let mut pm = Self { entries, ..Self::default() };
    pm.rebuild_meta();
    pm
  }
  fn rebuild_meta(&mut self) {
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
    if self.entries.is_empty() || nlen < self.min_len || (nlen > 0 && !if nb[0] < 128 { (self.first_mask & (1u128 << nb[0])) != 0 } else { self.has_non_ascii }) {
      return None;
    }
    let mut end = if nlen <= self.max_len { nlen } else { skip_colons_back(nb, nb[..=self.max_len].iter().rposition(|&b| b == b':')?) };
    while end >= self.min_len {
      if (end >= 64 || (self.len_mask & (1u64 << end)) != 0)
        && let Some(&level) = self.entries.get(&name[..end])
      {
        return Some(level);
      }
      end = skip_colons_back(nb, nb[..end].iter().rposition(|&b| b == b':')?);
    }
    None
  }
}
pub(crate) fn lookup_prefix_with_default(map: &HashMap<String, u8>, mut cur: &str) -> Option<u8> {
  loop {
    if let Some(&level) = map.get(cur) {
      return Some(level);
    }
    cur = match cur.rsplit_once(':') {
      Some((p, _)) if !p.trim_end_matches(':').is_empty() => p.trim_end_matches(':'),
      _ => return map.get("default").copied(),
    };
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
      let (t, raw) = part.split_once('=').map_or(("*", part), |(a, b)| (a.trim(), b.trim()));
      if t.is_empty() {
        return Err(format!("empty target in {part:?}"));
      }
      let lvl = LoggerLevel::parse(raw).map(LoggerLevel::as_u8).or_else(|| raw.parse::<u8>().ok().filter(|&l| l <= u8::MAX - 2)).ok_or_else(|| format!("invalid level in {part:?}"))?;
      if t == "*" || t.eq_ignore_ascii_case("default") { f.default_level = Some(lvl) } else { f.set_target(t, lvl) }
    }
    saw.then_some(f).ok_or_else(|| "empty log level filter".into())
  }
  pub const fn default_level(&self) -> Option<u8> {
    self.default_level
  }
  pub fn targets(&self) -> impl Iterator<Item = (&str, u8)> {
    self.targets.entries.iter().map(|(k, v)| (k.as_ref(), *v))
  }
  pub(crate) fn targets_len(&self) -> usize {
    self.targets.entries.len()
  }
  pub fn set_default_level(&mut self, level: Option<u8>) {
    self.default_level = level;
  }
  pub fn set_target(&mut self, target: impl Into<String>, level: u8) {
    if self.targets.entries.insert(target.into().into_boxed_str(), level).is_none() {
      self.targets.rebuild_meta();
    }
  }
  pub fn remove_target(&mut self, target: &str) -> Option<u8> {
    self.targets.entries.remove(target).inspect(|_| self.targets.rebuild_meta())
  }
  #[inline]
  pub fn effective_level(&self, name: &str) -> Option<u8> {
    if self.targets.entries.is_empty() { self.default_level } else { self.targets.lookup_prefix(name).or(self.default_level) }
  }
}
