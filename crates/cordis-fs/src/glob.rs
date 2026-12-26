use super::{FsError, FsResult, path::path_prefix_match};
use cordis_core::FastSet as FastHashSet;

const MAX_BRACE_DEPTH: usize = 16;
const MAX_EXPANDED: usize = 4096;

#[inline]
fn has_glob_meta(s: &str) -> bool {
  s.as_bytes().iter().any(|&b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'))
}
#[inline]
fn is_plain_segment(s: &str) -> bool {
  !s.is_empty() && !s.contains('/') && !has_glob_meta(s)
}
#[inline]
fn is_simple_ext(suf: &str) -> bool {
  suf.len() >= 2 && suf.as_bytes()[0] == b'.' && !suf.as_bytes()[1..].contains(&b'.') && is_plain_segment(suf)
}
#[inline]
fn lit_prefix_len(fg: &str) -> usize {
  if fg.as_bytes().contains(&b'{') { 0 } else { fg.as_bytes().iter().position(|&b| matches!(b, b'*' | b'?' | b'[' | b'\\')).unwrap_or(fg.len()) }
}
#[inline]
fn lit_suffix_start(fg: &str, pre: Option<usize>) -> usize {
  if pre.is_some() || fg.as_bytes().contains(&b'}') {
    return fg.len();
  }
  let start = fg.as_bytes().iter().rposition(|&b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'\\')).map_or(0, |p| p + 1);
  if start >= 2 && fg[..start].ends_with("**") && (start == 2 || fg.as_bytes()[start - 3] == b'/') && fg.as_bytes().get(start) == Some(&b'/') { start + 1 } else { start }
}
#[inline]
fn static_dir_prefix(fg: &str) -> Option<&str> {
  let end = fg.as_bytes().iter().position(|&b| matches!(b, b'*' | b'?' | b'[' | b'{' | b'\\')).unwrap_or(fg.len());
  fg[..end].rfind('/').map(|pos| &fg[..pos]).filter(|p| !p.is_empty())
}
pub(super) fn check_cost(cost: usize, orig: &str) -> FsResult<()> {
  if cost > MAX_EXPANDED { Err(FsError::invalid_path(None, format!("glob {orig:?} exceeds cap {MAX_EXPANDED}"))) } else { Ok(()) }
}
fn any_ancestor_match(path: &str, min_len: usize, mut f: impl FnMut(&str) -> bool) -> bool {
  let mut end = path.len();
  while end >= min_len {
    if f(path[..end].trim_start_matches('/')) {
      return true;
    }
    match path[..end].rfind('/') {
      Some(pos) if pos > 0 && pos >= min_len => end = pos,
      _ => break,
    }
  }
  false
}
#[inline(always)]
fn bloom_bit(s: &str) -> u64 {
  let b = s.as_bytes();
  let h = (b[0] as usize) ^ (b[b.len() - 1] as usize).wrapping_mul(7) ^ b.len().wrapping_mul(13);
  1u64 << (h & 63)
}
#[inline]
fn insert_masked(set: &mut Option<FastHashSet<String>>, len_mask: &mut u64, bloom: &mut u64, val: String) {
  *len_mask |= 1u64 << val.len().min(63);
  *bloom |= bloom_bit(&val);
  set.get_or_insert_with(FastHashSet::default).insert(val);
}

#[derive(Debug, Clone)]
pub(super) struct GlobPattern {
  fg: String,
  pre: Option<usize>,
  lit_prefix_len: usize,
  lit_suffix_start: usize,
  trail: bool,
}
impl GlobPattern {
  pub(super) fn compile(fg: String, pre: Option<usize>, trail: bool) -> Option<Self> {
    if fg.as_bytes().iter().any(|&b| matches!(b, b'[' | b']' | b'{' | b'}' | b'\\')) {
      fast_glob::validate(&fg).ok()?;
    }
    let lit_prefix_len = lit_prefix_len(&fg).min(pre.unwrap_or(fg.len()));
    let lit_suffix_start = lit_suffix_start(&fg, pre);
    Some(Self { fg, pre, lit_prefix_len, lit_suffix_start, trail })
  }
  #[inline]
  pub(super) fn is_match(&self, p: &str) -> bool {
    if self.lit_prefix_len > 0 && !p.starts_with(&self.fg[..self.lit_prefix_len]) {
      return false;
    }
    if self.lit_suffix_start < self.fg.len() && !p.ends_with(&self.fg[self.lit_suffix_start..]) {
      return false;
    }
    let suf_len = self.fg.len() - self.lit_suffix_start;
    let mid_seg_prefix = self.lit_prefix_len > 0 && self.fg.as_bytes()[self.lit_prefix_len - 1] != b'/';
    if self.pre.is_none() && p.len() >= self.lit_prefix_len + suf_len {
      match &self.fg[self.lit_prefix_len..self.lit_suffix_start] {
        "**" => return true,
        "**/*" => return !mid_seg_prefix || p.as_bytes()[self.lit_prefix_len..p.len() - suf_len].contains(&b'/'),
        "*" => return !p.as_bytes()[self.lit_prefix_len..p.len() - suf_len].contains(&b'/'),
        _ => {}
      }
    }
    if self.pre.is_none() && self.lit_prefix_len > 0 && !(mid_seg_prefix && self.fg[self.lit_prefix_len..].starts_with("**/")) {
      return fast_glob::glob_match(&self.fg[self.lit_prefix_len..], &p[self.lit_prefix_len..]);
    }
    fast_glob::glob_match(&self.fg, p) || self.pre.is_some_and(|k| fast_glob::glob_match(&self.fg[..k], p))
  }
  pub(super) fn matches_upward(&self, path: &str, min_len: usize) -> bool {
    if self.pre.is_some() { self.is_match(path.trim_start_matches('/')) } else { any_ancestor_match(path, min_len, |s| self.is_match(s)) }
  }
}

fn try_expand_any_depth_exts(fg: &str) -> Option<Vec<String>> {
  let (prefix, rest) = fg.strip_prefix("**/*")?.split_once('{')?;
  let body = rest.strip_suffix('}')?;
  if prefix.contains('/') || has_glob_meta(prefix) || body.is_empty() {
    return None;
  }
  body.split(',').map(|alt| Some(format!("{prefix}{alt}")).filter(|s| is_simple_ext(s))).collect()
}

#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
  literals: Option<FastHashSet<String>>,
  dir_literals: Option<FastHashSet<String>>,
  ext_set: Option<FastHashSet<String>>,
  ext_len_mask: u64,
  ext_bloom: u64,
  any_depth_dirs: Option<FastHashSet<String>>,
  any_depth_dir_len_mask: u64,
  patterns: Vec<GlobPattern>,
  prune_prefixes: Vec<String>,
  prune_disabled: bool,
  has_trail_patterns: bool,
  unbounded_depth: bool,
  max_pat_depth: usize,
  cost: usize,
}
impl GlobMatcher {
  pub fn try_new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> FsResult<Self> {
    let mut m = Self::default();
    raw.into_iter().try_for_each(|r| m.push_raw(r.as_ref(), true))?;
    m.finalize();
    Ok(m)
  }
  pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> Self {
    let mut m = Self::default();
    raw.into_iter().for_each(|r| _ = m.push_raw(r.as_ref(), true));
    m.finalize();
    m
  }
  pub(super) fn push_watch_pattern(&mut self, raw: &str, cost: &mut usize) -> FsResult<()> {
    self.cost = *cost;
    let res = self.push_raw(raw, false);
    *cost = self.cost;
    res
  }
  fn finalize(&mut self) {
    if !self.prune_disabled && self.prune_prefixes.len() > 1 {
      self.prune_prefixes.sort_unstable();
      self.prune_prefixes.dedup();
    }
  }
  #[inline]
  fn record_prune_prefix(&mut self, prefix: Option<&str>) {
    if !self.prune_disabled {
      match prefix {
        Some(p) if !p.is_empty() => self.prune_prefixes.push(p.to_owned()),
        _ => {
          self.prune_disabled = true;
          self.prune_prefixes.clear();
        }
      }
    }
  }
  #[inline]
  pub(crate) fn may_match_descendant(&self, dir_rel: &str) -> bool {
    self.prune_disabled || self.prune_prefixes.iter().any(|pre| path_prefix_match(dir_rel, pre) || path_prefix_match(pre, dir_rel))
  }
  #[inline(always)]
  fn matches_any_depth_dir(&self, n: &str) -> bool {
    if self.any_depth_dir_len_mask == 0 {
      return false;
    }
    let Some(ref dirs) = self.any_depth_dirs else { return false };
    let nb = n.as_bytes();
    let mut seg_start = 0usize;
    for (i, &b) in nb.iter().enumerate() {
      if b == b'/' {
        let seg_len = i - seg_start;
        if seg_len > 0 && (self.any_depth_dir_len_mask & (1u64 << seg_len.min(63))) != 0 && dirs.contains(&n[seg_start..i]) {
          return true;
        }
        seg_start = i + 1;
      }
    }
    let seg_len = nb.len() - seg_start;
    seg_len > 0 && (self.any_depth_dir_len_mask & (1u64 << seg_len.min(63))) != 0 && dirs.contains(&n[seg_start..])
  }
  #[inline(always)]
  fn has_ext(&self, ext: &str) -> bool {
    (self.ext_len_mask & (1u64 << ext.len().min(63))) != 0 && (self.ext_bloom & bloom_bit(ext)) != 0 && self.ext_set.as_ref().is_some_and(|s| s.contains(ext))
  }
  #[inline(always)]
  fn matches_ext(&self, n: &str) -> bool {
    let nb = n.as_bytes();
    let mut i = nb.len();
    while i > 0 {
      i -= 1;
      match nb[i] {
        b'.' => return self.has_ext(&n[i..]),
        b'/' => return false,
        _ => {}
      }
    }
    false
  }
  #[inline]
  fn matches_ext_any_segment(&self, n: &str) -> bool {
    let mut last_dot = usize::MAX;
    for (i, &b) in n.as_bytes().iter().enumerate() {
      if b == b'.' {
        last_dot = i;
      } else if b == b'/' && last_dot != usize::MAX {
        if self.has_ext(&n[last_dot..i]) {
          return true;
        }
        last_dot = usize::MAX;
      }
    }
    last_dot != usize::MAX && self.has_ext(&n[last_dot..])
  }
  fn matches_inner(&self, path: &str, is_dir: bool) -> bool {
    let n = path.trim_start_matches('/');
    if n.is_empty() {
      return false;
    }
    if self.literals.as_ref().is_some_and(|l| l.contains(n)) || (is_dir && self.dir_literals.as_ref().is_some_and(|d| d.contains(n))) {
      return true;
    }
    if (self.ext_len_mask != 0 && self.matches_ext(n)) || self.matches_any_depth_dir(n) {
      return true;
    }
    if self.patterns.iter().any(|pat| pat.is_match(n)) {
      return true;
    }
    is_dir && self.has_trail_patterns && {
      let mut buf = [0u8; 512];
      if n.len() < buf.len() {
        buf[..n.len()].copy_from_slice(n.as_bytes());
        buf[n.len()] = b'/';
        let ws = std::str::from_utf8(&buf[..n.len() + 1]).unwrap_or(n);
        self.patterns.iter().any(|pat| pat.trail && pat.is_match(ws))
      } else {
        let mut ws = String::with_capacity(n.len() + 1);
        ws.push_str(n);
        ws.push('/');
        self.patterns.iter().any(|pat| pat.trail && pat.is_match(&ws))
      }
    }
  }
  pub(super) fn matches_upward(&self, path: &str) -> bool {
    let n = path.trim_start_matches('/');
    if n.is_empty() {
      return false;
    }
    if self.matches_any_depth_dir(n) || (self.ext_len_mask != 0 && self.matches_ext_any_segment(n)) {
      return true;
    }
    if self.literals.is_none() && self.patterns.is_empty() {
      return false;
    }
    any_ancestor_match(n, 1, |s| self.literals.as_ref().is_some_and(|l| l.contains(s)) || self.patterns.iter().any(|p| p.is_match(s)))
  }
  pub fn is_match(&self, path: &str) -> bool {
    self.matches_inner(path, false)
  }
  pub(super) fn is_match_dir(&self, path: &str) -> bool {
    self.matches_inner(path, true)
  }
  pub fn max_depth(&self) -> Option<usize> {
    if self.unbounded_depth {
      return None;
    }
    if self.literals.as_ref().is_none_or(FastHashSet::is_empty) && self.ext_set.is_none() && self.any_depth_dirs.is_none() && self.patterns.is_empty() {
      return Some(0);
    }
    let lit_max = self.literals.as_ref().and_then(|l| l.iter().map(|s| s.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1).max()).unwrap_or(0);
    Some(lit_max.max(self.max_pat_depth))
  }
  fn charge_unbounded(&mut self, raw: &str) -> FsResult<()> {
    self.cost = self.cost.saturating_add(raw.len());
    check_cost(self.cost, raw)?;
    self.unbounded_depth = true;
    self.record_prune_prefix(None);
    Ok(())
  }
  fn push_raw(&mut self, raw: &str, braces: bool) -> FsResult<()> {
    let t = raw.trim_start_matches('/');
    if t.is_empty() {
      self.cost = self.cost.saturating_add(raw.len().max(1));
      return check_cost(self.cost, raw);
    }
    if let Some(suf) = t.strip_prefix("**/*").filter(|r| is_simple_ext(r)) {
      self.charge_unbounded(raw)?;
      insert_masked(&mut self.ext_set, &mut self.ext_len_mask, &mut self.ext_bloom, suf.to_owned());
      return Ok(());
    }
    if let Some(dir) = t.strip_prefix("**/").and_then(|r| r.strip_suffix("/**")).filter(|d| is_plain_segment(d)) {
      self.charge_unbounded(raw)?;
      self.any_depth_dir_len_mask |= 1u64 << dir.len().min(63);
      self.any_depth_dirs.get_or_insert_with(FastHashSet::default).insert(dir.to_owned());
      return Ok(());
    }
    let lead_slashes = raw.len() - t.len();
    if lead_slashes > 0 {
      self.cost = self.cost.saturating_add(lead_slashes);
      check_cost(self.cost, raw)?;
    }
    match scan_glob(t, raw, braces, &mut self.cost)? {
      ScannedGlob::Invalid => {}
      ScannedGlob::Literal(lit) => {
        if let Some(slash) = lit.rfind('/') {
          self.record_prune_prefix(Some(&lit[..slash]));
        }
        if let Some(d) = lit.strip_suffix('/').filter(|d| !d.is_empty()) {
          self.dir_literals.get_or_insert_with(FastHashSet::default).insert(d.to_owned());
        }
        self.literals.get_or_insert_with(FastHashSet::default).insert(lit);
      }
      ScannedGlob::Pattern { fg, max_slashes, trail } => {
        let pre = fg_globstar_prefix(&fg);
        if braces
          && !trail
          && pre.is_none()
          && let Some(expanded) = try_expand_any_depth_exts(&fg)
        {
          self.unbounded_depth = true;
          self.record_prune_prefix(None);
          expanded.into_iter().for_each(|suf| insert_masked(&mut self.ext_set, &mut self.ext_len_mask, &mut self.ext_bloom, suf));
          return Ok(());
        }
        let Some(pat) = GlobPattern::compile(fg, pre, trail) else {
          return Err(FsError::invalid_path(None, format!("invalid glob pattern {raw:?}")));
        };
        match max_slashes {
          Some(s) => self.max_pat_depth = self.max_pat_depth.max(s + 1),
          None => self.unbounded_depth = true,
        }
        if max_slashes != Some(0) {
          self.record_prune_prefix(static_dir_prefix(&pat.fg));
        }
        self.has_trail_patterns |= trail;
        self.patterns.push(pat);
      }
    }
    Ok(())
  }
}

pub(super) enum ScannedGlob {
  Invalid,
  Literal(String),
  Pattern { fg: String, max_slashes: Option<usize>, trail: bool },
}

pub(super) fn fg_globstar_prefix(fg: &str) -> Option<usize> {
  fg.strip_suffix("/**").filter(|p| p.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0).map(|mut p| {
    while let Some(n) = p.strip_suffix("/**") {
      p = n;
    }
    p.len()
  })
}

struct BraceFrame {
  child_d: usize,
  max_alt: usize,
  cur_alt: usize,
  trim_lead: bool,
  sum_alts: usize,
  cur_alt_mult: usize,
}

pub(super) fn scan_glob(s: &str, orig: &str, braces: bool, cost: &mut usize) -> FsResult<ScannedGlob> {
  if !s.as_bytes().iter().any(|&b| matches!(b, b'\\' | b'*' | b'?' | b'[') || (braces && b == b'{')) {
    *cost = cost.saturating_add(s.len().max(1));
    check_cost(*cost, orig)?;
    return Ok(ScannedGlob::Literal(s.to_owned()));
  }
  if cost.saturating_add(s.len()) > MAX_EXPANDED {
    *cost = cost.saturating_add(s.len());
    check_cost(*cost, orig)?;
  }
  let may_be_lit = s.as_bytes().contains(&b'\\');
  let (b, mut i, mut fg, mut lit) = (s.as_bytes(), 0, String::with_capacity(s.len() + 4), if may_be_lit { String::with_capacity(s.len()) } else { String::new() });
  let (mut is_lit, mut dangling, mut unbounded, mut stack, mut slashes, mut trim_lead, mut expanded) = (may_be_lit, false, false, Vec::<BraceFrame>::new(), 0usize, braces, 1usize);
  if b.first() == Some(&b'!') {
    fg.push('\\');
  }
  while i < b.len() {
    *cost = cost.saturating_add(1);
    let byte = b[i];
    if trim_lead && byte == b'/' {
      i += 1;
      continue;
    }
    let mut emit = |esc: bool, c: char| {
      if esc {
        fg.push('\\');
      }
      fg.push(c);
      if is_lit {
        lit.push(c);
      }
    };
    match byte {
      b'\\' => match s[i + 1..].chars().next() {
        Some(n) => {
          trim_lead = false;
          emit(matches!(n, '\\' | '*' | '?' | '[' | ']' | '{' | '}' | ',' | '!'), n);
          i += 1 + n.len_utf8();
        }
        None => (dangling, is_lit, i) = (true, false, i + 1),
      },
      b'{' if braces => {
        if stack.len() >= MAX_BRACE_DEPTH {
          return Err(FsError::invalid_path(None, format!("brace depth > {MAX_BRACE_DEPTH} in {orig:?}")));
        }
        (is_lit, i) = (false, i + 1);
        stack.push(BraceFrame { child_d: 0, max_alt: 0, cur_alt: 0, trim_lead, sum_alts: 0, cur_alt_mult: 1 });
        fg.push('{');
      }
      b',' if braces && !stack.is_empty() => {
        if let Some(top) = stack.last_mut() {
          top.sum_alts = top.sum_alts.saturating_add(top.cur_alt_mult);
          check_cost(top.sum_alts, orig)?;
          (top.max_alt, top.cur_alt, top.cur_alt_mult, trim_lead, i) = (top.max_alt.max(top.cur_alt), 0, 1, top.trim_lead, i + 1);
        }
        fg.push(',');
      }
      b'}' if braces => {
        if let Some(frame) = stack.pop() {
          let d = frame.child_d + 1;
          if d > MAX_BRACE_DEPTH {
            return Err(FsError::invalid_path(None, format!("brace depth > {MAX_BRACE_DEPTH} in {orig:?}")));
          }
          let add = frame.max_alt.max(frame.cur_alt);
          let group_exp = frame.sum_alts.saturating_add(frame.cur_alt_mult);
          match stack.last_mut() {
            Some(p) => {
              p.child_d = p.child_d.max(d);
              p.cur_alt += add;
              p.cur_alt_mult = p.cur_alt_mult.saturating_mul(group_exp);
              check_cost(p.sum_alts.saturating_add(p.cur_alt_mult), orig)?;
            }
            None => {
              slashes += add;
              expanded = expanded.saturating_mul(group_exp);
              check_cost(cost.saturating_add(expanded.saturating_sub(1)), orig)?;
            }
          }
        }
        (trim_lead, i) = (false, i + 1);
        fg.push('}');
      }
      b'*' => {
        let mut j = i;
        (is_lit, trim_lead) = (false, false);
        while j < b.len() && b[j] == b'*' {
          fg.push('*');
          j += 1;
        }
        *cost = cost.saturating_add(j - i - 1);
        unbounded |= j - i >= 2;
        i = j;
      }
      b'?' | b'[' => {
        (is_lit, trim_lead, i) = (false, false, i + 1);
        fg.push(byte as char);
      }
      b'/' => {
        match stack.last_mut() {
          Some(top) => top.cur_alt += 1,
          None => slashes += 1,
        }
        emit(false, '/');
        i += 1;
      }
      _ => {
        let Some(c) = s[i..].chars().next() else { break };
        (trim_lead, i) = (false, i + c.len_utf8());
        emit(matches!(byte, b'{' | b'}'), c);
      }
    }
  }
  if is_lit {
    check_cost(*cost, orig)?;
    return Ok(ScannedGlob::Literal(lit));
  }
  while let Some(frame) = stack.pop() {
    let group_exp = frame.sum_alts.saturating_add(frame.cur_alt_mult);
    expanded = expanded.saturating_mul(group_exp);
  }
  *cost = cost.saturating_add(expanded.saturating_sub(1));
  check_cost(*cost, orig)?;
  if dangling {
    return Ok(ScannedGlob::Invalid);
  }
  let trail = fg.ends_with('/') || fg.ends_with("/}");
  Ok(ScannedGlob::Pattern { fg, max_slashes: (!unbounded).then_some(slashes), trail })
}
