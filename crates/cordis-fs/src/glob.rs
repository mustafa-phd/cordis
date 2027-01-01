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
  1u64 << (((b[0] as usize) ^ (b[b.len() - 1] as usize).wrapping_mul(7) ^ b.len().wrapping_mul(13)) & 63)
}

#[derive(Debug, Clone, Default)]
struct MaskedSet {
  set: Option<FastHashSet<String>>,
  len_mask: u64,
  bloom: u64,
}
impl MaskedSet {
  #[inline]
  fn is_empty(&self) -> bool {
    self.len_mask == 0
  }
  #[inline]
  fn insert(&mut self, val: String) {
    self.len_mask |= 1u64 << val.len().min(63);
    self.bloom |= bloom_bit(&val);
    self.set.get_or_insert_with(FastHashSet::default).insert(val);
  }
  #[inline(always)]
  fn contains(&self, s: &str) -> bool {
    (self.len_mask & (1u64 << s.len().min(63))) != 0 && (self.bloom & bloom_bit(s)) != 0 && self.set.as_ref().is_some_and(|m| m.contains(s))
  }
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
    let lit_prefix_len = (if fg.as_bytes().contains(&b'{') { 0 } else { fg.as_bytes().iter().position(|&b| matches!(b, b'*' | b'?' | b'[' | b'\\')).unwrap_or(fg.len()) }).min(pre.unwrap_or(fg.len()));
    let lit_suffix_start = if pre.is_some() || fg.as_bytes().contains(&b'}') {
      fg.len()
    } else {
      let s = fg.as_bytes().iter().rposition(|&b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'\\')).map_or(0, |p| p + 1);
      if s >= 2 && fg[..s].ends_with("**") && (s == 2 || fg.as_bytes()[s - 3] == b'/') && fg.as_bytes().get(s) == Some(&b'/') { s + 1 } else { s }
    };
    Some(Self { fg, pre, lit_prefix_len, lit_suffix_start, trail })
  }
  #[inline]
  fn is_match(&self, p: &str) -> bool {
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

#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
  literals: Option<FastHashSet<String>>,
  dir_literals: Option<FastHashSet<String>>,
  exts: MaskedSet,
  any_depth_dirs: MaskedSet,
  patterns: Vec<GlobPattern>,
  prune_prefixes: Vec<String>,
  prune_disabled: bool,
  has_trail_patterns: bool,
  unbounded_depth: bool,
  any_depth_parents_only: bool,
  max_pat_depth: usize,
  cost: usize,
}
impl GlobMatcher {
  fn finalize_prune(mut self) -> Self {
    if !self.prune_disabled && self.prune_prefixes.len() > 1 {
      self.prune_prefixes.sort_unstable();
      self.prune_prefixes.dedup();
    }
    self
  }
  pub fn try_new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> FsResult<Self> {
    let mut m = Self::default();
    raw.into_iter().try_for_each(|r| m.push_raw(r.as_ref(), true, false))?;
    Ok(m.finalize_prune())
  }
  pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> Self {
    let mut m = Self::default();
    raw.into_iter().for_each(|r| _ = m.push_raw(r.as_ref(), true, false));
    m.finalize_prune()
  }
  pub(super) fn push_watch_pattern(&mut self, raw: &str, cost: &mut usize) -> FsResult<()> {
    self.cost = *cost;
    let res = self.push_raw(raw, false, false);
    *cost = self.cost;
    res
  }
  pub(crate) fn push_gitignore_pattern(&mut self, raw: &str) -> FsResult<()> {
    self.cost = 0;
    self.push_raw(raw, false, true)
  }
  #[inline]
  fn record_prune_prefix(&mut self, prefix: Option<&str>) {
    if !self.prune_disabled {
      match prefix {
        Some(p) if !p.is_empty() => self.prune_prefixes.push(p.to_owned()),
        _ => (self.prune_disabled = true, self.prune_prefixes.clear()).0,
      }
    }
  }
  #[inline]
  pub(crate) fn may_match_descendant(&self, dir_rel: &str) -> bool {
    self.prune_disabled || self.prune_prefixes.iter().any(|pre| path_prefix_match(dir_rel, pre) || path_prefix_match(pre, dir_rel))
  }
  #[inline(always)]
  fn matches_any_depth_dir(&self, n: &str) -> bool {
    if self.any_depth_dirs.is_empty() {
      return false;
    }
    let segs = if self.any_depth_parents_only {
      let Some((p, _)) = n.trim_end_matches('/').rsplit_once('/') else { return false };
      p
    } else {
      n
    };
    segs.split('/').any(|s| !s.is_empty() && self.any_depth_dirs.contains(s))
  }
  #[inline(always)]
  fn matches_ext(&self, n: &str) -> bool {
    let nb = n.as_bytes();
    let mut i = nb.len();
    while i > 0 {
      i -= 1;
      match nb[i] {
        b'.' => return self.exts.contains(&n[i..]),
        b'/' => return false,
        _ => {}
      }
    }
    false
  }
  fn matches_inner(&self, path: &str, is_dir: bool) -> bool {
    let n = path.trim_start_matches('/');
    if n.is_empty() {
      return false;
    }
    if self.literals.as_ref().is_some_and(|l| l.contains(n))
      || (is_dir && self.dir_literals.as_ref().is_some_and(|d| d.contains(n)))
      || (!self.exts.is_empty() && self.matches_ext(n))
      || self.matches_any_depth_dir(n)
      || self.patterns.iter().any(|pat| pat.is_match(n))
    {
      return true;
    }
    is_dir && self.has_trail_patterns && {
      let mut buf = [0u8; 512];
      let owned;
      let ws = if n.len() < 512 {
        (buf[..n.len()].copy_from_slice(n.as_bytes()), buf[n.len()] = b'/', std::str::from_utf8(&buf[..n.len() + 1]).unwrap_or(n)).2
      } else {
        owned = format!("{n}/");
        &owned
      };
      self.patterns.iter().any(|pat| pat.trail && pat.is_match(ws))
    }
  }
  pub(super) fn matches_upward(&self, path: &str) -> bool {
    let n = path.trim_start_matches('/');
    if n.is_empty() {
      return false;
    }
    if self.matches_any_depth_dir(n) || (!self.exts.is_empty() && n.split('/').any(|seg| self.matches_ext(seg))) {
      return true;
    }
    (self.literals.is_some() || !self.patterns.is_empty()) && any_ancestor_match(n, 1, |s| self.literals.as_ref().is_some_and(|l| l.contains(s)) || self.patterns.iter().any(|p| p.is_match(s)))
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
    if self.literals.as_ref().is_none_or(FastHashSet::is_empty) && self.exts.is_empty() && self.any_depth_dirs.is_empty() && self.patterns.is_empty() {
      return Some(0);
    }
    Some(self.literals.as_ref().and_then(|l| l.iter().map(|s| s.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1).max()).unwrap_or(0).max(self.max_pat_depth))
  }
  fn charge_unbounded(&mut self, raw: &str) -> FsResult<()> {
    self.cost = self.cost.saturating_add(raw.len());
    check_cost(self.cost, raw)?;
    self.unbounded_depth = true;
    self.record_prune_prefix(None);
    Ok(())
  }
  fn push_raw(&mut self, raw: &str, braces: bool, descendant_only: bool) -> FsResult<()> {
    let t = raw.trim_start_matches('/');
    if t.is_empty() {
      self.cost = self.cost.saturating_add(raw.len().max(1));
      return check_cost(self.cost, raw);
    }
    if let Some(suf) = t.strip_prefix("**/*").filter(|r| is_simple_ext(r)) {
      return self.charge_unbounded(raw).map(|()| self.exts.insert(suf.to_owned()));
    }
    if let Some(mut dir) = t.strip_prefix("**/").and_then(|r| r.strip_suffix("/**")) {
      while let Some(next) = dir.strip_suffix("/**") {
        dir = next;
      }
      if is_plain_segment(dir) {
        self.any_depth_parents_only = descendant_only;
        return self.charge_unbounded(raw).map(|()| self.any_depth_dirs.insert(dir.to_owned()));
      }
    }
    let lead = raw.len() - t.len();
    if lead > 0 {
      self.cost = self.cost.saturating_add(lead);
      check_cost(self.cost, raw)?;
    }
    match scan_glob(t, raw, braces, &mut self.cost)? {
      ScannedGlob::Invalid => {}
      ScannedGlob::Literal(lit) => {
        if let Some(s) = lit.rfind('/') {
          self.record_prune_prefix(Some(&lit[..s]));
        }
        lit.strip_suffix('/').filter(|d| !d.is_empty()).map(|d| self.dir_literals.get_or_insert_with(FastHashSet::default).insert(d.to_owned()));
        self.literals.get_or_insert_with(FastHashSet::default).insert(lit);
      }
      ScannedGlob::Pattern { mut fg, max_slashes, trail } => {
        if descendant_only {
          while let Some(prefix) = fg.strip_suffix("/**/**")
            && prefix.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0
          {
            fg.truncate(fg.len() - 3);
          }
        }
        let pre = (!descendant_only).then(|| fg_globstar_prefix(&fg)).flatten();
        if braces
          && !trail
          && pre.is_none()
          && let Some((prefix, body)) = fg.strip_prefix("**/*").and_then(|r| r.split_once('{')).and_then(|(p, r)| r.strip_suffix('}').map(|b| (p, b)))
          && !prefix.contains('/')
          && !has_glob_meta(prefix)
          && !body.is_empty()
          && let Some(expanded) = body.split(',').map(|alt| Some(format!("{prefix}{alt}")).filter(|s| is_simple_ext(s))).collect::<Option<Vec<_>>>()
        {
          self.unbounded_depth = true;
          self.record_prune_prefix(None);
          expanded.into_iter().for_each(|suf| self.exts.insert(suf));
          return Ok(());
        }
        let pat = GlobPattern::compile(fg, pre, trail).ok_or_else(|| FsError::invalid_path(None, format!("invalid glob pattern {raw:?}")))?;
        match max_slashes {
          Some(s) => self.max_pat_depth = self.max_pat_depth.max(s + 1),
          None => self.unbounded_depth = true,
        }
        if max_slashes != Some(0) {
          let end = pat.fg.as_bytes().iter().position(|&b| matches!(b, b'*' | b'?' | b'[' | b'{' | b'\\')).unwrap_or(pat.fg.len());
          self.record_prune_prefix(pat.fg[..end].rfind('/').map(|pos| &pat.fg[..pos]).filter(|p| !p.is_empty()));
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

#[derive(Default)]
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
  check_cost(cost.saturating_add(s.len()), orig)?;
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
          (trim_lead, i) = (false, i + 1 + n.len_utf8());
          emit(matches!(n, '\\' | '*' | '?' | '[' | ']' | '{' | '}' | ',' | '!'), n);
        }
        None => (dangling, is_lit, i) = (true, false, i + 1),
      },
      b'{' if braces => {
        crate::error::ensure(stack.len() < MAX_BRACE_DEPTH, || FsError::invalid_path(None, format!("brace depth > {MAX_BRACE_DEPTH} in {orig:?}")))?;
        (is_lit, i) = (false, i + 1);
        stack.push(BraceFrame { trim_lead, cur_alt_mult: 1, ..BraceFrame::default() });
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
          crate::error::ensure(d <= MAX_BRACE_DEPTH, || FsError::invalid_path(None, format!("brace depth > {MAX_BRACE_DEPTH} in {orig:?}")))?;
          let (add, group_exp) = (frame.max_alt.max(frame.cur_alt), frame.sum_alts.saturating_add(frame.cur_alt_mult));
          match stack.last_mut() {
            Some(p) => {
              (p.child_d, p.cur_alt, p.cur_alt_mult) = (p.child_d.max(d), p.cur_alt + add, p.cur_alt_mult.saturating_mul(group_exp));
              check_cost(p.sum_alts.saturating_add(p.cur_alt_mult), orig)?;
            }
            None => {
              (slashes, expanded) = (slashes + add, expanded.saturating_mul(group_exp));
              check_cost(cost.saturating_add(expanded.saturating_sub(1)), orig)?;
            }
          }
        }
        (trim_lead, i) = (false, i + 1);
        emit(false, '}');
      }
      b'*' => {
        let j = b[i..].iter().position(|&c| c != b'*').map_or(b.len(), |k| i + k);
        (0..j - i).for_each(|_| fg.push('*'));
        (*cost, is_lit, trim_lead, unbounded, i) = (cost.saturating_add(j - i - 1), false, false, unbounded || j - i >= 2, j);
      }
      b'?' | b'[' => {
        (is_lit, trim_lead, i) = (false, false, i + 1);
        fg.push(byte as char);
      }
      b'/' => {
        *stack.last_mut().map_or(&mut slashes, |t| &mut t.cur_alt) += 1;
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
    expanded = expanded.saturating_mul(frame.sum_alts.saturating_add(frame.cur_alt_mult));
  }
  *cost = cost.saturating_add(expanded.saturating_sub(1));
  check_cost(*cost, orig)?;
  Ok(if dangling { ScannedGlob::Invalid } else { ScannedGlob::Pattern { trail: fg.ends_with('/') || fg.ends_with("/}"), fg, max_slashes: (!unbounded).then_some(slashes) } })
}
