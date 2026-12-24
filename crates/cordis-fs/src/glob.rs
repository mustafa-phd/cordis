use super::{FsError, FsResult};
use std::collections::HashSet;
const MAX_BRACE_DEPTH: usize = 16;
const MAX_EXPANDED: usize = 4096;

#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
  literals: HashSet<String>,
  dir_literals: HashSet<String>,
  patterns: Vec<(String, Option<usize>, bool)>,
  unbounded_depth: bool,
  max_pat_depth: usize,
  cost: usize,
}
impl GlobMatcher {
  pub fn try_new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> FsResult<Self> {
    let mut m = Self::default();
    raw.into_iter().try_for_each(|r| m.push_raw(r.as_ref()))?;
    Ok(m)
  }
  pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> Self {
    let mut m = Self::default();
    raw.into_iter().for_each(|r| _ = m.push_raw(r.as_ref()));
    m
  }
  fn matches_inner(&self, path: &str, is_dir: bool) -> bool {
    let n = path.trim_start_matches('/');
    if n.is_empty() {
      return false;
    }
    if self.literals.contains(n) || (is_dir && self.dir_literals.contains(n)) {
      return true;
    }
    let hit = |(fg, pre, _): &(String, Option<usize>, bool), p: &str| fast_glob::glob_match(fg, p) || pre.is_some_and(|k| fast_glob::glob_match(&fg[..k], p));
    if self.patterns.iter().any(|pat| hit(pat, n)) {
      return true;
    }
    if is_dir && self.patterns.iter().any(|pat| pat.2) {
      let mut ws = String::with_capacity(n.len() + 1);
      ws.push_str(n);
      ws.push('/');
      return self.patterns.iter().any(|pat| pat.2 && hit(pat, &ws));
    }
    false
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
    if self.literals.is_empty() && self.patterns.is_empty() {
      return Some(0);
    }
    let lit_max = self.literals.iter().map(|l| l.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1).max().unwrap_or(0);
    Some(lit_max.max(self.max_pat_depth))
  }
  fn push_raw(&mut self, raw: &str) -> FsResult<()> {
    let t = raw.trim_start_matches('/');
    if t.is_empty() {
      return Ok(());
    }
    if let Some(lit) = as_literal(t, true) {
      if let Some(d) = lit.strip_suffix('/').filter(|d| !d.is_empty()) {
        self.dir_literals.insert(d.to_owned());
      }
      self.literals.insert(lit);
      return Ok(());
    }
    if validate_pat(t, raw, true, &mut self.cost)? {
      return Ok(());
    }
    let norm = normalize_leading(t);
    let fg = to_fast_glob(&norm, true);
    if fast_glob::validate(&fg).is_err() {
      return Ok(());
    }
    match raw_max_slashes(&norm) {
      Some(s) => self.max_pat_depth = self.max_pat_depth.max(s + 1),
      None => self.unbounded_depth = true,
    }
    let pre = fg_globstar_prefix(&fg);
    let trail = norm.ends_with('/') || norm.ends_with("/}");
    self.patterns.push((fg, pre, trail));
    Ok(())
  }
}

pub(super) fn fg_globstar_prefix(fg: &str) -> Option<usize> {
  fg.strip_suffix("/**").filter(|p| p.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0).map(|mut p| {
    while let Some(n) = p.strip_suffix("/**") {
      p = n;
    }
    p.len()
  })
}
pub(super) fn validate_pat(s: &str, orig: &str, braces: bool, cost: &mut usize) -> FsResult<bool> {
  let (b, mut i, mut stack, mut dangling) = (s.as_bytes(), 0, Vec::<usize>::new(), false);
  while i < b.len() {
    *cost = cost.saturating_add(1);
    match b[i] {
      b'\\' => match s[i + 1..].chars().next() {
        Some(c) => i += 1 + c.len_utf8(),
        None => (dangling, i) = (true, i + 1),
      },
      b'{' if braces => (stack.push(0), i += 1).0,
      b'}' if braces => {
        if let Some(child) = stack.pop() {
          let d = child + 1;
          if d > MAX_BRACE_DEPTH {
            return Err(FsError::invalid_path(None, format!("brace depth > {MAX_BRACE_DEPTH} in {orig:?}")));
          }
          stack.last_mut().into_iter().for_each(|p| *p = (*p).max(d));
        }
        i += 1;
      }
      _ => i += s[i..].chars().next().map_or(1, char::len_utf8),
    }
  }
  if *cost > MAX_EXPANDED {
    return Err(FsError::invalid_path(None, format!("glob {orig:?} exceeds cap {MAX_EXPANDED}")));
  }
  Ok(dangling)
}
pub(super) fn to_fast_glob(norm: &str, braces: bool) -> String {
  let (mut out, mut cs) = (String::with_capacity(norm.len() + 4), norm.chars().peekable());
  if cs.peek() == Some(&'!') {
    out.push('\\');
  }
  while let Some(c) = cs.next() {
    match c {
      '\\' => {
        if let Some(n) = cs.next() {
          if matches!(n, '\\' | '*' | '?' | '[' | ']' | '{' | '}' | ',' | '!') {
            out.push('\\');
          }
          out.push(n);
        }
      }
      '{' | '}' if !braces => (out.push('\\'), out.push(c)).0,
      _ => out.push(c),
    }
  }
  out
}
fn find_brace(s: &str) -> Option<(Vec<&str>, usize)> {
  let (b, mut i, mut nest, mut start, mut alts) = (s.as_bytes(), 1, 0usize, 1, Vec::new());
  while i < b.len() {
    match b[i] {
      b'\\' => i = (i + 2).min(b.len()),
      b'{' => (nest, i) = (nest + 1, i + 1),
      b',' if nest == 0 => (alts.push(&s[start..i]), start = i + 1, i += 1).0,
      b'}' if nest == 0 => {
        alts.push(&s[start..i]);
        return Some((alts, i + 1));
      }
      b'}' => (nest, i) = (nest - 1, i + 1),
      _ => i += 1,
    }
  }
  None
}
fn normalize_leading(s: &str) -> String {
  let t = s.trim_start_matches('/');
  if t.starts_with('{')
    && let Some((alts, len)) = find_brace(t)
  {
    return format!("{{{}}}{}", alts.into_iter().map(normalize_leading).collect::<Vec<_>>().join(","), &t[len..]);
  }
  t.to_owned()
}
fn raw_max_slashes(s: &str) -> Option<usize> {
  let (b, mut i, mut slashes) = (s.as_bytes(), 0, 0usize);
  while i < b.len() {
    match b[i] {
      b'\\' => i = (i + 2).min(b.len()),
      b'{' => match find_brace(&s[i..]) {
        Some((alts, len)) => (slashes += alts.into_iter().try_fold(0usize, |m, a| Some(m.max(raw_max_slashes(a)?)))?, i += len).0,
        None => i += 1,
      },
      b'*' => {
        let (ps, mut j) = (i == 0 || b[i - 1] == b'/', i);
        while j < b.len() && b[j] == b'*' {
          j += 1;
        }
        if j - i == 2 && ps && (j == b.len() || b[j] == b'/') {
          return None;
        }
        i = j;
      }
      b'/' => (slashes, i) = (slashes + 1, i + 1),
      _ => i += 1,
    }
  }
  Some(slashes)
}
pub(super) fn as_literal(s: &str, braces: bool) -> Option<String> {
  if !s.as_bytes().contains(&b'\\') {
    return (!s.as_bytes().iter().any(|&b| matches!(b, b'*' | b'?' | b'[') || (braces && b == b'{'))).then(|| s.to_owned());
  }
  let (mut out, mut cs) = (String::with_capacity(s.len()), s.chars());
  while let Some(c) = cs.next() {
    match c {
      '\\' => out.push(cs.next()?),
      '*' | '?' | '[' => return None,
      '{' if braces => return None,
      _ => out.push(c),
    }
  }
  Some(out)
}
