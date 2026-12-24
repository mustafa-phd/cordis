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
    match scan_glob(t, raw, true, &mut self.cost)? {
      ScannedGlob::Invalid => {}
      ScannedGlob::Literal(lit) => {
        if let Some(d) = lit.strip_suffix('/').filter(|d| !d.is_empty()) {
          self.dir_literals.insert(d.to_owned());
        }
        self.literals.insert(lit);
      }
      ScannedGlob::Pattern { fg, max_slashes, trail } => {
        if fast_glob::validate(&fg).is_err() {
          return Ok(());
        }
        match max_slashes {
          Some(s) => self.max_pat_depth = self.max_pat_depth.max(s + 1),
          None => self.unbounded_depth = true,
        }
        let pre = fg_globstar_prefix(&fg);
        self.patterns.push((fg, pre, trail));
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

pub(super) fn scan_glob(s: &str, orig: &str, braces: bool, cost: &mut usize) -> FsResult<ScannedGlob> {
  if !s.as_bytes().iter().any(|&b| matches!(b, b'\\' | b'*' | b'?' | b'[') || (braces && b == b'{')) {
    return Ok(ScannedGlob::Literal(s.to_owned()));
  }
  let (b, mut i, mut fg, mut lit) = (s.as_bytes(), 0, String::with_capacity(s.len() + 4), String::with_capacity(s.len()));
  let (mut is_lit, mut dangling, mut unbounded, mut stack, mut slashes, mut trim_lead) = (true, false, false, Vec::<(usize, usize, usize, bool)>::new(), 0usize, braces);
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
        (is_lit, i) = (false, i + 1);
        stack.push((0, 0, 0, trim_lead));
        fg.push('{');
      }
      b',' if braces && !stack.is_empty() => {
        let top = stack.last_mut().expect("non-empty");
        (top.1, top.2, trim_lead, i) = (top.1.max(top.2), 0, top.3, i + 1);
        fg.push(',');
      }
      b'}' if braces => {
        if let Some((child_d, max_alt, cur_alt, _)) = stack.pop() {
          let d = child_d + 1;
          if d > MAX_BRACE_DEPTH {
            return Err(FsError::invalid_path(None, format!("brace depth > {MAX_BRACE_DEPTH} in {orig:?}")));
          }
          let add = max_alt.max(cur_alt);
          match stack.last_mut() {
            Some(p) => (p.0, p.2) = (p.0.max(d), p.2 + add),
            None => slashes += add,
          }
        }
        (trim_lead, i) = (false, i + 1);
        fg.push('}');
      }
      b'{' | b'}' => {
        (trim_lead, i) = (false, i + 1);
        emit(true, byte as char);
      }
      b'*' => {
        let (prev_ok, mut j) = (i == 0 || matches!(b[i - 1], b'/' | b'{' | b','), i);
        (is_lit, trim_lead) = (false, false);
        while j < b.len() && b[j] == b'*' {
          fg.push('*');
          j += 1;
        }
        *cost = cost.saturating_add(j - i - 1);
        unbounded |= j - i == 2 && prev_ok && (j == b.len() || matches!(b[j], b'/' | b'}' | b','));
        i = j;
      }
      b'?' | b'[' => {
        (is_lit, trim_lead, i) = (false, false, i + 1);
        fg.push(byte as char);
      }
      b'/' => {
        match stack.last_mut() {
          Some(top) => top.2 += 1,
          None => slashes += 1,
        }
        emit(false, '/');
        i += 1;
      }
      _ => {
        let c = s[i..].chars().next().expect("valid utf8");
        (trim_lead, i) = (false, i + c.len_utf8());
        emit(false, c);
      }
    }
  }
  if is_lit {
    return Ok(ScannedGlob::Literal(lit));
  }
  if *cost > MAX_EXPANDED {
    return Err(FsError::invalid_path(None, format!("glob {orig:?} exceeds cap {MAX_EXPANDED}")));
  }
  if dangling {
    return Ok(ScannedGlob::Invalid);
  }
  let trail = fg.ends_with('/') || fg.ends_with("/}");
  Ok(ScannedGlob::Pattern { fg, max_slashes: (!unbounded).then_some(slashes), trail })
}
