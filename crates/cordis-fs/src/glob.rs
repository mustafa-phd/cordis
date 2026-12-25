use super::{
  FsError, FsResult,
  path::{FastHashSet, path_prefix_match},
};
const MAX_BRACE_DEPTH: usize = 16;
const MAX_EXPANDED: usize = 4096;

#[inline]
fn has_glob_meta(s: &str) -> bool {
  s.as_bytes().iter().any(|&b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'))
}
#[inline]
fn is_plain_suffix(s: &str) -> bool {
  !s.is_empty() && !s.contains('/') && !has_glob_meta(s)
}

#[derive(Debug, Clone)]
pub(super) enum CompiledGlob {
  /// `**/*<suffix>` where `<suffix>` has no `/` and no glob metacharacters (e.g. `**/*.rs`).
  AnyDepthSuffix(String),
  /// `*<suffix>` where `<suffix>` has no `/` and no glob metacharacters (e.g. `*.lock`).
  RootSuffix(String),
  /// `<prefix>/**` where `<prefix>` has no glob metacharacters (e.g. `src/components/**`).
  PrefixTree(String),
  /// General `fast_glob` pattern with pre-computed literal prefix/suffix fast rejectors.
  General { fg: String, pre: Option<usize>, lit_prefix: String, lit_suffix: String },
}

impl CompiledGlob {
  pub(super) fn compile(fg: String, pre: Option<usize>) -> Self {
    if let Some(rest) = fg.strip_prefix("**/*").filter(|r| is_plain_suffix(r)) {
      return Self::AnyDepthSuffix(rest.to_owned());
    }
    if let Some(rest) = fg.strip_prefix('*').filter(|r| is_plain_suffix(r)) {
      return Self::RootSuffix(rest.to_owned());
    }
    if let Some(k) = pre
      && k > 0
      && !has_glob_meta(&fg[..k])
    {
      return Self::PrefixTree(fg[..k].to_owned());
    }
    let lit_prefix = if !fg.as_bytes().contains(&b'{') {
      let end = fg.as_bytes().iter().position(|&b| matches!(b, b'*' | b'?' | b'[' | b'\\')).unwrap_or(fg.len());
      fg[..end].to_owned()
    } else {
      String::new()
    };
    let lit_suffix = if pre.is_none() && !fg.as_bytes().contains(&b'}') {
      let start = fg.as_bytes().iter().rposition(|&b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'\\')).map_or(0, |p| p + 1);
      let suf = &fg[start..];
      if fg[..start].ends_with("**") { suf.strip_prefix('/').unwrap_or(suf) } else { suf }.to_owned()
    } else {
      String::new()
    };
    Self::General { fg, pre, lit_prefix, lit_suffix }
  }
  #[inline]
  pub(super) fn is_match(&self, p: &str) -> bool {
    match self {
      Self::AnyDepthSuffix(suf) => p.ends_with(suf.as_str()),
      Self::RootSuffix(suf) => !p.as_bytes().contains(&b'/') && p.ends_with(suf.as_str()),
      Self::PrefixTree(pre) => path_prefix_match(pre, p),
      Self::General { fg, pre, lit_prefix, lit_suffix } => {
        if !lit_prefix.is_empty() && !p.starts_with(lit_prefix.as_str()) {
          return false;
        }
        if !lit_suffix.is_empty() && !p.ends_with(lit_suffix.as_str()) {
          return false;
        }
        fast_glob::glob_match(fg, p) || pre.is_some_and(|k| fast_glob::glob_match(&fg[..k], p))
      }
    }
  }
}

#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
  literals: FastHashSet<String>,
  dir_literals: FastHashSet<String>,
  patterns: Vec<(CompiledGlob, bool)>,
  has_trail_patterns: bool,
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
    if (!self.literals.is_empty() && self.literals.contains(n)) || (is_dir && !self.dir_literals.is_empty() && self.dir_literals.contains(n)) {
      return true;
    }
    if self.patterns.iter().any(|(pat, _)| pat.is_match(n)) {
      return true;
    }
    if is_dir && self.has_trail_patterns {
      let mut ws = String::with_capacity(n.len() + 1);
      ws.push_str(n);
      ws.push('/');
      return self.patterns.iter().any(|(pat, trail)| *trail && pat.is_match(&ws));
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
        self.has_trail_patterns |= trail;
        self.patterns.push((CompiledGlob::compile(fg, pre), trail));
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
        emit(matches!(byte, b'{' | b'}'), c);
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
