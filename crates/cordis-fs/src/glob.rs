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

#[inline]
fn has_path_segment(path: &str, seg: &str) -> bool {
  let (pb, sb) = (path.as_bytes(), seg.as_bytes());
  let slen = sb.len();
  if slen == 0 || pb.len() < slen {
    return false;
  }
  let mut seg_start = 0usize;
  for (i, &b) in pb.iter().enumerate() {
    if b == b'/' {
      if i - seg_start == slen && &pb[seg_start..i] == sb {
        return true;
      }
      seg_start = i + 1;
    }
  }
  pb.len() - seg_start == slen && &pb[seg_start..] == sb
}

#[derive(Debug, Clone)]
pub(super) enum CompiledGlob {
  /// `**/*<suffix>` where `<suffix>` has no `/` and no glob metacharacters (e.g. `**/*.rs`).
  AnyDepthSuffix(String),
  /// `*<suffix>` where `<suffix>` has no `/` and no glob metacharacters (e.g. `*.lock`).
  RootSuffix(String),
  /// `<prefix>/**` where `<prefix>` has no glob metacharacters (e.g. `src/components/**`).
  PrefixTree(String),
  /// `**/<dir>/**` where `<dir>` has no `/` and no glob metacharacters (e.g. `**/node_modules/**`).
  AnyDepthDir(String),
  /// `<prefix>/*<suffix>` or `<prefix>/**/*<suffix>` where `<prefix>` has no glob meta and `<suffix>` is plain.
  PrefixSuffix { prefix: String, suffix: String, any_depth: bool },
  /// General `fast_glob` pattern with pre-computed literal prefix/suffix fast rejectors.
  General { fg: String, pre: Option<usize>, lit_prefix: String, lit_suffix: String },
}

fn check_cost(cost: usize, orig: &str) -> FsResult<()> {
  if cost > MAX_EXPANDED { Err(FsError::invalid_path(None, format!("glob {orig:?} exceeds cap {MAX_EXPANDED}"))) } else { Ok(()) }
}
fn charge_cost(cost: &mut usize, delta: usize, orig: &str) -> FsResult<()> {
  *cost = cost.saturating_add(delta);
  check_cost(*cost, orig)
}

impl CompiledGlob {
  fn classify_fast(pat: &str, pre: Option<usize>) -> Option<Self> {
    if let Some(rest) = pat.strip_prefix("**/*").filter(|r| is_plain_suffix(r)) {
      return Some(Self::AnyDepthSuffix(rest.to_owned()));
    }
    if let Some(rest) = pat.strip_prefix('*').filter(|r| is_plain_suffix(r)) {
      return Some(Self::RootSuffix(rest.to_owned()));
    }
    if let Some(k) = pre
      && k > 0
    {
      let head = &pat[..k];
      if !has_glob_meta(head) {
        return Some(Self::PrefixTree(head.to_owned()));
      }
      if let Some(dir) = head.strip_prefix("**/").filter(|d| is_plain_suffix(d)) {
        return Some(Self::AnyDepthDir(dir.to_owned()));
      }
    }
    None
  }
  pub(super) fn compile_validated(fg: String, pre: Option<usize>) -> Option<Self> {
    if let Some(fast) = Self::classify_fast(&fg, pre) {
      return Some(fast);
    }
    if pre.is_none() {
      if let Some((p, s)) = fg.split_once("/**/*")
        && !p.is_empty()
        && !has_glob_meta(p)
        && is_plain_suffix(s)
      {
        return Some(Self::PrefixSuffix { prefix: p.to_owned(), suffix: s.to_owned(), any_depth: true });
      }
      if let Some((p, s)) = fg.split_once("/*")
        && !p.is_empty()
        && !has_glob_meta(p)
        && is_plain_suffix(s)
      {
        return Some(Self::PrefixSuffix { prefix: p.to_owned(), suffix: s.to_owned(), any_depth: false });
      }
    }
    if fast_glob::validate(&fg).is_err() {
      return None;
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
    Some(Self::General { fg, pre, lit_prefix, lit_suffix })
  }
  #[inline]
  pub(super) fn is_match(&self, p: &str) -> bool {
    match self {
      Self::AnyDepthSuffix(suf) => p.ends_with(suf.as_str()),
      Self::RootSuffix(suf) => !p.as_bytes().contains(&b'/') && p.ends_with(suf.as_str()),
      Self::PrefixTree(pre) => path_prefix_match(pre, p),
      Self::AnyDepthDir(dir) => has_path_segment(p, dir),
      Self::PrefixSuffix { prefix, suffix, any_depth } => {
        p.len() >= prefix.len() + 1 + suffix.len()
          && p.starts_with(prefix.as_str())
          && p.as_bytes()[prefix.len()] == b'/'
          && (*any_depth || !p.as_bytes()[prefix.len() + 1..].contains(&b'/'))
          && p.ends_with(suffix.as_str())
      }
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

#[inline]
fn is_simple_ext(suf: &str) -> bool {
  suf.len() >= 2 && suf.as_bytes()[0] == b'.' && !suf.as_bytes()[1..].contains(&b'.')
}

fn try_expand_any_depth_braces(fg: &str) -> Option<Vec<String>> {
  let rest = fg.strip_prefix("**/*")?;
  let open = rest.find('{')?;
  let body = rest[open + 1..].strip_suffix('}')?;
  let prefix = &rest[..open];
  if prefix.contains('/') || has_glob_meta(prefix) || body.is_empty() {
    return None;
  }
  let mut out = Vec::new();
  for alt in body.split(',') {
    if alt.is_empty() || alt.contains('/') || has_glob_meta(alt) {
      return None;
    }
    let mut s = String::with_capacity(prefix.len() + alt.len());
    s.push_str(prefix);
    s.push_str(alt);
    out.push(s);
  }
  Some(out)
}

#[derive(Debug, Clone)]
pub struct GlobMatcher {
  literals: Option<FastHashSet<String>>,
  dir_literals: Option<FastHashSet<String>>,
  ext_suffixes: Vec<String>,
  ext_set: Option<FastHashSet<String>>,
  ext_len_mask: u64,
  any_depth_dirs: Option<FastHashSet<String>>,
  any_depth_dir_len_mask: u64,
  patterns: Vec<(CompiledGlob, bool)>,
  prune_prefixes: Option<Vec<String>>,
  has_trail_patterns: bool,
  unbounded_depth: bool,
  max_pat_depth: usize,
  cost: usize,
}
impl Default for GlobMatcher {
  fn default() -> Self {
    Self {
      literals: None,
      dir_literals: None,
      ext_suffixes: Vec::new(),
      ext_set: None,
      ext_len_mask: 0,
      any_depth_dirs: None,
      any_depth_dir_len_mask: 0,
      patterns: Vec::new(),
      prune_prefixes: Some(Vec::new()),
      has_trail_patterns: false,
      unbounded_depth: false,
      max_pat_depth: 0,
      cost: 0,
    }
  }
}
impl GlobMatcher {
  pub fn try_new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> FsResult<Self> {
    let mut m = Self::default();
    raw.into_iter().try_for_each(|r| m.push_raw(r.as_ref()))?;
    m.finalize();
    Ok(m)
  }
  pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> Self {
    let mut m = Self::default();
    raw.into_iter().for_each(|r| _ = m.push_raw(r.as_ref()));
    m.finalize();
    m
  }
  fn finalize(&mut self) {
    if self.ext_suffixes.len() > 1 {
      self.ext_suffixes.sort_unstable();
      self.ext_suffixes.dedup();
    }
    if self.ext_suffixes.len() > 6 {
      self.ext_set = Some(self.ext_suffixes.iter().cloned().collect());
    }
    if let Some(ref mut prefixes) = self.prune_prefixes
      && prefixes.len() > 1
    {
      prefixes.sort_unstable();
      prefixes.dedup();
    }
  }
  #[inline]
  fn record_prune_prefix(&mut self, prefix: Option<&str>) {
    if let Some(ref mut prefixes) = self.prune_prefixes {
      match prefix {
        Some(p) if !p.is_empty() => prefixes.push(p.to_owned()),
        _ => self.prune_prefixes = None,
      }
    }
  }
  #[inline]
  pub(crate) fn may_match_descendant(&self, dir_rel: &str) -> bool {
    let Some(ref prefixes) = self.prune_prefixes else { return true };
    prefixes.iter().any(|pre| path_prefix_match(dir_rel, pre) || path_prefix_match(pre, dir_rel))
  }
  fn matches_inner(&self, path: &str, is_dir: bool) -> bool {
    let n = path.trim_start_matches('/');
    if n.is_empty() {
      return false;
    }
    if self.literals.as_ref().is_some_and(|l| l.contains(n)) || (is_dir && self.dir_literals.as_ref().is_some_and(|d| d.contains(n))) {
      return true;
    }
    let nb = n.as_bytes();
    if self.ext_len_mask != 0 {
      let mut i = nb.len();
      while i > 0 {
        i -= 1;
        match nb[i] {
          b'.' => {
            let ext = &n[i..];
            let bit = 1u64 << ext.len().min(63);
            if (self.ext_len_mask & bit) != 0 {
              let matched = match &self.ext_set {
                Some(set) => set.contains(ext),
                None => self.ext_suffixes.iter().any(|e| e.as_str() == ext),
              };
              if matched {
                return true;
              }
            }
            break;
          }
          b'/' => break,
          _ => {}
        }
      }
    }
    if let Some(ref dirs) = self.any_depth_dirs {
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
      if seg_len > 0 && (self.any_depth_dir_len_mask & (1u64 << seg_len.min(63))) != 0 && dirs.contains(&n[seg_start..]) {
        return true;
      }
    }
    if self.patterns.iter().any(|(pat, _)| pat.is_match(n)) {
      return true;
    }
    if is_dir && self.has_trail_patterns {
      if nb.len() < 512 {
        let mut buf = [0u8; 512];
        buf[..nb.len()].copy_from_slice(nb);
        buf[nb.len()] = b'/';
        if let Ok(ws) = std::str::from_utf8(&buf[..nb.len() + 1]) {
          return self.patterns.iter().any(|(pat, trail)| *trail && pat.is_match(ws));
        }
      }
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
    if self.literals.as_ref().is_none_or(FastHashSet::is_empty) && self.ext_suffixes.is_empty() && self.any_depth_dirs.is_none() && self.patterns.is_empty() {
      return Some(0);
    }
    let lit_max = self.literals.as_ref().and_then(|l| l.iter().map(|s| s.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1).max()).unwrap_or(0);
    Some(lit_max.max(self.max_pat_depth))
  }
  fn push_any_depth_suffix(&mut self, suf: String) {
    self.prune_prefixes = None;
    if is_simple_ext(&suf) {
      self.ext_len_mask |= 1u64 << suf.len().min(63);
      self.ext_suffixes.push(suf);
    } else {
      self.patterns.push((CompiledGlob::AnyDepthSuffix(suf), false));
    }
  }
  fn push_any_depth_dir(&mut self, dir: String) {
    self.prune_prefixes = None;
    self.any_depth_dir_len_mask |= 1u64 << dir.len().min(63);
    self.any_depth_dirs.get_or_insert_with(FastHashSet::default).insert(dir);
  }
  fn push_raw(&mut self, raw: &str) -> FsResult<()> {
    let t = raw.trim_start_matches('/');
    if t.is_empty() {
      return Ok(());
    }
    let pre = t.strip_suffix("/**").filter(|h| !h.is_empty()).map(str::len);
    if let Some(fast) = CompiledGlob::classify_fast(t, pre) {
      charge_cost(&mut self.cost, t.len(), raw)?;
      match fast {
        CompiledGlob::AnyDepthSuffix(suf) => {
          self.unbounded_depth = true;
          self.push_any_depth_suffix(suf);
        }
        CompiledGlob::RootSuffix(_) => {
          self.max_pat_depth = self.max_pat_depth.max(1);
          self.patterns.push((fast, false));
        }
        CompiledGlob::PrefixTree(ref p) => {
          self.unbounded_depth = true;
          self.record_prune_prefix(Some(p));
          self.patterns.push((fast, false));
        }
        CompiledGlob::AnyDepthDir(dir) => {
          self.unbounded_depth = true;
          self.push_any_depth_dir(dir);
        }
        _ => unreachable!(),
      }
      return Ok(());
    }
    match scan_glob(t, raw, true, &mut self.cost)? {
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
        if !trail
          && pre.is_none()
          && let Some(expanded) = try_expand_any_depth_braces(&fg)
        {
          match max_slashes {
            Some(s) => self.max_pat_depth = self.max_pat_depth.max(s + 1),
            None => self.unbounded_depth = true,
          }
          for suf in expanded {
            self.push_any_depth_suffix(suf);
          }
          return Ok(());
        }
        let Some(compiled) = CompiledGlob::compile_validated(fg, pre) else {
          return Ok(());
        };
        match max_slashes {
          Some(s) => self.max_pat_depth = self.max_pat_depth.max(s + 1),
          None => self.unbounded_depth = true,
        }
        self.has_trail_patterns |= trail;
        match compiled {
          CompiledGlob::AnyDepthSuffix(suf) if !trail => self.push_any_depth_suffix(suf),
          CompiledGlob::AnyDepthDir(dir) if !trail => self.push_any_depth_dir(dir),
          CompiledGlob::PrefixTree(ref p) => {
            self.record_prune_prefix(Some(p));
            self.patterns.push((compiled, trail));
          }
          CompiledGlob::PrefixSuffix { ref prefix, .. } => {
            self.record_prune_prefix(Some(prefix));
            self.patterns.push((compiled, trail));
          }
          CompiledGlob::RootSuffix(_) => {
            self.patterns.push((compiled, trail));
          }
          CompiledGlob::General { ref lit_prefix, .. } => {
            let pre_opt = lit_prefix.rfind('/').map(|pos| &lit_prefix[..pos]).filter(|p| !p.is_empty());
            self.record_prune_prefix(pre_opt);
            self.patterns.push((compiled, trail));
          }
          compiled => {
            self.prune_prefixes = None;
            self.patterns.push((compiled, trail));
          }
        }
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
  let may_be_lit = s.as_bytes().contains(&b'\\');
  let (b, mut i, mut fg, mut lit) = (s.as_bytes(), 0, String::with_capacity(s.len() + 4), if may_be_lit { String::with_capacity(s.len()) } else { String::new() });
  let (mut is_lit, mut dangling, mut unbounded, mut stack, mut slashes, mut trim_lead) = (may_be_lit, false, false, Vec::<(usize, usize, usize, bool)>::new(), 0usize, braces);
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
        if let Some(top) = stack.last_mut() {
          (top.1, top.2, trim_lead, i) = (top.1.max(top.2), 0, top.3, i + 1);
        }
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
        let Some(c) = s[i..].chars().next() else { break };
        (trim_lead, i) = (false, i + c.len_utf8());
        emit(matches!(byte, b'{' | b'}'), c);
      }
    }
  }
  if is_lit {
    return Ok(ScannedGlob::Literal(lit));
  }
  check_cost(*cost, orig)?;
  if dangling {
    return Ok(ScannedGlob::Invalid);
  }
  let trail = fg.ends_with('/') || fg.ends_with("/}");
  Ok(ScannedGlob::Pattern { fg, max_slashes: (!unbounded).then_some(slashes), trail })
}
