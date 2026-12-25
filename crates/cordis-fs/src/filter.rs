use super::{
  FsError, FsResult,
  glob::{CompiledGlob, ScannedGlob, fg_globstar_prefix, scan_glob},
  path::path_prefix_match,
};
use std::sync::Arc;
pub type FilterPredicate = Arc<dyn Fn(&str, bool) -> bool + Send + Sync>;
#[derive(Clone)]
pub enum WatchFilter {
  Patterns(Vec<String>),
  Predicate(FilterPredicate),
}
impl std::fmt::Debug for WatchFilter {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Patterns(p) => f.debug_tuple("Patterns").field(p).finish(),
      Self::Predicate(_) => f.write_str("Predicate(<fn>)"),
    }
  }
}
pub enum CompiledWatchFilter {
  Patterns(FilterPredicate),
  Predicate(FilterPredicate),
}
impl CompiledWatchFilter {
  pub fn compile(filter: &WatchFilter) -> FsResult<Self> {
    let WatchFilter::Patterns(entries) = filter else {
      return Ok(match filter {
        WatchFilter::Predicate(p) => Self::Predicate(Arc::clone(p)),
        _ => unreachable!(),
      });
    };
    let mut rules = Vec::with_capacity(entries.len());
    for entry in entries {
      let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
      let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
      let mut base_len = 0usize;
      let mut base = String::new();
      for &s in &segs {
        if !s.as_bytes().iter().any(|&b| matches!(b, b'\\' | b'*' | b'?' | b'[')) {
          if !base.is_empty() {
            base.push('/');
          }
          base.push_str(s);
          base_len += 1;
        } else if let Ok(ScannedGlob::Literal(l)) = scan_glob(s, s, false, &mut 0) {
          if !base.is_empty() {
            base.push('/');
          }
          base.push_str(&l);
          base_len += 1;
        } else {
          break;
        }
      }
      let pat = if base_len < segs.len() {
        let joined = segs.join("/");
        let compiled = match scan_glob(&joined, &joined, false, &mut 0)? {
          ScannedGlob::Pattern { fg, .. } => {
            let pre = fg_globstar_prefix(&fg);
            CompiledGlob::compile_validated(fg, pre)
          }
          _ => None,
        };
        Some(compiled)
      } else {
        None
      };
      rules.push((neg, base, pat));
    }
    let pred: FilterPredicate = Arc::new(move |path: &str, is_dir: bool| {
      let best = rules.iter().enumerate().rev().find(|(_, (_, base, pat))| {
        path_prefix_match(base, path)
          && match pat {
            None => true,
            Some(None) => false,
            Some(Some(compiled)) => matches_upward(compiled, path, base.len()),
          }
      });
      if best.is_some_and(|(_, (neg, _, _))| !*neg) {
        return true;
      }
      if !is_dir {
        return false;
      }
      let min_idx = best.map_or(0, |(i, _)| i + 1);
      rules[min_idx..].iter().any(|(neg, base, _)| !*neg && (path.is_empty() || path_prefix_match(base, path) || path_prefix_match(path, base)))
    });
    Ok(Self::Patterns(pred))
  }
  pub fn may_match(&self, rel: &str) -> bool {
    match self {
      Self::Patterns(p) => p(rel, true),
      Self::Predicate(_) => true,
    }
  }
  pub fn matches(&self, rel: &str, is_dir: bool) -> bool {
    match self {
      Self::Patterns(p) => p(rel, is_dir),
      Self::Predicate(p) => rel.match_indices('/').all(|(i, _)| p(&rel[..i], true)) && p(rel, is_dir),
    }
  }
}
fn norm_rel(raw: &str) -> Option<Vec<&str>> {
  (!raw.starts_with('/')).then_some(())?;
  raw.split('/').try_fold(Vec::new(), |mut segs, s| {
    if s == ".." {
      segs.pop()?;
    } else if !s.is_empty() && s != "." {
      segs.push(s);
    }
    Some(segs)
  })
}
fn matches_upward(compiled: &CompiledGlob, path: &str, min_len: usize) -> bool {
  let trimmed = path.trim_start_matches('/');
  match compiled {
    CompiledGlob::PrefixTree(_) | CompiledGlob::AnyDepthDir(_) => return compiled.is_match(trimmed),
    CompiledGlob::AnyDepthSuffix(suf) => {
      let (tb, sb) = (trimmed.as_bytes(), suf.as_bytes());
      let slen = sb.len();
      if slen == 0 || tb.len() < slen {
        return false;
      }
      if tb.ends_with(sb) {
        return true;
      }
      let last = sb[slen - 1];
      let mut i = slen;
      while i < tb.len() {
        if tb[i] == b'/' && tb[i - 1] == last && tb[i - slen..i] == *sb {
          return true;
        }
        i += 1;
      }
      return false;
    }
    _ => {}
  }
  let mut end = path.len();
  while end >= min_len {
    let slice = path[..end].trim_start_matches('/');
    if compiled.is_match(slice) {
      return true;
    }
    match path[..end].rfind('/') {
      Some(pos) if pos > 0 && pos >= min_len => end = pos,
      _ => break,
    }
  }
  false
}
