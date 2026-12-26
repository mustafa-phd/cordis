use super::{
  FsError, FsResult,
  glob::{GlobMatcher, GlobPattern, ScannedGlob, check_cost, fg_globstar_prefix, scan_glob},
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

enum FilterRule {
  RootGroup { neg: bool, matcher: GlobMatcher },
  Scoped { neg: bool, base: String, pat: Option<Option<GlobPattern>> },
}
impl FilterRule {
  #[inline]
  fn neg(&self) -> bool {
    match self {
      Self::RootGroup { neg, .. } | Self::Scoped { neg, .. } => *neg,
    }
  }
  #[inline]
  fn matches(&self, path: &str) -> bool {
    match self {
      Self::RootGroup { matcher, .. } => matcher.matches_upward(path),
      Self::Scoped { base, pat, .. } => {
        path_prefix_match(base, path)
          && match pat {
            None => true,
            Some(None) => false,
            Some(Some(p)) => p.matches_upward(path, base.len()),
          }
      }
    }
  }
  #[inline]
  fn dir_overlaps(&self, path: &str) -> bool {
    match self {
      Self::RootGroup { .. } => true,
      Self::Scoped { base, .. } => path.is_empty() || path_prefix_match(base, path) || path_prefix_match(path, base),
    }
  }
}

impl CompiledWatchFilter {
  pub fn compile(filter: &WatchFilter) -> FsResult<Self> {
    let entries = match filter {
      WatchFilter::Predicate(p) => return Ok(Self::Predicate(Arc::clone(p))),
      WatchFilter::Patterns(e) => e,
    };
    let mut rules: Vec<FilterRule> = Vec::with_capacity(entries.len());
    let mut cost = 0usize;
    for entry in entries {
      check_cost(cost.saturating_add(entry.len().max(1)), entry)?;
      let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
      let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
      let (mut base_len, mut base) = (0usize, String::new());
      for &s in &segs {
        let mut seg_cost = cost;
        let lit = if !s.as_bytes().iter().any(|&b| matches!(b, b'\\' | b'*' | b'?' | b'[')) {
          std::borrow::Cow::Borrowed(s)
        } else if let Ok(ScannedGlob::Literal(l)) = scan_glob(s, s, false, &mut seg_cost) {
          std::borrow::Cow::Owned(l)
        } else {
          break;
        };
        if !base.is_empty() {
          base.push('/');
        }
        base.push_str(&lit);
        base_len += 1;
      }
      if base.is_empty() && base_len < segs.len() {
        let joined = segs.join("/");
        cost = cost.saturating_add(entry.len().saturating_sub(joined.len()));
        check_cost(cost, entry)?;
        if let Some(FilterRule::RootGroup { neg: pn, matcher }) = rules.last_mut()
          && *pn == neg
        {
          matcher.push_watch_pattern(&joined, &mut cost)?;
        } else {
          let mut matcher = GlobMatcher::default();
          matcher.push_watch_pattern(&joined, &mut cost)?;
          rules.push(FilterRule::RootGroup { neg, matcher });
        }
        continue;
      }
      let pat = if base_len < segs.len() {
        let joined = segs.join("/");
        cost = cost.saturating_add(entry.len().saturating_sub(joined.len()));
        check_cost(cost, entry)?;
        Some(match scan_glob(&joined, entry, false, &mut cost)? {
          ScannedGlob::Pattern { fg, .. } => {
            let pre = fg_globstar_prefix(&fg);
            GlobPattern::compile(fg, pre, false)
          }
          _ => None,
        })
      } else {
        cost = cost.saturating_add(entry.len().max(1));
        check_cost(cost, entry)?;
        None
      };
      rules.push(FilterRule::Scoped { neg, base, pat });
    }
    Ok(Self::Patterns(Arc::new(move |path: &str, is_dir: bool| {
      let best = rules.iter().enumerate().rev().find(|(_, r)| r.matches(path));
      if best.is_some_and(|(_, r)| !r.neg()) {
        return true;
      }
      is_dir && rules[best.map_or(0, |(i, _)| i + 1)..].iter().any(|r| !r.neg() && r.dir_overlaps(path))
    })))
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
