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
    let (mut rules, mut cost) = (Vec::<FilterRule>::with_capacity(entries.len()), 0usize);
    for entry in entries {
      check_cost(cost.saturating_add(entry.len().max(1)), entry)?;
      let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
      let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
      let (mut base_len, mut base) = (0usize, String::new());
      for &s in &segs {
        let mut sc = cost;
        let lit = if s.as_bytes().iter().any(|&b| matches!(b, b'\\' | b'*' | b'?' | b'[')) {
          match scan_glob(s, s, false, &mut sc) {
            Ok(ScannedGlob::Literal(l)) => std::borrow::Cow::Owned(l),
            _ => break,
          }
        } else {
          std::borrow::Cow::Borrowed(s)
        };
        if !base.is_empty() {
          base.push('/');
        }
        base.push_str(&lit);
        base_len += 1;
      }
      if base_len < segs.len() {
        let joined = segs.join("/");
        cost = cost.saturating_add(entry.len().saturating_sub(joined.len()));
        check_cost(cost, entry)?;
        if base.is_empty() {
          if let Some(FilterRule::RootGroup { matcher, .. }) = rules.last_mut().filter(|r| matches!(r, FilterRule::RootGroup { neg: pn, .. } if *pn == neg)) {
            matcher.push_watch_pattern(&joined, &mut cost)?;
          } else {
            let mut matcher = GlobMatcher::default();
            matcher.push_watch_pattern(&joined, &mut cost)?;
            rules.push(FilterRule::RootGroup { neg, matcher });
          }
          continue;
        }
        let pat = match scan_glob(&joined, entry, false, &mut cost)? {
          ScannedGlob::Pattern { fg, .. } => GlobPattern::compile(fg.clone(), fg_globstar_prefix(&fg), false),
          _ => None,
        };
        rules.push(FilterRule::Scoped { neg, base, pat: Some(pat) });
      } else {
        cost = cost.saturating_add(entry.len().max(1));
        check_cost(cost, entry)?;
        rules.push(FilterRule::Scoped { neg, base, pat: None });
      }
    }
    Ok(Self::Patterns(Arc::new(move |path: &str, is_dir: bool| {
      let best = rules.iter().enumerate().rev().find(|(_, r)| r.matches(path));
      best.is_some_and(|(_, r)| !r.neg()) || (is_dir && rules[best.map_or(0, |(i, _)| i + 1)..].iter().any(|r| !r.neg() && r.dir_overlaps(path)))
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
    match s {
      ".." => _ = segs.pop()?,
      "" | "." => {}
      _ => segs.push(s),
    }
    Some(segs)
  })
}
