use super::{Fs, conf_root, op_ctx};
use crate::{
  DirEntry, EntryType, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, GlobMatcher, PathInput, WalkEntry, WalkOptions,
  error::{ensure, inv_path},
  path::{FastHashSet, ensure_trailing_slash, is_hierarchical, join_child_url},
};
use futures_util::stream::{self, BoxStream};
use std::sync::Arc;
use url::Url;

pub(crate) struct WalkFrame<D> {
  pub(crate) dir: D,
  pub(crate) canon: Option<Url>,
  pub(crate) rel: String,
  pub(crate) depth: usize,
}
pub(crate) enum WalkTask<D> {
  Enter(WalkFrame<D>),
  Leave(WalkEntry),
}
pub(crate) struct EntryPlan {
  pub(crate) is_dir: bool,
  pub(crate) is_sym: bool,
  pub(crate) depth: usize,
  pub(crate) rel_is_name: bool,
  pub(crate) descend: bool,
  pub(crate) can_yield: bool,
  pub(crate) can_yield_dir: bool,
}
pub(crate) struct WalkCore<D> {
  pub(crate) opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  pub(crate) policy: Option<Arc<FsPolicy>>,
  stack: Vec<WalkTask<D>>,
  frame_dirs: Vec<(WalkFrame<D>, Option<WalkEntry>)>,
  pub(crate) cur: Option<WalkFrame<D>>,
  rel_buf: String,
  visited: FastHashSet<Url>,
  yielded: usize,
  pub(crate) done: bool,
}
impl<D> WalkCore<D> {
  pub(crate) fn new(opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>) -> Self {
    Self { opts, exclude, matcher, policy, stack: Vec::new(), frame_dirs: Vec::new(), cur: None, rel_buf: String::new(), visited: FastHashSet::default(), yielded: 0, done: false }
  }
  #[inline]
  pub(crate) fn check_limit(&mut self) -> bool {
    if self.done || self.opts.max_entries.is_some_and(|m| self.yielded >= m) {
      self.done = true;
      return true;
    }
    false
  }
  pub(crate) fn push_root(&mut self, dir: D, canon: Option<Url>) {
    self.stack.push(WalkTask::Enter(WalkFrame { dir, canon, rel: String::new(), depth: 1 }));
  }
  #[inline]
  pub(crate) fn is_excluded(&self, rel: &str, is_dir: bool) -> bool {
    self.exclude.as_ref().is_some_and(|ex| if is_dir { ex.is_match_dir(rel) } else { ex.is_match(rel) })
  }
  #[inline]
  pub(crate) fn permits_read(&self, url: &Url) -> bool {
    self.policy.as_ref().is_none_or(|p| p.permits(url, FsPermissionSet::READ))
  }
  #[inline]
  fn can_descend(&self, depth: usize) -> bool {
    self.opts.max_depth.is_none_or(|m| depth < m)
  }
  #[inline]
  fn matches_entry(&self, rel: &str, depth: usize, is_dir: bool) -> bool {
    depth >= self.opts.min_depth && (!is_dir || self.opts.include_dirs) && self.matcher.as_ref().is_none_or(|m| if is_dir { m.is_match_dir(rel) } else { m.is_match(rel) })
  }
  pub(crate) fn visit_canon(&mut self, mut canon: Url) -> Option<Url> {
    ensure_trailing_slash(&mut canon);
    (self.permits_read(&canon) && self.visited.insert(canon.clone())).then_some(canon)
  }
  pub(crate) fn visit_dir_canon(&mut self, name: &str) -> FsResult<Option<Option<Url>>> {
    if !self.opts.follow_symlinks {
      return Ok(Some(None));
    }
    let Some(bc) = self.cur.as_ref().and_then(|f| f.canon.as_ref()) else {
      return Ok(Some(None));
    };
    Ok(self.visit_canon(join_child_url(bc, name)?).map(Some))
  }
  #[inline]
  pub(crate) fn plan_entry(&mut self, name: &str, raw_type: EntryType) -> Option<EntryPlan> {
    let f = self.cur.as_ref()?;
    let (is_dir, is_sym, depth) = (raw_type == EntryType::Directory, raw_type == EntryType::Symlink && self.opts.follow_symlinks, f.depth);
    let rel_is_name = f.rel.is_empty();
    if !rel_is_name {
      self.rel_buf.clear();
      self.rel_buf.reserve(f.rel.len() + 1 + name.len());
      self.rel_buf.push_str(&f.rel);
      self.rel_buf.push('/');
      self.rel_buf.push_str(name);
    }
    let rel_str = if rel_is_name { name } else { &self.rel_buf };
    if self.is_excluded(rel_str, is_dir) {
      return None;
    }
    let descend = (is_dir || is_sym) && self.can_descend(depth) && (!is_dir || self.matcher.as_ref().is_none_or(|m| m.may_match_descendant(rel_str)));
    let can_yield = self.matches_entry(rel_str, depth, is_dir);
    let can_yield_dir = is_sym && self.matches_entry(rel_str, depth, true);
    if !descend && !can_yield && !can_yield_dir && !(is_dir && self.opts.follow_symlinks) {
      return None;
    }
    Some(EntryPlan { is_dir, is_sym, depth, rel_is_name, descend, can_yield, can_yield_dir })
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
  #[inline]
  pub(crate) fn rel_str<'a>(&'a self, name: &'a str, rel_is_name: bool) -> &'a str {
    if rel_is_name { name } else { &self.rel_buf }
  }
  #[inline]
  pub(crate) fn take_rel(&self, name: String, rel_is_name: bool) -> String {
    if rel_is_name { name } else { self.rel_buf.clone() }
  }
  #[inline]
  pub(crate) fn finish_dir(&mut self, dir: Option<D>, entry: Option<WalkEntry>, canon: Option<Url>, rel: String, depth: usize) -> Option<WalkEntry> {
    if let Some(dir) = dir {
      let frame = WalkFrame { dir, canon, rel, depth: depth + 1 };
      if self.opts.contents_first && entry.is_some() {
        self.frame_dirs.push((frame, entry));
        return None;
      }
      self.frame_dirs.push((frame, None));
    }
    entry
  }
  #[inline]
  pub(crate) fn yield_entry(&mut self, entry: WalkEntry) -> Option<FsResult<WalkEntry>> {
    self.yielded += 1;
    Some(Ok(entry))
  }
  #[inline]
  pub(crate) fn next_task(&mut self) -> Option<WalkTask<D>> {
    self.cur = None;
    for (frame, leave) in self.frame_dirs.drain(..).rev() {
      if let Some(entry) = leave {
        self.stack.push(WalkTask::Leave(entry));
      }
      self.stack.push(WalkTask::Enter(frame));
    }
    let task = self.stack.pop()?;
    if matches!(task, WalkTask::Leave(_)) {
      self.yielded += 1;
    }
    Some(task)
  }
}

struct WalkState {
  fs: Fs,
  core: WalkCore<Url>,
  pending: Vec<DirEntry>,
  init_root: Option<Url>,
}
impl WalkState {
  fn finish_dir(&mut self, url: Url, canon: Option<Url>, rel: String, depth: usize, descend: bool, yield_dir: bool) -> Option<WalkEntry> {
    if !descend {
      return yield_dir.then_some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth });
    }
    let (mut du, entry) = if yield_dir { (url.clone(), Some(WalkEntry { url, relative_path: rel.clone(), entry_type: EntryType::Directory, depth })) } else { (url, None) };
    ensure_trailing_slash(&mut du);
    self.core.finish_dir(Some(du), entry, canon, rel, depth)
  }
  async fn init_walk(&mut self, root_url: Url) -> FsResult<bool> {
    self.fs.check_policy(&root_url, FsPermissionSet::READ, "walk")?;
    if self.core.opts.max_depth == Some(0) {
      return Ok(false);
    }
    let canon = if self.core.opts.follow_symlinks { self.core.visit_canon(self.fs.realpath(&root_url).await?) } else { None };
    self.core.push_root(root_url, canon);
    Ok(true)
  }
  async fn next_item(&mut self) -> Option<FsResult<WalkEntry>> {
    if self.core.check_limit() {
      return None;
    }
    if let Some(root_url) = self.init_root.take() {
      match self.init_walk(root_url).await {
        Ok(true) => {}
        res => {
          self.core.done = true;
          return res.err().map(Err);
        }
      }
    }
    loop {
      if let Some(DirEntry { name, entry_type: raw_type }) = self.pending.pop() {
        let Some(p) = self.core.plan_entry(&name, raw_type) else { continue };
        let Some(f_url) = self.core.cur.as_ref().map(|f| &f.dir) else { continue };
        let url = match join_child_url(f_url, &name) {
          Ok(u) => u,
          Err(e) => return Some(Err(e)),
        };
        if !self.core.permits_read(&url) {
          continue;
        }
        let canon_child = if p.is_dir {
          match self.core.visit_dir_canon(&name) {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(e) => return Some(Err(e)),
          }
        } else {
          None
        };
        let rel = self.core.take_rel(name, p.rel_is_name);
        let item = if p.is_dir {
          self.finish_dir(url, canon_child, rel, p.depth, p.descend, p.can_yield)
        } else if p.is_sym {
          let canon = match self.fs.realpath(&url).await {
            Ok(c) if self.core.permits_read(&c) => c,
            Ok(_) => continue,
            Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
            Err(e) if e.code == FsErrorCode::NotFound => {
              if p.can_yield {
                return self.core.yield_entry(WalkEntry { url, relative_path: rel, entry_type: EntryType::Symlink, depth: p.depth });
              }
              continue;
            }
            Err(e) => return Some(Err(e)),
          };
          let et = match self.fs.stat(&canon).await {
            Ok(st) => st.entry_type,
            Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
            Err(e) if e.code == FsErrorCode::NotFound => EntryType::Symlink,
            Err(e) => return Some(Err(e)),
          };
          if et == EntryType::Directory {
            let Some(c) = (!self.core.is_excluded(&rel, true)).then(|| self.core.visit_canon(canon)).flatten() else { continue };
            self.finish_dir(url, Some(c), rel, p.depth, p.descend, p.can_yield_dir)
          } else {
            p.can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: et, depth: p.depth })
          }
        } else {
          p.can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: raw_type, depth: p.depth })
        };
        if let Some(entry) = item {
          return self.core.yield_entry(entry);
        }
        continue;
      }
      let frame = match self.core.next_task()? {
        WalkTask::Leave(entry) => return Some(Ok(entry)),
        WalkTask::Enter(frame) => frame,
      };
      if !self.core.permits_read(&frame.dir) {
        continue;
      }
      let mut entries = match self.fs.readdir_all_resolved(frame.dir.clone()).await {
        Ok(v) => v,
        Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
        Err(e) => return Some(Err(e)),
      };
      entries.sort_unstable_by(|a, b| b.name.cmp(&a.name));
      self.pending = entries;
      self.core.cur = Some(frame);
    }
  }
}

impl Fs {
  fn walk_stream(&self, root: PathInput, matcher: Option<GlobMatcher>, empty_glob: bool, mut opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    let build = || -> FsResult<BoxStream<'static, FsResult<WalkEntry>>> {
      let mut root_url = self.resolve(root)?;
      ensure(is_hierarchical(&root_url), || inv_path(&root_url, format!("non-hierarchical {root_url}")))?;
      ensure_trailing_slash(&mut root_url);
      let exclude = (!opts.exclude.is_empty()).then(|| GlobMatcher::try_new(&opts.exclude)).transpose()?;
      if empty_glob {
        self.check_policy(&root_url, FsPermissionSet::READ, "glob")?;
        return Ok(Box::pin(stream::empty()));
      }
      if let Some(md) = matcher.as_ref().and_then(GlobMatcher::max_depth) {
        opts.max_depth = Some(opts.max_depth.map_or(md, |o| o.min(md)));
      }
      if !self.has_submounts(&root_url)
        && let Ok(m) = self.route(&root_url)
        && m.provider.supported_ops().readdir
      {
        let root_conf = conf_root(self.policy.as_deref(), &root_url, &root_url, FsPermissionSet::READ, "walk")?;
        if self.policy.is_none() || root_conf.is_none() || m.provider.capabilities().local_confinement {
          let ctx = op_ctx(root_conf);
          if let Some(stream) = m.provider.walk(root_url.clone(), opts.clone(), exclude.clone(), matcher.clone(), self.policy.clone(), &ctx) {
            return Ok(stream);
          }
        }
      }
      let state = WalkState { fs: self.clone(), core: WalkCore::new(opts, exclude, matcher, self.policy.clone()), pending: Vec::new(), init_root: Some(root_url) };
      Ok(Box::pin(stream::unfold(state, |mut st| async move { st.next_item().await.map(|item| (item, st)) })))
    };
    match build() {
      Ok(stream) => stream,
      Err(e) => Box::pin(stream::once(async move { Err(e) })),
    }
  }
  pub fn walk(&self, root: impl Into<PathInput>) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_with(root, WalkOptions::default())
  }
  pub fn walk_with(&self, root: impl Into<PathInput>, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_stream(root.into(), None, false, opts)
  }
  pub fn glob<I: IntoIterator<Item = S>, S: AsRef<str>>(&self, root: impl Into<PathInput>, patterns: I) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.glob_with(root, patterns, WalkOptions::default())
  }
  pub fn glob_with<I: IntoIterator<Item = S>, S: AsRef<str>>(&self, root: impl Into<PathInput>, patterns: I, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    let mut it = patterns.into_iter().peekable();
    if it.peek().is_none() {
      self.walk_stream(root.into(), None, true, opts)
    } else {
      match GlobMatcher::try_new(it) {
        Ok(m) => self.walk_stream(root.into(), Some(m), false, opts),
        Err(e) => Box::pin(stream::once(async move { Err(e) })),
      }
    }
  }
}
