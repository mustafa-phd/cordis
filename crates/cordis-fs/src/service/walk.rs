use super::{Fs, conf_root, join_child_url, op_ctx};
use crate::{DirEntry, EntryType, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, GlobMatcher, PathInput, Stats, WalkEntry, WalkOptions, error::denied, path::ensure_trailing_slash};
use cordis_core::FastSet as FastHashSet;
use futures_util::stream::{self, BoxStream};
use std::{future::Future, sync::Arc};
use url::Url;

struct WalkFrame<D> {
  dir: D,
  canon: Option<Url>,
  rel: String,
  depth: usize,
}
enum WalkTask<D> {
  Enter(WalkFrame<D>),
  Leave(WalkEntry),
}

pub type WalkInit<P> = (P, Option<u64>, Option<Url>);
pub type WalkSymTarget<P> = (Url, EntryType, P, Option<Stats>);

pub trait WalkBackend {
  type Dir;
  fn child_dir(parent: &Self::Dir, name: &str) -> Self::Dir;
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> impl Future<Output = FsResult<Option<WalkInit<Self::Dir>>>>;
  fn read_dir(&mut self, dir: &Self::Dir, dir_url: &Url, depth: usize) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>>;
  fn stat_child(&self, parent: &Self::Dir, name: &str, url: &Url) -> impl Future<Output = FsResult<Option<Stats>>>;
  fn resolve_symlink(&mut self, parent: &Self::Dir, name: &str, sym_url: &Url) -> impl Future<Output = FsResult<Option<WalkSymTarget<Self::Dir>>>>;
}

#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
pub trait SyncWalkBackend {
  type Dir;
  fn child_dir(parent: &Self::Dir, name: &str) -> Self::Dir;
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> FsResult<Option<WalkInit<Self::Dir>>>;
  fn read_dir(&mut self, dir: &Self::Dir, dir_url: &Url, depth: usize) -> FsResult<Option<Vec<DirEntry>>>;
  fn stat_child(&self, parent: &Self::Dir, name: &str, url: &Url) -> FsResult<Option<Stats>>;
  fn resolve_symlink(&mut self, parent: &Self::Dir, name: &str, sym_url: &Url) -> FsResult<Option<WalkSymTarget<Self::Dir>>>;
}

#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
struct SyncWalkAdapter<'a, B>(&'a mut B);
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
impl<B: SyncWalkBackend> WalkBackend for SyncWalkAdapter<'_, B> {
  type Dir = B::Dir;
  fn child_dir(parent: &Self::Dir, name: &str) -> Self::Dir {
    B::child_dir(parent, name)
  }
  fn init(&mut self, r: &Url, fl: bool, sf: bool) -> impl Future<Output = FsResult<Option<WalkInit<Self::Dir>>>> {
    std::future::ready(self.0.init(r, fl, sf))
  }
  fn read_dir(&mut self, d: &Self::Dir, u: &Url, depth: usize) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready(self.0.read_dir(d, u, depth))
  }
  fn stat_child(&self, p: &Self::Dir, n: &str, u: &Url) -> impl Future<Output = FsResult<Option<Stats>>> {
    std::future::ready(self.0.stat_child(p, n, u))
  }
  fn resolve_symlink(&mut self, p: &Self::Dir, n: &str, u: &Url) -> impl Future<Output = FsResult<Option<WalkSymTarget<Self::Dir>>>> {
    std::future::ready(self.0.resolve_symlink(p, n, u))
  }
}

type FrameDirEntry<P> = (WalkFrame<(P, Url)>, Option<WalkEntry>);

pub struct WalkDriver<P> {
  root_url: Url,
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  policy: Option<Arc<FsPolicy>>,
  stack: Vec<WalkTask<(P, Url)>>,
  frame_dirs: Vec<FrameDirEntry<P>>,
  pending: Vec<DirEntry>,
  cur: Option<WalkFrame<(P, Url)>>,
  rel_buf: String,
  visited: FastHashSet<Url>,
  root_dev: Option<u64>,
  yielded: usize,
  done: bool,
  inited: bool,
}
impl<P> WalkDriver<P> {
  pub fn new(root_url: Url, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>) -> Self {
    Self {
      root_url,
      opts,
      exclude,
      matcher,
      policy,
      stack: Vec::new(),
      frame_dirs: Vec::new(),
      pending: Vec::new(),
      cur: None,
      rel_buf: String::new(),
      visited: FastHashSet::default(),
      root_dev: None,
      yielded: 0,
      done: false,
      inited: false,
    }
  }
  #[cfg(feature = "memory")]
  #[inline]
  pub fn is_done(&self) -> bool {
    self.done
  }
  #[cfg(feature = "memory")]
  #[inline]
  pub fn mark_done(&mut self) {
    self.done = true;
  }
  #[inline]
  fn crosses_fs(&self, dev: Option<u64>) -> bool {
    self.opts.same_file_system && self.root_dev.is_some() && dev.is_some() && dev != self.root_dev
  }
  #[inline]
  fn is_excluded(&self, rel: &str, is_dir: bool) -> bool {
    self.exclude.as_ref().is_some_and(|ex| if is_dir { ex.is_match_dir(rel) } else { ex.is_match(rel) })
  }
  #[inline]
  fn permits_read(&self, url: &Url) -> bool {
    self.policy.as_ref().is_none_or(|p| p.permits(url, FsPermissionSet::READ))
  }
  #[inline]
  fn matches_entry(&self, rel: &str, depth: usize, is_dir: bool) -> bool {
    depth >= self.opts.min_depth && (!is_dir || self.opts.include_dirs) && self.matcher.as_ref().is_none_or(|m| if is_dir { m.is_match_dir(rel) } else { m.is_match(rel) })
  }
  fn visit_canon(&mut self, mut canon: Url) -> Option<Url> {
    ensure_trailing_slash(&mut canon);
    (self.permits_read(&canon) && self.visited.insert(canon.clone())).then_some(canon)
  }
  #[inline]
  fn finish_dir_opt(&mut self, dir: Option<(P, Url)>, url: Option<Url>, canon: Option<Url>, rel: String, depth: usize, stat: Option<Stats>) -> Option<WalkEntry> {
    let Some(dir) = dir else {
      return url.map(|url| WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth, stat });
    };
    let entry = url.map(|url| WalkEntry { url, relative_path: rel.clone(), entry_type: EntryType::Directory, depth, stat });
    let frame = WalkFrame { dir, canon, rel, depth: depth + 1 };
    if self.opts.contents_first && entry.is_some() {
      self.frame_dirs.push((frame, entry));
      return None;
    }
    self.frame_dirs.push((frame, None));
    entry
  }
  pub async fn next_entry<B: WalkBackend<Dir = P>>(&mut self, backend: &mut B) -> FsResult<Option<WalkEntry>> {
    if self.done || self.opts.max_entries.is_some_and(|m| self.yielded >= m) {
      self.done = true;
      return Ok(None);
    }
    if !self.inited {
      self.inited = true;
      let init_res = if !self.permits_read(&self.root_url) {
        Err(denied(&self.root_url, format!("policy denied walk() for {}", self.root_url)))
      } else if self.opts.max_depth == Some(0) {
        Ok(None)
      } else {
        backend.init(&self.root_url, self.opts.follow_symlinks, self.opts.same_file_system).await
      };
      match init_res {
        Ok(Some((start_dir, root_dev, canon))) => {
          self.root_dev = root_dev;
          let canon = canon.and_then(|u| self.visit_canon(u));
          self.stack.push(WalkTask::Enter(WalkFrame { dir: (start_dir, self.root_url.clone()), canon, rel: String::new(), depth: 1 }));
        }
        Ok(None) => return Ok((self.done = true, None).1),
        Err(e) => return Err((self.done = true, e).1),
      }
    }
    loop {
      let Some(DirEntry { name, entry_type: raw_type }) = self.pending.pop() else {
        self.cur = None;
        for (frame, leave) in self.frame_dirs.drain(..).rev() {
          if let Some(e) = leave {
            self.stack.push(WalkTask::Leave(e));
          }
          self.stack.push(WalkTask::Enter(frame));
        }
        match self.stack.pop() {
          None => return Ok((self.done = true, None).1),
          Some(WalkTask::Leave(entry)) => return Ok((self.yielded += 1, Some(entry)).1),
          Some(WalkTask::Enter(frame)) => {
            if let Some(mut entries) = backend.read_dir(&frame.dir.0, &frame.dir.1, frame.depth).await? {
              self.opts.sort.then(|| entries.sort_unstable_by(|a, b| b.name.cmp(&a.name)));
              (self.pending, self.cur) = (entries, Some(frame));
            }
          }
        }
        continue;
      };
      let Some(f) = self.cur.as_ref() else { continue };
      let (is_dir, is_sym, depth, rel_is_name) = (raw_type == EntryType::Directory, raw_type == EntryType::Symlink && self.opts.follow_symlinks, f.depth, f.rel.is_empty());
      if !rel_is_name {
        self.rel_buf.clear();
        self.rel_buf.reserve(f.rel.len() + 1 + name.len());
        self.rel_buf.push_str(&f.rel);
        self.rel_buf.push('/');
        self.rel_buf.push_str(&name);
      }
      let rel_str = if rel_is_name { name.as_str() } else { &self.rel_buf };
      if self.is_excluded(rel_str, is_dir) {
        continue;
      }
      let descend = (is_dir || is_sym) && self.opts.max_depth.is_none_or(|m| depth < m) && (!is_dir || self.matcher.as_ref().is_none_or(|m| m.may_match_descendant(rel_str)));
      let (can_yield, can_yield_dir) = (self.matches_entry(rel_str, depth, is_dir), is_sym && self.matches_entry(rel_str, depth, true));
      if !(descend || can_yield || can_yield_dir || (is_dir && self.opts.follow_symlinks)) {
        continue;
      }
      let entry_url = if is_sym || can_yield || (is_dir && descend) { Some(join_child_url(&f.dir.1, &name)?) } else { None };
      let canon_child = if is_dir
        && self.opts.follow_symlinks
        && let Some(bc) = f.canon.as_ref()
      {
        let Some(c) = self.visit_canon(join_child_url(bc, &name)?) else { continue };
        Some(c)
      } else {
        None
      };
      let Some(parent_dir) = self.cur.as_ref().map(|f| &f.dir.0) else { continue };
      let item = if is_dir {
        let need_stat = (self.opts.stat && can_yield) || (self.opts.same_file_system && self.root_dev.is_some() && descend);
        let st = if need_stat { backend.stat_child(parent_dir, &name, entry_url.as_ref().unwrap_or(&self.root_url)).await? } else { None };
        let next_dir = (descend && !self.crosses_fs(st.as_ref().and_then(|s| s.dev))).then(|| (B::child_dir(parent_dir, &name), entry_url.clone().unwrap_or_else(|| self.root_url.clone())));
        let rel = if rel_is_name { name } else { self.rel_buf.clone() };
        self.finish_dir_opt(next_dir, can_yield.then_some(entry_url).flatten(), canon_child, rel, depth, self.opts.stat.then_some(st).flatten())
      } else if is_sym {
        let sym_url = entry_url.unwrap_or_else(|| self.root_url.clone());
        let (canon, et, target_dir, st_opt) = match backend.resolve_symlink(parent_dir, &name, &sym_url).await {
          Ok(Some(v)) if self.permits_read(&v.0) => v,
          Ok(_) => continue,
          Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
          Err(e) if e.code == FsErrorCode::NotFound => {
            if can_yield {
              let stat = if self.opts.stat { backend.stat_child(parent_dir, &name, &sym_url).await? } else { None };
              let rel = if rel_is_name { name } else { self.rel_buf.clone() };
              self.yielded += 1;
              return Ok(Some(WalkEntry { url: sym_url, relative_path: rel, entry_type: EntryType::Symlink, depth, stat }));
            }
            continue;
          }
          Err(e) => return Err(e),
        };
        let dev = st_opt.as_ref().and_then(|s| s.dev);
        let stat = if self.opts.stat { if let Some(s) = st_opt { Some(s) } else { backend.stat_child(parent_dir, &name, &sym_url).await? } } else { None };
        let rel = if rel_is_name { name } else { self.rel_buf.clone() };
        if et == EntryType::Directory {
          let Some(c) = (!self.is_excluded(&rel, true)).then(|| self.visit_canon(canon)).flatten() else { continue };
          self.finish_dir_opt((descend && !self.crosses_fs(dev)).then_some((target_dir, sym_url.clone())), can_yield_dir.then_some(sym_url), Some(c), rel, depth, stat)
        } else {
          can_yield.then_some(WalkEntry { url: sym_url, relative_path: rel, entry_type: et, depth, stat })
        }
      } else if can_yield {
        let url = entry_url.unwrap_or_else(|| self.root_url.clone());
        let stat = if self.opts.stat { backend.stat_child(parent_dir, &name, &url).await? } else { None };
        let rel = if rel_is_name { name } else { self.rel_buf.clone() };
        Some(WalkEntry { url, relative_path: rel, entry_type: raw_type, depth, stat })
      } else {
        None
      };
      if let Some(entry) = item {
        return Ok((self.yielded += 1, Some(entry)).1);
      }
    }
  }
  #[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
  #[inline]
  pub fn next_entry_sync<B: SyncWalkBackend<Dir = P>>(&mut self, backend: &mut B) -> FsResult<Option<WalkEntry>> {
    let mut adapter = SyncWalkAdapter(backend);
    let fut = std::pin::pin!(self.next_entry(&mut adapter));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.poll(&mut cx) {
      std::task::Poll::Ready(res) => res,
      std::task::Poll::Pending => unreachable!("sync walk backend yielded Pending"),
    }
  }
}

struct FsWalkBackend(Fs);
impl WalkBackend for FsWalkBackend {
  type Dir = ();
  fn child_dir(_parent: &(), _name: &str) {}
  async fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> FsResult<Option<WalkInit<()>>> {
    let dev = if same_fs { self.0.stat(root_url).await.ok().and_then(|s| s.dev) } else { None };
    let canon = if follow_symlinks { Some(self.0.realpath(root_url).await?) } else { None };
    Ok(Some(((), dev, canon)))
  }
  async fn read_dir(&mut self, _: &(), dir_url: &Url, _depth: usize) -> FsResult<Option<Vec<DirEntry>>> {
    let mut d = dir_url.clone();
    ensure_trailing_slash(&mut d);
    match self.0.readdir_all_resolved(d).await {
      Ok(v) => Ok(Some(v)),
      Err(e) if e.code == FsErrorCode::InterceptDenied => Ok(None),
      Err(e) => Err(e),
    }
  }
  async fn stat_child(&self, _: &(), _name: &str, url: &Url) -> FsResult<Option<Stats>> {
    match self.0.lstat(url).await {
      Ok(st) => Ok(Some(st)),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotSupported | FsErrorCode::InterceptDenied) => Ok(None),
      Err(e) => Err(e),
    }
  }
  async fn resolve_symlink(&mut self, _: &(), _name: &str, sym_url: &Url) -> FsResult<Option<WalkSymTarget<()>>> {
    let canon = self.0.realpath(sym_url).await?;
    let st_opt = match self.0.stat(&canon).await {
      Ok(st) => Some(st),
      Err(e) if e.code == FsErrorCode::InterceptDenied => return Ok(None),
      Err(e) if e.code == FsErrorCode::NotFound => None,
      Err(e) => return Err(e),
    };
    let et = st_opt.as_ref().map_or(EntryType::Symlink, |s| s.entry_type);
    Ok(Some((canon, et, (), st_opt)))
  }
}

impl Fs {
  fn walk_stream(&self, root: PathInput, matcher: Option<GlobMatcher>, empty_glob: bool, mut opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    let build = || -> FsResult<BoxStream<'static, FsResult<WalkEntry>>> {
      let root_url = self.resolve_dir(root)?;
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
        if (self.policy.is_none() || root_conf.is_none() || m.provider.capabilities().local_confinement)
          && let Some(stream) = m.provider.walk(root_url.clone(), opts.clone(), exclude.clone(), matcher.clone(), self.policy.clone(), &op_ctx(root_conf))
        {
          return Ok(stream);
        }
      }
      let state = (WalkDriver::new(root_url, opts, exclude, matcher, self.policy.clone()), FsWalkBackend(self.clone()));
      Ok(Box::pin(stream::unfold(state, |(mut d, mut b)| async move { d.next_entry(&mut b).await.transpose().map(|item| (item, (d, b))) })))
    };
    build().unwrap_or_else(|e| Box::pin(stream::once(async move { Err(e) })))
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
