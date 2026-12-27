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
enum WalkStep<D> {
  Done,
  Yield(WalkEntry),
  EnterDir(WalkFrame<D>),
  Entry { name: String, raw_type: EntryType, plan: EntryPlan },
}
struct EntryPlan {
  is_dir: bool,
  is_sym: bool,
  depth: usize,
  rel_is_name: bool,
  descend: bool,
  can_yield: bool,
  can_yield_dir: bool,
}
struct WalkCore<D> {
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  policy: Option<Arc<FsPolicy>>,
  stack: Vec<WalkTask<D>>,
  frame_dirs: Vec<(WalkFrame<D>, Option<WalkEntry>)>,
  pending: Vec<DirEntry>,
  cur: Option<WalkFrame<D>>,
  rel_buf: String,
  visited: FastHashSet<Url>,
  root_dev: Option<u64>,
  yielded: usize,
  done: bool,
}
impl<D> WalkCore<D> {
  fn new(opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>) -> Self {
    Self {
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
    }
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
  fn plan_entry(&mut self, name: &str, raw_type: EntryType) -> Option<EntryPlan> {
    let f = self.cur.as_ref()?;
    let (is_dir, is_sym, depth, rel_is_name) = (raw_type == EntryType::Directory, raw_type == EntryType::Symlink && self.opts.follow_symlinks, f.depth, f.rel.is_empty());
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
    let descend = (is_dir || is_sym) && self.opts.max_depth.is_none_or(|m| depth < m) && (!is_dir || self.matcher.as_ref().is_none_or(|m| m.may_match_descendant(rel_str)));
    let (can_yield, can_yield_dir) = (self.matches_entry(rel_str, depth, is_dir), is_sym && self.matches_entry(rel_str, depth, true));
    (descend || can_yield || can_yield_dir || (is_dir && self.opts.follow_symlinks)).then_some(EntryPlan { is_dir, is_sym, depth, rel_is_name, descend, can_yield, can_yield_dir })
  }
  #[inline]
  fn finish_dir_opt(&mut self, dir: Option<D>, url: Option<Url>, canon: Option<Url>, rel: String, depth: usize, stat: Option<Stats>) -> Option<WalkEntry> {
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
  #[inline]
  fn next_step(&mut self) -> WalkStep<D> {
    loop {
      if let Some(DirEntry { name, entry_type: raw_type }) = self.pending.pop() {
        if let Some(plan) = self.plan_entry(&name, raw_type) {
          return WalkStep::Entry { name, raw_type, plan };
        }
        continue;
      }
      self.cur = None;
      for (frame, leave) in self.frame_dirs.drain(..).rev() {
        if let Some(entry) = leave {
          self.stack.push(WalkTask::Leave(entry));
        }
        self.stack.push(WalkTask::Enter(frame));
      }
      return match self.stack.pop() {
        None => WalkStep::Done,
        Some(WalkTask::Leave(entry)) => {
          self.yielded += 1;
          WalkStep::Yield(entry)
        }
        Some(WalkTask::Enter(frame)) => WalkStep::EnterDir(frame),
      };
    }
  }
}

pub type WalkInit<P> = (P, Option<u64>, Option<Url>);
pub type WalkSymTarget<P> = (Url, EntryType, P, Option<Stats>);

pub trait WalkBackend {
  type Path: Default;
  fn join_path(parent: &Self::Path, name: &str) -> Self::Path;
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> impl Future<Output = FsResult<Option<WalkInit<Self::Path>>>>;
  fn read_dir(&mut self, dir: &Self::Path, dir_url: &Url) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>>;
  fn stat_opt(&self, path: &Self::Path, url: &Url) -> impl Future<Output = FsResult<Option<Stats>>>;
  fn resolve_symlink(&mut self, path: &Self::Path, sym_url: &Url) -> impl Future<Output = FsResult<Option<WalkSymTarget<Self::Path>>>>;
}

#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
pub trait SyncWalkBackend {
  type Path: Default;
  fn join_path(parent: &Self::Path, name: &str) -> Self::Path;
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> FsResult<Option<WalkInit<Self::Path>>>;
  fn read_dir(&mut self, dir: &Self::Path, dir_url: &Url) -> FsResult<Option<Vec<DirEntry>>>;
  fn stat_opt(&self, path: &Self::Path, url: &Url) -> FsResult<Option<Stats>>;
  fn resolve_symlink(&mut self, path: &Self::Path, sym_url: &Url) -> FsResult<Option<WalkSymTarget<Self::Path>>>;
}

#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
struct SyncWalkAdapter<'a, B>(&'a mut B);
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
impl<B: SyncWalkBackend> WalkBackend for SyncWalkAdapter<'_, B> {
  type Path = B::Path;
  fn join_path(parent: &Self::Path, name: &str) -> Self::Path {
    B::join_path(parent, name)
  }
  fn init(&mut self, r: &Url, fl: bool, sf: bool) -> impl Future<Output = FsResult<Option<WalkInit<Self::Path>>>> {
    std::future::ready(self.0.init(r, fl, sf))
  }
  fn read_dir(&mut self, d: &Self::Path, u: &Url) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready(self.0.read_dir(d, u))
  }
  fn stat_opt(&self, p: &Self::Path, u: &Url) -> impl Future<Output = FsResult<Option<Stats>>> {
    std::future::ready(self.0.stat_opt(p, u))
  }
  fn resolve_symlink(&mut self, p: &Self::Path, u: &Url) -> impl Future<Output = FsResult<Option<WalkSymTarget<Self::Path>>>> {
    std::future::ready(self.0.resolve_symlink(p, u))
  }
}

pub struct WalkDriver<P: Default> {
  root_url: Url,
  core: WalkCore<(P, Url)>,
  inited: bool,
}
impl<P: Default> WalkDriver<P> {
  pub fn new(root_url: Url, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>) -> Self {
    Self { root_url, core: WalkCore::new(opts, exclude, matcher, policy), inited: false }
  }
  #[cfg(feature = "memory")]
  #[inline]
  pub fn is_done(&self) -> bool {
    self.core.done
  }
  #[cfg(feature = "memory")]
  #[inline]
  pub fn mark_done(&mut self) {
    self.core.done = true;
  }
  pub async fn next_entry<B: WalkBackend<Path = P>>(&mut self, backend: &mut B) -> FsResult<Option<WalkEntry>> {
    if self.core.done || self.core.opts.max_entries.is_some_and(|m| self.core.yielded >= m) {
      self.core.done = true;
      return Ok(None);
    }
    if !self.inited {
      self.inited = true;
      let init_res = if !self.core.permits_read(&self.root_url) {
        Err(denied(&self.root_url, format!("policy denied walk() for {}", self.root_url)))
      } else if self.core.opts.max_depth == Some(0) {
        Ok(None)
      } else {
        backend.init(&self.root_url, self.core.opts.follow_symlinks, self.core.opts.same_file_system).await
      };
      match init_res {
        Ok(Some((start_path, root_dev, canon))) => {
          self.core.root_dev = root_dev;
          let canon = canon.and_then(|u| self.core.visit_canon(u));
          self.core.stack.push(WalkTask::Enter(WalkFrame { dir: (start_path, self.root_url.clone()), canon, rel: String::new(), depth: 1 }));
        }
        Ok(None) => {
          self.core.done = true;
          return Ok(None);
        }
        Err(e) => {
          self.core.done = true;
          return Err(e);
        }
      }
    }
    loop {
      match self.core.next_step() {
        WalkStep::Done => {
          self.core.done = true;
          return Ok(None);
        }
        WalkStep::Yield(entry) => return Ok(Some(entry)),
        WalkStep::EnterDir(frame) => {
          if self.core.policy.is_some() {
            let mut dir_url = frame.dir.1.clone();
            ensure_trailing_slash(&mut dir_url);
            if !self.core.permits_read(&dir_url) {
              continue;
            }
          }
          if let Some(mut entries) = backend.read_dir(&frame.dir.0, &frame.dir.1).await? {
            if self.core.opts.sort {
              entries.sort_unstable_by(|a, b| b.name.cmp(&a.name));
            }
            (self.core.pending, self.core.cur) = (entries, Some(frame));
          }
        }
        WalkStep::Entry { name, raw_type, plan: p } => {
          let Some((parent_path, parent_url)) = self.core.cur.as_ref().map(|f| (&f.dir.0, &f.dir.1)) else { continue };
          let need_url = self.core.policy.is_some() || p.is_sym || p.can_yield || (p.is_dir && p.descend);
          let entry_url = need_url.then(|| join_child_url(parent_url, &name)).transpose()?;
          if entry_url.as_ref().is_some_and(|u| self.core.policy.is_some() && !self.core.permits_read(u)) {
            continue;
          }
          let child_path = (p.is_dir || p.is_sym || self.core.opts.stat).then(|| B::join_path(parent_path, &name));
          let canon_child = if p.is_dir
            && self.core.opts.follow_symlinks
            && let Some(bc) = self.core.cur.as_ref().and_then(|f| f.canon.as_ref())
          {
            let Some(c) = self.core.visit_canon(join_child_url(bc, &name)?) else { continue };
            Some(c)
          } else {
            None
          };
          let rel = if p.rel_is_name { name } else { self.core.rel_buf.clone() };
          let item = if p.is_dir {
            let cp = child_path.unwrap_or_default();
            let need_stat = (self.core.opts.stat && p.can_yield) || (self.core.opts.same_file_system && self.core.root_dev.is_some() && p.descend);
            let st = if need_stat { backend.stat_opt(&cp, entry_url.as_ref().unwrap_or(&self.root_url)).await? } else { None };
            let descend = p.descend && !self.core.crosses_fs(st.as_ref().and_then(|s| s.dev));
            let next_dir = descend.then(|| (cp, entry_url.clone().unwrap_or_else(|| self.root_url.clone())));
            self.core.finish_dir_opt(next_dir, p.can_yield.then_some(entry_url).flatten(), canon_child, rel, p.depth, self.core.opts.stat.then_some(st).flatten())
          } else if p.is_sym {
            let (cp, sym_url) = (child_path.unwrap_or_default(), entry_url.unwrap_or_else(|| self.root_url.clone()));
            let (canon, et, target_path, st_opt) = match backend.resolve_symlink(&cp, &sym_url).await {
              Ok(Some(v)) if self.core.permits_read(&v.0) => v,
              Ok(_) => continue,
              Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
              Err(e) if e.code == FsErrorCode::NotFound => {
                if p.can_yield {
                  let stat = if self.core.opts.stat { backend.stat_opt(&cp, &sym_url).await? } else { None };
                  self.core.yielded += 1;
                  return Ok(Some(WalkEntry { url: sym_url, relative_path: rel, entry_type: EntryType::Symlink, depth: p.depth, stat }));
                }
                continue;
              }
              Err(e) => return Err(e),
            };
            let dev = st_opt.as_ref().and_then(|s| s.dev);
            let stat = if self.core.opts.stat {
              match st_opt {
                Some(s) => Some(s),
                None => backend.stat_opt(&cp, &sym_url).await?,
              }
            } else {
              None
            };
            if et == EntryType::Directory {
              let Some(c) = (!self.core.is_excluded(&rel, true)).then(|| self.core.visit_canon(canon)).flatten() else { continue };
              let descend = p.descend && !self.core.crosses_fs(dev);
              self.core.finish_dir_opt(descend.then_some((target_path, sym_url.clone())), p.can_yield_dir.then_some(sym_url), Some(c), rel, p.depth, stat)
            } else {
              p.can_yield.then_some(WalkEntry { url: sym_url, relative_path: rel, entry_type: et, depth: p.depth, stat })
            }
          } else if p.can_yield {
            let url = entry_url.unwrap_or_else(|| self.root_url.clone());
            let stat = if let Some(ref cp) = child_path { backend.stat_opt(cp, &url).await? } else { None };
            Some(WalkEntry { url, relative_path: rel, entry_type: raw_type, depth: p.depth, stat })
          } else {
            None
          };
          if let Some(entry) = item {
            self.core.yielded += 1;
            return Ok(Some(entry));
          }
        }
      }
    }
  }
  #[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
  #[inline]
  pub fn next_entry_sync<B: SyncWalkBackend<Path = P>>(&mut self, backend: &mut B) -> FsResult<Option<WalkEntry>> {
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
  type Path = ();
  fn join_path(_parent: &(), _name: &str) {}
  async fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> FsResult<Option<WalkInit<()>>> {
    let dev = if same_fs { self.0.stat(root_url).await.ok().and_then(|s| s.dev) } else { None };
    let canon = if follow_symlinks { Some(self.0.realpath(root_url).await?) } else { None };
    Ok(Some(((), dev, canon)))
  }
  async fn read_dir(&mut self, _: &(), dir_url: &Url) -> FsResult<Option<Vec<DirEntry>>> {
    let mut d = dir_url.clone();
    ensure_trailing_slash(&mut d);
    match self.0.readdir_all_resolved(d).await {
      Ok(v) => Ok(Some(v)),
      Err(e) if e.code == FsErrorCode::InterceptDenied => Ok(None),
      Err(e) => Err(e),
    }
  }
  async fn stat_opt(&self, _: &(), url: &Url) -> FsResult<Option<Stats>> {
    match self.0.lstat(url).await {
      Ok(st) => Ok(Some(st)),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotSupported | FsErrorCode::InterceptDenied) => Ok(None),
      Err(e) => Err(e),
    }
  }
  async fn resolve_symlink(&mut self, _: &(), sym_url: &Url) -> FsResult<Option<WalkSymTarget<()>>> {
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
