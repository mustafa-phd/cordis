use super::{Fs, conf_root, join_child_url, op_ctx};
use crate::{
  DirEntry, EntryType, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, GlobMatcher, PathInput, Stats, WalkEntry, WalkFilterEntry, WalkOptions, error::denied, path::ensure_trailing_slash,
};
use cordis_core::FastSet as FastHashSet;
use futures_util::stream::{self, BoxStream};
use std::{future::Future, sync::Arc};
use url::Url;

pub(crate) const MAX_GITIGNORE_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct GitignoreGroup {
  neg: bool,
  base_any: Option<GlobMatcher>,
  base_dir: Option<GlobMatcher>,
  path_any: Option<GlobMatcher>,
  path_dir: Option<GlobMatcher>,
}
impl GitignoreGroup {
  #[inline]
  fn matches(&self, name: &str, sub_rel: &str, is_dir: bool) -> bool {
    self.base_any.as_ref().is_some_and(|m| m.is_match(name))
      || (is_dir && self.base_dir.as_ref().is_some_and(|m| m.is_match(name)))
      || self.path_any.as_ref().is_some_and(|m| m.is_match(sub_rel))
      || (is_dir && self.path_dir.as_ref().is_some_and(|m| m.is_match(sub_rel)))
  }
}

struct GitignoreLayer {
  groups: Vec<GitignoreGroup>,
}
impl GitignoreLayer {
  fn parse(content: &str) -> Option<Self> {
    let mut groups: Vec<GitignoreGroup> = Vec::new();
    for raw_line in content.lines() {
      let mut line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
      while let Some(prefix) = line.strip_suffix(' ') {
        if prefix.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1 {
          break;
        }
        line = prefix;
      }
      if line.is_empty() || line.starts_with('#') {
        continue;
      }
      let (neg, mut pat) = line.strip_prefix('!').map_or((false, line), |rest| (true, rest));
      let dir_only = pat.ends_with('/') && pat.strip_suffix('/').is_some_and(|p| p.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0);
      if dir_only {
        pat = &pat[..pat.len() - 1];
      }
      if pat.is_empty() {
        continue;
      }
      let anchored = pat.contains('/');
      let pat = pat.strip_prefix('/').unwrap_or(pat);
      if pat.is_empty() {
        continue;
      }
      let ext_pat;
      let compiled = if !anchored
        && let Some(suf) = pat.strip_prefix('*')
        && suf.len() >= 2
        && suf.as_bytes()[0] == b'.'
        && !suf.as_bytes()[1..].contains(&b'.')
        && !suf.as_bytes().iter().any(|&b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'))
      {
        ext_pat = format!("**/{pat}");
        ext_pat.as_str()
      } else {
        pat
      };
      if groups.last().is_none_or(|g| g.neg != neg) {
        groups.push(GitignoreGroup { neg, ..Default::default() });
      }
      let g = groups.last_mut().expect("group pushed");
      let slot = match (anchored, dir_only) {
        (false, false) => &mut g.base_any,
        (false, true) => &mut g.base_dir,
        (true, false) => &mut g.path_any,
        (true, true) => &mut g.path_dir,
      };
      let _ = slot.get_or_insert_with(GlobMatcher::default).push_gitignore_pattern(compiled);
    }
    (!groups.is_empty()).then_some(Self { groups })
  }
  #[inline]
  fn matches(&self, name: &str, sub_rel: &str, is_dir: bool) -> Option<bool> {
    self.groups.iter().rev().find(|g| g.matches(name, sub_rel, is_dir)).map(|g| !g.neg)
  }
}

struct IgnoreChain {
  parent: Option<Arc<IgnoreChain>>,
  prefix_len: usize,
  layer: GitignoreLayer,
}
impl IgnoreChain {
  #[inline]
  fn is_ignored(&self, name: &str, rel: &str, is_dir: bool) -> bool {
    let mut cur = Some(self);
    while let Some(node) = cur {
      let sub_rel = if node.prefix_len == 0 { rel } else { rel.get(node.prefix_len + 1..).unwrap_or(rel) };
      if let Some(ignored) = node.layer.matches(name, sub_rel, is_dir) {
        return ignored;
      }
      cur = node.parent.as_deref();
    }
    false
  }
}

struct WalkFrame<D> {
  dir: D,
  canon: Option<Url>,
  rel: String,
  depth: usize,
  ignore: Option<Arc<IgnoreChain>>,
}
enum WalkTask<D> {
  Enter(WalkFrame<D>),
  Leave(WalkEntry),
}

type WalkInit<P> = (P, Option<u64>, Option<Url>);
pub(crate) struct WalkSymTarget<P> {
  pub(crate) canonical: Url,
  pub(crate) entry_type: EntryType,
  pub(crate) target_dir: P,
  pub(crate) stats: Option<Stats>,
}

pub(crate) trait WalkBackend {
  type Dir;
  fn child_dir(parent: &Self::Dir, name: &str) -> Self::Dir;
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> impl Future<Output = FsResult<Option<WalkInit<Self::Dir>>>>;
  fn read_dir(&mut self, dir: &Self::Dir, dir_url: &Url, depth: usize) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>>;
  fn read_dir_with_rel(&mut self, dir: &Self::Dir, dir_url: &Url, depth: usize, _rel: &str) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    self.read_dir(dir, dir_url, depth)
  }
  fn stat_child(&self, parent: &Self::Dir, name: &str, url: &Url) -> impl Future<Output = FsResult<Option<Stats>>>;
  fn resolve_symlink(&mut self, parent: &Self::Dir, name: &str, sym_url: &Url) -> impl Future<Output = FsResult<Option<WalkSymTarget<Self::Dir>>>>;
  fn read_gitignore(&self, _dir: &Self::Dir, _dir_url: &Url) -> impl Future<Output = Option<String>> {
    std::future::ready(None)
  }
}

type FrameDirEntry<P> = (WalkFrame<(P, Url)>, Option<WalkEntry>);

#[derive(Default)]
struct WalkState {
  pending: Vec<DirEntry>,
  rel_buf: String,
  visited: FastHashSet<Url>,
  root_dev: Option<u64>,
  yielded: usize,
  done: bool,
  inited: bool,
}

pub(crate) struct WalkDriver<P> {
  root_url: Url,
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  policy: Option<Arc<FsPolicy>>,
  stack: Vec<WalkTask<(P, Url)>>,
  frame_dirs: Vec<FrameDirEntry<P>>,
  cur: Option<WalkFrame<(P, Url)>>,
  s: WalkState,
}
impl<P> WalkDriver<P> {
  pub(crate) fn new(root_url: Url, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>) -> Self {
    Self { root_url, opts, exclude, matcher, policy, stack: Vec::new(), frame_dirs: Vec::new(), cur: None, s: WalkState::default() }
  }
  #[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
  #[inline]
  pub(crate) fn is_done(&self) -> bool {
    self.s.done
  }
  #[inline]
  fn crosses_fs(&self, dev: Option<u64>) -> bool {
    self.opts.same_file_system && self.s.root_dev.is_some() && dev.is_some() && dev != self.s.root_dev
  }
  #[inline]
  fn is_excluded(&self, rel: &str, is_dir: bool) -> bool {
    self.exclude.as_ref().is_some_and(|ex| if is_dir { ex.is_match_dir(rel) } else { ex.is_match(rel) })
  }
  #[inline]
  fn allows_entry(&self, name: &str, relative_path: &str, entry_type: EntryType, depth: usize) -> bool {
    self.opts.filter_entry.as_ref().is_none_or(|f| f(&WalkFilterEntry { name, relative_path, entry_type, depth }))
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
    (self.permits_read(&canon) && self.s.visited.insert(canon.clone())).then_some(canon)
  }
  #[inline]
  fn finish_dir_opt(&mut self, dir: Option<(P, Url)>, url: Option<Url>, canon: Option<Url>, rel: String, depth: usize, stat: Option<Stats>) -> Option<WalkEntry> {
    let Some(dir) = dir else {
      return url.map(|url| WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth, stat });
    };
    let entry = url.map(|url| WalkEntry { url, relative_path: rel.clone(), entry_type: EntryType::Directory, depth, stat });
    let (push_entry, ret) = if self.opts.contents_first && entry.is_some() { (entry, None) } else { (None, entry) };
    let ignore = self.cur.as_ref().and_then(|f| f.ignore.clone());
    self.frame_dirs.push((WalkFrame { dir, canon, rel, depth: depth + 1, ignore }, push_entry));
    ret
  }
  async fn next_entry<B: WalkBackend<Dir = P>>(&mut self, backend: &mut B) -> FsResult<Option<WalkEntry>> {
    if self.s.done || self.opts.max_entries.is_some_and(|m| self.s.yielded >= m) {
      self.s.done = true;
      return Ok(None);
    }
    if !self.s.inited {
      self.s.inited = true;
      let init_res = match (!self.permits_read(&self.root_url), self.opts.max_depth) {
        (true, _) => Err(denied(&self.root_url, format!("policy denied walk() for {}", self.root_url))),
        (false, Some(0)) => Ok(None),
        _ => backend.init(&self.root_url, self.opts.follow_symlinks, self.opts.same_file_system).await,
      };
      match init_res {
        Ok(Some((start_dir, root_dev, canon))) => {
          self.s.root_dev = root_dev;
          let canon = canon.and_then(|u| self.visit_canon(u));
          self.stack.push(WalkTask::Enter(WalkFrame { dir: (start_dir, self.root_url.clone()), canon, rel: String::new(), depth: 1, ignore: None }));
        }
        Ok(None) => {
          self.s.done = true;
          return Ok(None);
        }
        Err(e) => {
          self.s.done = true;
          return Err(e);
        }
      }
    }
    loop {
      let Some(DirEntry { name, entry_type: raw_type }) = self.s.pending.pop() else {
        self.cur = None;
        for (frame, leave) in self.frame_dirs.drain(..).rev() {
          if let Some(e) = leave {
            self.stack.push(WalkTask::Leave(e));
          }
          self.stack.push(WalkTask::Enter(frame));
        }
        match self.stack.pop() {
          None => {
            self.s.done = true;
            return Ok(None);
          }
          Some(WalkTask::Leave(entry)) => {
            self.s.yielded += 1;
            return Ok(Some(entry));
          }
          Some(WalkTask::Enter(mut frame)) => {
            if let Some(mut entries) = backend.read_dir_with_rel(&frame.dir.0, &frame.dir.1, frame.depth, &frame.rel).await? {
              if self.opts.gitignore
                && entries.iter().any(|e| e.name == ".gitignore" && e.entry_type != EntryType::Directory)
                && let Some(content) = backend.read_gitignore(&frame.dir.0, &frame.dir.1).await
                && let Some(layer) = GitignoreLayer::parse(&content)
              {
                frame.ignore = Some(Arc::new(IgnoreChain { parent: frame.ignore.take(), prefix_len: frame.rel.len(), layer }));
              }
              if let Some(cmp) = self.opts.sort_by.as_ref() {
                entries.sort_unstable_by(|a, b| cmp(b, a));
              } else if self.opts.sort {
                entries.sort_unstable_by(|a, b| b.name.cmp(&a.name));
              }
              (self.s.pending, self.cur) = (entries, Some(frame));
            }
          }
        }
        continue;
      };
      let Some(f) = self.cur.as_ref() else { continue };
      let (is_dir, is_sym, depth, rel_is_name) = (raw_type == EntryType::Directory, raw_type == EntryType::Symlink && self.opts.follow_symlinks, f.depth, f.rel.is_empty());
      if !rel_is_name {
        super::join_rel_into(&mut self.s.rel_buf, &f.rel, &name);
      }
      let rel_str = if rel_is_name { name.as_str() } else { &self.s.rel_buf };
      let is_ignored = (self.opts.ignore_hidden && name.starts_with('.')) || f.ignore.as_deref().is_some_and(|ig| ig.is_ignored(&name, rel_str, is_dir));
      if is_ignored || self.is_excluded(rel_str, is_dir) || (!is_sym && !self.allows_entry(&name, rel_str, raw_type, depth)) {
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
      let take_rel = |name: String, rel_buf: &str| if rel_is_name { name } else { rel_buf.to_owned() };
      let item = if is_dir {
        let need_stat = (self.opts.stat && can_yield) || (self.opts.same_file_system && self.s.root_dev.is_some() && descend);
        let st = if need_stat { backend.stat_child(parent_dir, &name, entry_url.as_ref().unwrap_or(&self.root_url)).await? } else { None };
        let next_dir = (descend && !self.crosses_fs(st.as_ref().and_then(|s| s.dev))).then(|| (B::child_dir(parent_dir, &name), entry_url.clone().unwrap_or_else(|| self.root_url.clone())));
        self.finish_dir_opt(next_dir, can_yield.then_some(entry_url).flatten(), canon_child, take_rel(name, &self.s.rel_buf), depth, self.opts.stat.then_some(st).flatten())
      } else if is_sym {
        let sym_url = entry_url.unwrap_or_else(|| self.root_url.clone());
        let WalkSymTarget { canonical: canon, entry_type: et, target_dir, stats: st_opt } = match backend.resolve_symlink(parent_dir, &name, &sym_url).await {
          Ok(Some(v)) if self.permits_read(&v.canonical) => v,
          Ok(_) => continue,
          Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
          Err(e) if e.code == FsErrorCode::NotFound => {
            let rel_s = if rel_is_name { name.as_str() } else { self.s.rel_buf.as_str() };
            if self.allows_entry(&name, rel_s, EntryType::Symlink, depth) && can_yield {
              let stat = if self.opts.stat { backend.stat_child(parent_dir, &name, &sym_url).await? } else { None };
              self.s.yielded += 1;
              return Ok(Some(WalkEntry { url: sym_url, relative_path: take_rel(name, &self.s.rel_buf), entry_type: EntryType::Symlink, depth, stat }));
            }
            continue;
          }
          Err(e) => return Err(e),
        };
        let dev = st_opt.as_ref().and_then(|s| s.dev);
        let stat = if self.opts.stat { if let Some(s) = st_opt { Some(s) } else { backend.stat_child(parent_dir, &name, &sym_url).await? } } else { None };
        let rel_s = if rel_is_name { name.as_str() } else { self.s.rel_buf.as_str() };
        if et == EntryType::Directory {
          let allowed = !self.cur.as_ref().and_then(|f| f.ignore.as_deref()).is_some_and(|chain| chain.is_ignored(&name, rel_s, true))
            && !self.is_excluded(rel_s, true)
            && self.allows_entry(&name, rel_s, EntryType::Directory, depth);
          let Some(c) = allowed.then(|| self.visit_canon(canon)).flatten() else { continue };
          let rel = take_rel(name, &self.s.rel_buf);
          self.finish_dir_opt((descend && !self.crosses_fs(dev)).then_some((target_dir, sym_url.clone())), can_yield_dir.then_some(sym_url), Some(c), rel, depth, stat)
        } else {
          if !self.allows_entry(&name, rel_s, et, depth) {
            continue;
          }
          can_yield.then_some(WalkEntry { url: sym_url, relative_path: take_rel(name, &self.s.rel_buf), entry_type: et, depth, stat })
        }
      } else if can_yield {
        let url = entry_url.unwrap_or_else(|| self.root_url.clone());
        let stat = if self.opts.stat { backend.stat_child(parent_dir, &name, &url).await? } else { None };
        Some(WalkEntry { url, relative_path: take_rel(name, &self.s.rel_buf), entry_type: raw_type, depth, stat })
      } else {
        None
      };
      if let Some(entry) = item {
        self.s.yielded += 1;
        return Ok(Some(entry));
      }
    }
  }
  #[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
  #[inline]
  pub(crate) fn next_entry_sync<B: WalkBackend<Dir = P>>(&mut self, backend: &mut B) -> FsResult<Option<WalkEntry>> {
    let std::task::Poll::Ready(res) = std::pin::pin!(self.next_entry(backend)).poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) else {
      unreachable!("sync walk backend yielded Pending")
    };
    res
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
    Ok(Some(WalkSymTarget { canonical: canon, entry_type: et, target_dir: (), stats: st_opt }))
  }
  async fn read_gitignore(&self, _: &(), dir_url: &Url) -> Option<String> {
    let url = join_child_url(dir_url, ".gitignore").ok()?;
    let bytes = self.0.read_bytes(&url).await.ok()?;
    (bytes.len() <= MAX_GITIGNORE_BYTES).then(|| String::from_utf8(bytes).ok()).flatten()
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
