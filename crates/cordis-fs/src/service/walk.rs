use super::{Fs, conf_root, op_ctx};
use crate::{
  DirEntry, EntryType, FsErrorCode, FsPermissionSet, FsResult, GlobMatcher, PathInput, WalkEntry, WalkOptions,
  error::{ensure, inv_path},
  path::{FastHashSet, ensure_trailing_slash, is_hierarchical, join_child_url},
};
use futures_util::stream::{self, BoxStream};
use url::Url;

struct WalkFrame {
  url: Url,
  canon: Option<Url>,
  rel: String,
  depth: usize,
}
enum WalkTask {
  Enter(WalkFrame),
  Leave(WalkEntry),
}
struct WalkState {
  fs: Fs,
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  stack: Vec<WalkTask>,
  frame_dirs: Vec<(WalkFrame, Option<WalkEntry>)>,
  cur: Option<WalkFrame>,
  pending: Vec<DirEntry>,
  rel_buf: String,
  visited: FastHashSet<Url>,
  yielded: usize,
  init_root: Option<Url>,
  done: bool,
}
impl WalkState {
  fn is_excluded(&self, rel: &str, is_dir: bool) -> bool {
    self.exclude.as_ref().is_some_and(|ex| if is_dir { ex.is_match_dir(rel) } else { ex.is_match(rel) })
  }
  fn permits_read(&self, url: &Url) -> bool {
    self.fs.policy().is_none_or(|p| p.permits(url, FsPermissionSet::READ))
  }
  fn can_descend(&self, depth: usize) -> bool {
    self.opts.max_depth.is_none_or(|m| depth < m)
  }
  fn matches_entry(&self, rel: &str, depth: usize, is_dir: bool) -> bool {
    depth >= self.opts.min_depth && (!is_dir || self.opts.include_dirs) && self.matcher.as_ref().is_none_or(|m| if is_dir { m.is_match_dir(rel) } else { m.is_match(rel) })
  }
  fn visit_canon(&mut self, mut canon: Url) -> Option<Url> {
    ensure_trailing_slash(&mut canon);
    (self.permits_read(&canon) && self.visited.insert(canon.clone())).then_some(canon)
  }
  fn finish_dir(&mut self, url: Url, canon: Option<Url>, rel: String, depth: usize, descend: bool, yield_dir: bool) -> Option<WalkEntry> {
    if descend {
      if yield_dir {
        let mut du = url.clone();
        ensure_trailing_slash(&mut du);
        let frame = WalkFrame { url: du, canon, rel: rel.clone(), depth: depth + 1 };
        let entry = WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth };
        if self.opts.contents_first {
          self.frame_dirs.push((frame, Some(entry)));
          return None;
        }
        self.frame_dirs.push((frame, None));
        return Some(entry);
      }
      let mut du = url;
      ensure_trailing_slash(&mut du);
      self.frame_dirs.push((WalkFrame { url: du, canon, rel, depth: depth + 1 }, None));
      return None;
    }
    yield_dir.then_some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth })
  }
  async fn init_walk(&mut self, root_url: Url) -> FsResult<bool> {
    self.fs.check_policy(&root_url, FsPermissionSet::READ, "walk")?;
    if self.opts.max_depth == Some(0) {
      return Ok(false);
    }
    let canon = if self.opts.follow_symlinks { self.visit_canon(self.fs.realpath(&root_url).await?) } else { None };
    self.stack.push(WalkTask::Enter(WalkFrame { url: root_url, canon, rel: String::new(), depth: 1 }));
    Ok(true)
  }
  async fn next_item(&mut self) -> Option<FsResult<WalkEntry>> {
    if self.done || self.opts.max_entries.is_some_and(|m| self.yielded >= m) {
      self.done = true;
      return None;
    }
    if let Some(root_url) = self.init_root.take() {
      match self.init_walk(root_url).await {
        Ok(true) => {}
        res => {
          self.done = true;
          return res.err().map(Err);
        }
      }
    }
    loop {
      if let Some(DirEntry { name, entry_type: raw_type }) = self.pending.pop()
        && let Some(f) = self.cur.as_ref()
      {
        let (is_dir, is_sym, depth) = (raw_type == EntryType::Directory, raw_type == EntryType::Symlink && self.opts.follow_symlinks, f.depth);
        let rel_is_name = f.rel.is_empty();
        if !rel_is_name {
          self.rel_buf.clear();
          self.rel_buf.reserve(f.rel.len() + 1 + name.len());
          self.rel_buf.push_str(&f.rel);
          self.rel_buf.push('/');
          self.rel_buf.push_str(&name);
        }
        let rel_str: &str = if rel_is_name { &name } else { &self.rel_buf };
        if self.is_excluded(rel_str, is_dir) {
          continue;
        }
        let descend = (is_dir || is_sym) && self.can_descend(depth) && (!is_dir || self.matcher.as_ref().is_none_or(|m| m.may_match_descendant(rel_str)));
        let can_yield = self.matches_entry(rel_str, depth, is_dir);
        let can_yield_dir = is_sym && self.matches_entry(rel_str, depth, true);
        if !descend && !can_yield && !can_yield_dir && !(is_dir && self.opts.follow_symlinks) {
          continue;
        }
        let url = match join_child_url(&f.url, &name) {
          Ok(u) => u,
          Err(e) => return Some(Err(e)),
        };
        if !self.permits_read(&url) {
          continue;
        }
        let canon_child = if is_dir && self.opts.follow_symlinks {
          match f.canon.as_ref() {
            Some(bc) => match join_child_url(bc, &name) {
              Ok(u) => match self.visit_canon(u) {
                Some(c) => Some(c),
                None => continue,
              },
              Err(e) => return Some(Err(e)),
            },
            None => None,
          }
        } else {
          None
        };
        let rel = if rel_is_name { name } else { self.rel_buf.clone() };
        let item = if is_dir {
          self.finish_dir(url, canon_child, rel, depth, descend, can_yield)
        } else if is_sym {
          let canon = match self.fs.realpath(&url).await {
            Ok(c) if self.permits_read(&c) => c,
            Ok(_) => continue,
            Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
            Err(e) if e.code == FsErrorCode::NotFound => {
              if can_yield {
                self.yielded += 1;
                return Some(Ok(WalkEntry { url, relative_path: rel, entry_type: EntryType::Symlink, depth }));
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
            let Some(c) = (!self.is_excluded(&rel, true)).then(|| self.visit_canon(canon)).flatten() else { continue };
            self.finish_dir(url, Some(c), rel, depth, descend, can_yield_dir)
          } else {
            can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: et, depth })
          }
        } else {
          can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: raw_type, depth })
        };
        if let Some(entry) = item {
          self.yielded += 1;
          return Some(Ok(entry));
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
      let frame = match self.stack.pop()? {
        WalkTask::Leave(entry) => {
          self.yielded += 1;
          return Some(Ok(entry));
        }
        WalkTask::Enter(frame) => frame,
      };
      if !self.permits_read(&frame.url) {
        continue;
      }
      let mut entries = match self.fs.readdir_all_resolved(frame.url.clone()).await {
        Ok(v) => v,
        Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
        Err(e) => return Some(Err(e)),
      };
      entries.sort_unstable_by(|a, b| b.name.cmp(&a.name));
      self.pending = entries;
      self.cur = Some(frame);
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
      let state = WalkState {
        fs: self.clone(),
        opts,
        exclude,
        matcher,
        stack: Vec::new(),
        frame_dirs: Vec::new(),
        cur: None,
        pending: Vec::new(),
        rel_buf: String::new(),
        visited: FastHashSet::default(),
        yielded: 0,
        init_root: Some(root_url),
        done: false,
      };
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
