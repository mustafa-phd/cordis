use super::{Fs, conf_root, join_child_url, op_ctx};
use crate::{
  DirEntry, EntryType, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, GlobMatcher, PathInput, Stats, WalkEntry, WalkFilterEntry, WalkOptions, error::denied, path::ensure_trailing_slash,
};
use cordis_core::FastSet as FastHashSet;
use futures_util::stream::{self, BoxStream};
use std::{future::Future, sync::Arc};
use url::Url;

pub(crate) const MAX_GITIGNORE_BYTES: usize = 256 * 1024;

pub(crate) fn parse_gitdir_file(content: &str) -> Option<&str> {
  let line = content.lines().next()?.trim_end_matches('\r');
  let rest = line.strip_prefix("gitdir:")?.trim();
  (!rest.is_empty()).then_some(rest)
}

#[cfg(not(target_arch = "wasm32"))]
fn read_bounded_small_text(path: &std::path::Path) -> Option<String> {
  #[cfg(feature = "local")]
  {
    crate::local::confine::read_bounded_string(path, MAX_GITIGNORE_BYTES).ok()
  }
  #[cfg(not(feature = "local"))]
  {
    use std::io::Read as _;
    let sym_meta = std::fs::symlink_metadata(path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() || sym_meta.len() > MAX_GITIGNORE_BYTES as u64 {
      return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_GITIGNORE_BYTES as u64 {
      return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(MAX_GITIGNORE_BYTES));
    file.take((MAX_GITIGNORE_BYTES + 1) as u64).read_to_end(&mut buf).ok()?;
    (buf.len() <= MAX_GITIGNORE_BYTES).then(|| String::from_utf8(buf).ok()).flatten()
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_core_excludes_file(content: &str) -> Option<String> {
  let mut in_core = false;
  let mut found = None;
  for raw_line in content.lines() {
    let line = raw_line.trim_start();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
      continue;
    }
    if let Some(rest) = line.strip_prefix('[') {
      in_core = rest.find(']').is_some_and(|end| rest[..end].trim().eq_ignore_ascii_case("core"));
      continue;
    }
    if !in_core {
      continue;
    }
    let Some((key, raw_val)) = line.split_once('=') else { continue };
    if !key.trim().eq_ignore_ascii_case("excludesfile") {
      continue;
    }
    let mut unquoted = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in raw_val.trim().chars() {
      if escaped {
        unquoted.push(ch);
        escaped = false;
        continue;
      }
      match ch {
        '\\' if in_quotes => escaped = true,
        '"' => in_quotes = !in_quotes,
        '#' | ';' if !in_quotes => break,
        _ => unquoted.push(ch),
      }
    }
    found = Some(if raw_val.trim_start().starts_with('"') { unquoted } else { unquoted.trim_end().to_owned() });
  }
  found
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn resolve_global_gitignore_path(policy: Option<&FsPolicy>) -> Option<std::path::PathBuf> {
  let permits = |p: &std::path::Path| policy.is_none_or(|pol| Url::from_file_path(p).is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ)));
  let env_non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(std::path::PathBuf::from);
  let home = env_non_empty("HOME").or_else(|| if cfg!(windows) { env_non_empty("USERPROFILE") } else { None });
  let xdg_config = env_non_empty("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
  let mut configured: Option<String> = None;
  if let Some(global_cfg) = std::env::var_os("GIT_CONFIG_GLOBAL") {
    if !global_cfg.is_empty() {
      let cfg_path = std::path::Path::new(&global_cfg);
      if !permits(cfg_path) {
        return None;
      }
      if let Some(text) = read_bounded_small_text(cfg_path)
        && let Some(val) = parse_core_excludes_file(&text)
      {
        configured = Some(val);
      }
    }
  } else {
    for cfg_path in xdg_config.as_ref().map(|d| d.join("git/config")).into_iter().chain(home.as_ref().map(|h| h.join(".gitconfig"))) {
      if permits(&cfg_path)
        && let Some(text) = read_bounded_small_text(&cfg_path)
        && let Some(val) = parse_core_excludes_file(&text)
      {
        configured = Some(val);
      }
    }
  }
  match configured {
    Some(val) if val.is_empty() => None,
    Some(val) => {
      if val == "~" {
        home
      } else if let Some(rest) = val.strip_prefix("~/").or_else(|| if cfg!(windows) { val.strip_prefix("~\\") } else { None }) {
        home.map(|h| h.join(rest))
      } else {
        Some(std::path::PathBuf::from(val))
      }
    }
    None => xdg_config.map(|d| d.join("git/ignore")),
  }
}

pub(crate) struct AncestorIgnoreLayer {
  pub(crate) prefix: String,
  pub(crate) content: String,
}

pub(crate) enum AncestorStep<D> {
  Dir(D),
  Skip,
  Stop,
}

pub(crate) trait AncestorIgnoreReader {
  type Dir;
  fn read_git_exclude_root(&self) -> impl Future<Output = (bool, Option<String>)>;
  fn step_parent(&mut self) -> Option<(String, AncestorStep<Self::Dir>)>;
  fn read_git_exclude(&self, dir: &Self::Dir) -> impl Future<Output = (bool, Option<String>)>;
  fn read_ignore_file(&self, dir: &Self::Dir, filename: &str) -> impl Future<Output = Option<String>>;
  fn read_global_ignore(&self) -> impl Future<Output = Option<String>> {
    std::future::ready(None)
  }
}

pub(crate) async fn collect_ancestor_ignores<R: AncestorIgnoreReader>(mut reader: R, opts: &WalkOptions) -> Vec<AncestorIgnoreLayer> {
  let want_parents = opts.parents && opts.has_dir_ignore_files();
  let mut found_git = false;
  let mut git_exclude: Option<AncestorIgnoreLayer> = None;
  let mut anc_groups: Vec<Vec<AncestorIgnoreLayer>> = Vec::new();
  if opts.git_exclude {
    let (found, content) = reader.read_git_exclude_root().await;
    found_git = found;
    if let Some(content) = content {
      git_exclude = Some(AncestorIgnoreLayer { prefix: String::new(), content });
    }
  }
  let mut prefix = String::new();
  while (want_parents || (opts.git_exclude && !found_git))
    && let Some((leaf, step)) = reader.step_parent()
  {
    if prefix.is_empty() {
      prefix = leaf;
    } else {
      prefix = format!("{leaf}/{prefix}");
    }
    let dir = match step {
      AncestorStep::Dir(d) => d,
      AncestorStep::Skip => continue,
      AncestorStep::Stop => break,
    };
    if opts.git_exclude && !found_git {
      let (found, content) = reader.read_git_exclude(&dir).await;
      found_git = found;
      if let Some(content) = content {
        git_exclude = Some(AncestorIgnoreLayer { prefix: prefix.clone(), content });
      }
    }
    if want_parents {
      let mut group = Vec::new();
      for filename in opts.dir_ignore_filenames() {
        if let Some(content) = reader.read_ignore_file(&dir, filename).await {
          group.push(AncestorIgnoreLayer { prefix: prefix.clone(), content });
        }
      }
      if !group.is_empty() {
        anc_groups.push(group);
      }
    }
  }
  let mut out = Vec::new();
  if opts.git_global
    && let Some(content) = reader.read_global_ignore().await
  {
    out.push(AncestorIgnoreLayer { prefix: String::new(), content });
  }
  if let Some(layer) = git_exclude {
    out.push(layer);
  }
  for group in anc_groups.into_iter().rev() {
    out.extend(group);
  }
  out
}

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

pub(crate) struct GitignoreLayer {
  groups: Vec<GitignoreGroup>,
  has_path_rules: bool,
}
impl GitignoreLayer {
  pub(crate) fn parse(content: &str) -> Option<Self> {
    let mut groups: Vec<GitignoreGroup> = Vec::new();
    let mut has_path_rules = false;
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
      has_path_rules |= anchored;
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
    (!groups.is_empty()).then_some(Self { groups, has_path_rules })
  }
  #[inline]
  fn matches(&self, name: &str, sub_rel: &str, is_dir: bool) -> Option<bool> {
    self.groups.iter().rev().find(|g| g.matches(name, sub_rel, is_dir)).map(|g| !g.neg)
  }
}

pub(crate) enum IgnoreScope {
  Descendant(usize),
  Ancestor(Box<str>),
}

pub(crate) struct IgnoreChain {
  pub(crate) parent: Option<Arc<IgnoreChain>>,
  pub(crate) scope: IgnoreScope,
  pub(crate) layer: GitignoreLayer,
}
impl IgnoreChain {
  pub(crate) fn from_ancestors(layers: Vec<AncestorIgnoreLayer>) -> Option<Arc<Self>> {
    let mut chain: Option<Arc<Self>> = None;
    for AncestorIgnoreLayer { prefix, content } in layers {
      if let Some(layer) = GitignoreLayer::parse(&content) {
        let scope = if prefix.is_empty() { IgnoreScope::Descendant(0) } else { IgnoreScope::Ancestor(prefix.into_boxed_str()) };
        chain = Some(Arc::new(Self { parent: chain.take(), scope, layer }));
      }
    }
    chain
  }
  #[inline]
  pub(crate) fn is_ignored(&self, name: &str, rel: &str, is_dir: bool, scratch: &mut String) -> bool {
    let mut cur = Some(self);
    while let Some(node) = cur {
      let sub_rel = match &node.scope {
        IgnoreScope::Descendant(0) => rel,
        IgnoreScope::Descendant(prefix_len) => rel.get(*prefix_len + 1..).unwrap_or(rel),
        IgnoreScope::Ancestor(anc_prefix) => {
          if node.layer.has_path_rules {
            super::join_rel_into(scratch, anc_prefix, rel);
            scratch.as_str()
          } else {
            rel
          }
        }
      };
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
  fn read_ignore_file(&self, _dir: &Self::Dir, _dir_url: &Url, _filename: &str) -> impl Future<Output = Option<String>> {
    std::future::ready(None)
  }
  fn load_ancestor_ignores(&self, _root_url: &Url, _opts: &WalkOptions, _policy: Option<&FsPolicy>) -> impl Future<Output = Vec<AncestorIgnoreLayer>> {
    std::future::ready(Vec::new())
  }
}

type FrameDirEntry<P> = (WalkFrame<(P, Url)>, Option<WalkEntry>);

#[derive(Default)]
struct WalkState {
  pending: Vec<DirEntry>,
  rel_buf: String,
  ignore_buf: String,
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
      if let Err(e) = crate::entry::validate_walk_opts(&self.opts, &self.root_url) {
        self.s.done = true;
        return Err(e);
      }
      let init_res = match (!self.permits_read(&self.root_url), self.opts.max_depth) {
        (true, _) => Err(denied(&self.root_url, format!("policy denied walk() for {}", self.root_url))),
        (false, Some(0)) => Ok(None),
        _ => backend.init(&self.root_url, self.opts.follow_symlinks, self.opts.same_file_system).await,
      };
      match init_res {
        Ok(Some((start_dir, root_dev, canon))) => {
          self.s.root_dev = root_dev;
          let canon = canon.and_then(|u| self.visit_canon(u));
          let init_ignore =
            if self.opts.needs_ancestor_ignores() { IgnoreChain::from_ancestors(backend.load_ancestor_ignores(&self.root_url, &self.opts, self.policy.as_deref()).await) } else { None };
          self.stack.push(WalkTask::Enter(WalkFrame { dir: (start_dir, self.root_url.clone()), canon, rel: String::new(), depth: 1, ignore: init_ignore }));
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
              if self.opts.has_dir_ignore_files() {
                for filename in self.opts.dir_ignore_filenames() {
                  if entries.iter().any(|e| e.name == filename && e.entry_type != EntryType::Directory)
                    && let Some(content) = backend.read_ignore_file(&frame.dir.0, &frame.dir.1, filename).await
                    && let Some(layer) = GitignoreLayer::parse(&content)
                  {
                    frame.ignore = Some(Arc::new(IgnoreChain { parent: frame.ignore.take(), scope: IgnoreScope::Descendant(frame.rel.len()), layer }));
                  }
                }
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
      let is_ignored = (self.opts.ignore_hidden && name.starts_with('.')) || f.ignore.as_deref().is_some_and(|ig| ig.is_ignored(&name, rel_str, is_dir, &mut self.s.ignore_buf));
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
          let allowed = !self.cur.as_ref().and_then(|f| f.ignore.as_deref()).is_some_and(|chain| chain.is_ignored(&name, rel_s, true, &mut self.s.ignore_buf))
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
  async fn read_ignore_file(&self, _: &(), dir_url: &Url, filename: &str) -> Option<String> {
    let url = join_child_url(dir_url, filename).ok()?;
    self.read_bounded_file(&url).await
  }
  async fn load_ancestor_ignores(&self, root_url: &Url, opts: &WalkOptions, policy: Option<&FsPolicy>) -> Vec<AncestorIgnoreLayer> {
    struct FsAncestorReader<'a> {
      backend: &'a FsWalkBackend,
      root_url: Url,
      cur_url: Url,
      policy: Option<&'a FsPolicy>,
    }
    impl AncestorIgnoreReader for FsAncestorReader<'_> {
      type Dir = Url;
      async fn read_git_exclude_root(&self) -> (bool, Option<String>) {
        self.backend.read_git_exclude_at(&self.root_url, self.policy).await
      }
      fn step_parent(&mut self) -> Option<(String, AncestorStep<Url>)> {
        let (parent_url, encoded_leaf, _) = crate::path::split_parent_leaf(&self.cur_url)?;
        let leaf = crate::path::percent_decode_segment(&encoded_leaf, &self.cur_url).unwrap_or(encoded_leaf);
        self.cur_url = parent_url.clone();
        if self.backend.0.route(&parent_url).is_err() {
          return Some((leaf, AncestorStep::Stop));
        }
        if !self.policy.is_none_or(|p| p.permits(&parent_url, FsPermissionSet::READ)) {
          return Some((leaf, AncestorStep::Skip));
        }
        Some((leaf, AncestorStep::Dir(parent_url)))
      }
      async fn read_git_exclude(&self, dir: &Url) -> (bool, Option<String>) {
        self.backend.read_git_exclude_at(dir, self.policy).await
      }
      async fn read_ignore_file(&self, dir: &Url, filename: &str) -> Option<String> {
        let file_url = join_child_url(dir, filename).ok()?;
        if !self.policy.is_none_or(|p| p.permits(&file_url, FsPermissionSet::READ)) {
          return None;
        }
        self.backend.read_bounded_file(&file_url).await
      }
      async fn read_global_ignore(&self) -> Option<String> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.root_url.scheme() == "file"
          && self.backend.0.route(&self.root_url).is_ok_and(|m| m.provider.capabilities().local_confinement && !m.provider.is_confined())
          && conf_root(self.policy, &self.root_url, &self.root_url, FsPermissionSet::READ, "walk").ok().flatten().is_none()
          && let Some(global_path) = resolve_global_gitignore_path(self.policy)
          && let Ok(global_url) = Url::from_file_path(&global_path)
          && self.policy.is_none_or(|p| p.permits(&global_url, FsPermissionSet::READ))
        {
          return self.backend.read_bounded_file(&global_url).await;
        }
        None
      }
    }
    let mut start = root_url.clone();
    ensure_trailing_slash(&mut start);
    collect_ancestor_ignores(FsAncestorReader { backend: self, root_url: start.clone(), cur_url: start, policy }, opts).await
  }
}

impl FsWalkBackend {
  async fn read_bounded_file(&self, url: &Url) -> Option<String> {
    use futures_util::StreamExt as _;
    let mut size_hint = 0usize;
    match self.0.lstat(url).await {
      Ok(st) if st.entry_type != EntryType::File || st.size > MAX_GITIGNORE_BYTES as u64 => return None,
      Ok(st) => size_hint = usize::try_from(st.size).unwrap_or(0).min(MAX_GITIGNORE_BYTES),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::InterceptDenied | FsErrorCode::PermissionDenied) => return None,
      _ => {}
    }
    let mut read_res = self.0.open_read(url, vec![super::SliceRange { start: Some(0), end: Some((MAX_GITIGNORE_BYTES + 1) as i64) }], None).ok()?.await.ok()?;
    let mut buf = Vec::with_capacity(size_hint);
    while let Some(chunk_res) = read_res.stream.next().await {
      let chunk = chunk_res.ok()?;
      if buf.len().saturating_add(chunk.len()) > MAX_GITIGNORE_BYTES {
        return None;
      }
      buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).ok()
  }
  async fn read_info_exclude(&self, gitdir_url: &Url, policy: Option<&FsPolicy>) -> Option<String> {
    let info_url = join_child_url(gitdir_url, "info").ok()?;
    let ex_url = join_child_url(&info_url, "exclude").ok()?;
    if policy.is_none_or(|p| p.permits(&ex_url, FsPermissionSet::READ)) { self.read_bounded_file(&ex_url).await } else { None }
  }
  async fn read_git_exclude_at(&self, dir_url: &Url, policy: Option<&FsPolicy>) -> (bool, Option<String>) {
    let Ok(git_url) = join_child_url(dir_url, ".git") else { return (false, None) };
    if !policy.is_none_or(|p| p.permits(&git_url, FsPermissionSet::READ)) {
      return (false, None);
    }
    let Ok(st) = self.0.lstat(&git_url).await else { return (false, None) };
    match st.entry_type {
      EntryType::Directory => {
        let mut g = git_url;
        ensure_trailing_slash(&mut g);
        (true, self.read_info_exclude(&g, policy).await)
      }
      EntryType::File => {
        let content = if let Some(text) = self.read_bounded_file(&git_url).await
          && let Some(raw_gitdir) = parse_gitdir_file(&text)
        {
          let mut base = dir_url.clone();
          ensure_trailing_slash(&mut base);
          let joined = if raw_gitdir.ends_with('/') { base.join(raw_gitdir).ok() } else { base.join(&format!("{raw_gitdir}/")).ok() };
          if let Some(gitdir_url) = joined.filter(|u| u.scheme() == dir_url.scheme()) { self.read_info_exclude(&gitdir_url, policy).await } else { None }
        } else {
          None
        };
        (true, content)
      }
      _ => (false, None),
    }
  }
}

impl Fs {
  fn walk_stream(&self, root: PathInput, matcher: Option<GlobMatcher>, empty_glob: bool, mut opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    let build = || -> FsResult<BoxStream<'static, FsResult<WalkEntry>>> {
      let root_url = self.resolve_dir(root)?;
      crate::entry::validate_walk_opts(&opts, &root_url)?;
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
