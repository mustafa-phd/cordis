use super::*;

enum ConfinedTarget {
  Direct,
  Cached,
  Rel(PathBuf),
}
fn resolve_confined_dir(vd: &ConfinedDir, rel: &Path, fl: bool, t: bool, url: &Url, mut batch_parent: Option<&mut Option<(PathBuf, CapDir)>>) -> FsResult<(ConfinedTarget, Url, Stats)> {
  if fl
    && !t
    && let (Some(par), Some(leaf)) = (rel.parent(), rel.file_name())
  {
    if par.as_os_str().is_empty() {
      if let Ok(Some(st)) = try_stat_nofollow(&vd.dir, Path::new(leaf), true) {
        return Ok((ConfinedTarget::Direct, vd.join_canon_url(rel, false, url)?, st));
      }
    } else if let Some(ref mut slot) = batch_parent
      && let Some((cp, cd)) = slot.as_ref()
      && cp == par
      && let Ok(Some(st)) = try_stat_nofollow(cd, Path::new(leaf), true)
    {
      return Ok((ConfinedTarget::Cached, vd.join_canon_url(rel, false, url)?, st));
    }
  }
  let (target_rel, trail_u, leaf_meta) = if !fl && !rel.as_os_str().is_empty() {
    (vd.resolve_parent_leaf(rel, url, true, true)?, false, None)
  } else if let Some(ref mut slot) = batch_parent {
    let resolved = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, rel, fl && t, url, false)?;
    if let Some(pd) = resolved.parent_dir
      && let Some(par) = resolved.rel.parent().filter(|p| !p.as_os_str().is_empty() && rel.parent() == Some(*p))
    {
      **slot = Some((par.to_path_buf(), pd));
    }
    (resolved.rel, resolved.is_dir, resolved.meta)
  } else {
    vd.resolve_rel(rel, fl && t, url, false)?
  };
  let canonical = vd.join_canon_url(&target_rel, trail_u, url)?;
  let m = match leaf_meta {
    Some(m) if fl && !target_rel.as_os_str().is_empty() => m,
    _ => cap_meta(&vd.dir, &target_rel, fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?,
  };
  let stats = cap_to_stats(&m);
  ensure_dir_stats(&stats, t, &canonical)?;
  Ok((ConfinedTarget::Rel(target_rel), canonical, stats))
}
fn read_opened_file(mut file: std::fs::File, canonical: Url, inline_limit: usize, max_read_bytes: Option<u64>, confined: bool) -> FsResult<ResolveAndOpenResult> {
  let meta = file.metadata().map_err(|e| err_for(confined, e, &canonical, Op::Read))?;
  let stats = std_to_stats(&meta);
  if stats.entry_type != EntryType::File {
    return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
  }
  check_read_limit(meta.len(), max_read_bytes, &canonical)?;
  if meta.len() > inline_limit as u64 {
    return Ok(ResolveAndOpenResult { url: canonical.clone(), stats, body: OpenedBody::Stream(stream_from_file(file, None, None, max_read_bytes.map(|m| (0, m)), canonical)) });
  }
  let cap_plus_one = inline_limit.saturating_add(1).min(max_probe_for(max_read_bytes));
  let first_cap = if meta.len() == 0 { cap_plus_one.min(SMALL_READ_STACK) } else { usize::try_from(meta.len()).unwrap_or(inline_limit).saturating_add(1).min(cap_plus_one) };
  let mut buf = read_chunk_std(&mut file, first_cap, &canonical)?;
  if buf.len() == first_cap && buf.len() < cap_plus_one {
    buf.extend_from_slice(&read_chunk_std(&mut file, cap_plus_one - buf.len(), &canonical)?);
  }
  check_read_limit(buf.len() as u64, max_read_bytes, &canonical)?;
  let body = if buf.len() <= inline_limit {
    OpenedBody::Inline(buf)
  } else {
    let read_so_far = buf.len() as u64;
    OpenedBody::Stream(stream_from_file(file, Some(buf), None, max_read_bytes.map(|m| (read_so_far, m)), canonical.clone()))
  };
  Ok(ResolveAndOpenResult { url: canonical, stats, body })
}

pub(in crate::local) fn resolve_with_root(
  url: &Url, opened: Option<(&Path, Result<&ConfinedRoot, &FsError>)>, follow: bool, inline_limit: Option<usize>, max_read_bytes: Option<u64>, mut batch_parent: Option<&mut Option<(PathBuf, CapDir)>>,
) -> FsResult<ResolveAndOpenResult> {
  let none = |url, stats| Ok(ResolveAndOpenResult { url, stats, body: OpenedBody::None });
  let inline = inline_limit.filter(|&l| l > 0);
  let (p, t) = to_path_cow(url)?;
  let (e, fl) = (to_entry(&p), follow || t);
  let Some((rp, res)) = opened else {
    let canonical = if !fl && let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
      let mut c = to_path(&resolve_realpath_sync(par, false, None, None, url, true)?)?.0;
      c.push(decode_os(leaf, url)?);
      path_to_url(&c, false, url)?
    } else {
      resolve_realpath_sync(&p, fl && t, None, None, url, false)?
    };
    let (cp, _) = to_path_cow(&canonical)?;
    let stats = stat_sync(&to_entry(&cp), None, None, fl, t, &canonical)?;
    let Some(lim) = inline.filter(|_| stats.entry_type == EntryType::File) else { return none(canonical, stats) };
    let (file, _) = open_local(&to_entry(&cp), None, None, &canonical, Op::Read, SafeOpenOptions::read_only(), None)?;
    return read_opened_file(file, canonical, lim, max_read_bytes, false);
  };
  let rel = clean_rel_cow(rp, &e, url)?;
  match res {
    Err(err) => Err(fserr(err.code, url, err.message.clone())),
    Ok(ConfinedRoot::File { identity, dir, name }) => {
      ensure(rel.as_os_str().is_empty() && !t, || not_dir(url))?;
      let canonical = path_to_url(&identity.canon_path, false, url)?;
      let stat_file = |fl| cap_meta(dir, Path::new(name), fl).map(|m| cap_to_stats(&m));
      let Some(lim) = inline else {
        return none(canonical.clone(), stat_file(fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?);
      };
      if !fl {
        let stats = stat_file(false).map_err(|err| err_for(true, err, &canonical, Op::Other))?;
        if stats.entry_type != EntryType::File {
          return none(canonical, stats);
        }
      }
      match dir.open_with(name, &SafeOpenOptions::read_only().to_cap_options(!fl)) {
        Ok(f) => read_opened_file(f.into_std(), canonical, lim, max_read_bytes, true),
        Err(err) => {
          if let Some(st) = (!is_escape_err(&err)).then(|| stat_file(fl).ok()).flatten().filter(|s| s.entry_type != EntryType::File) {
            return none(canonical, st);
          }
          Err(err_for(true, err, &canonical, Op::Read))
        }
      }
    }
    Ok(ConfinedRoot::Dir(vd)) => {
      let (target, canonical, stats) = resolve_confined_dir(vd, &rel, fl, t, url, batch_parent.as_deref_mut())?;
      let Some(lim) = inline.filter(|_| stats.entry_type == EntryType::File) else { return none(canonical, stats) };
      let ro = SafeOpenOptions::read_only();
      let f = match target {
        ConfinedTarget::Direct => open_in_cap_dir(&vd.dir, &rel, ro, true, true),
        ConfinedTarget::Cached => match (batch_parent.as_deref(), rel.file_name()) {
          (Some(Some((_, cached_dir))), Some(leaf)) => open_in_cap_dir(cached_dir, Path::new(leaf), ro, true, true),
          _ => open_in_cap_dir(&vd.dir, &rel, ro, false, true),
        },
        ConfinedTarget::Rel(target_rel) if target_rel.as_os_str().is_empty() => return none(canonical, stats),
        ConfinedTarget::Rel(target_rel) => open_in_cap_dir(&vd.dir, &target_rel, ro, is_single_comp(&target_rel), true),
      }
      .map_err(|err| err_for(true, err, &canonical, Op::Read))?;
      read_opened_file(f, canonical, lim, max_read_bytes, true)
    }
  }
}

enum WalkRoot {
  Uninit { root_path: Option<PathBuf>, roots: Arc<RootCache> },
  Confined { vd: Arc<ConfinedDir> },
  Unconfined,
}
enum LocalWalkDir {
  Root,
  Child(String),
  Jump(PathBuf),
}
pub(in crate::local) struct LocalWalkState {
  driver: WalkDriver<LocalWalkDir>,
  backend: LocalWalkBackend,
}
enum SlotPath {
  Anchor(PathBuf),
  Child(String),
}
struct DirSlot {
  handle: Option<CapDir>,
  path: SlotPath,
}
struct DirStack {
  slots: Vec<DirSlot>,
  max_open: usize,
  open_count: usize,
  oldest_open: usize,
}
impl DirStack {
  fn new(max_open: usize) -> Self {
    Self { slots: Vec::new(), max_open: max_open.max(1), open_count: 0, oldest_open: 0 }
  }
  #[inline]
  fn top(&self) -> Option<&CapDir> {
    self.slots.last().and_then(|s| s.handle.as_ref())
  }
  fn push_root(&mut self, dir: CapDir, root_path: PathBuf) {
    self.slots.push(DirSlot { handle: Some(dir), path: SlotPath::Anchor(root_path) });
    self.open_count = 1;
    self.oldest_open = 0;
  }
  fn truncate(&mut self, target_len: usize) {
    while self.slots.len() > target_len {
      if self.slots.pop().is_some_and(|s| s.handle.is_some()) {
        self.open_count -= 1;
      }
    }
    if self.open_count == 0 {
      self.oldest_open = self.slots.len();
    }
  }
  #[inline]
  fn evict_oldest(&mut self) {
    if self.open_count > 0 && self.oldest_open < self.slots.len() {
      self.slots[self.oldest_open].handle = None;
      self.oldest_open += 1;
      self.open_count -= 1;
    }
  }
  #[inline]
  fn push(&mut self, dir: CapDir, path: SlotPath) {
    if self.open_count >= self.max_open {
      self.evict_oldest();
    }
    self.slots.push(DirSlot { handle: Some(dir), path });
    self.open_count += 1;
  }
  fn reopen_top(&mut self, root: &WalkRoot) -> io::Result<()> {
    let Some(target) = self.slots.len().checked_sub(1) else {
      return Ok(());
    };
    if self.slots[target].handle.is_some() {
      return Ok(());
    }
    let mut anchor = target;
    while anchor > 0 && !matches!(self.slots[anchor].path, SlotPath::Anchor(_)) {
      anchor -= 1;
    }
    let SlotPath::Anchor(ref base) = self.slots[anchor].path else {
      return Err(io::Error::new(ErrorKind::NotFound, "missing walk root anchor"));
    };
    let mut rel = base.clone();
    for slot in &self.slots[anchor + 1..=target] {
      if let SlotPath::Child(ref seg) = slot.path {
        rel.push(seg);
      }
    }
    let opened = match root {
      WalkRoot::Confined { vd } => open_rel_walk_dir(&vd.dir, &rel)?,
      WalkRoot::Unconfined => open_walk_dir(None, &rel)?,
      WalkRoot::Uninit { .. } => return Err(io::Error::new(ErrorKind::NotFound, "walk not initialized")),
    };
    self.slots[target].handle = Some(opened);
    self.oldest_open = target;
    self.open_count = 1;
    Ok(())
  }
}
struct LocalWalkBackend {
  root: WalkRoot,
  follow_symlinks: bool,
  gitignore: bool,
  ignore: bool,
  custom_ignore_filenames: Vec<String>,
  leaf_matcher: Option<GlobMatcher>,
  min_depth: usize,
  rel_buf: String,
  dir_stack: DirStack,
  path_stack: Vec<PathBuf>,
  #[cfg(unix)]
  dir_buf: Vec<std::mem::MaybeUninit<u8>>,
}
fn open_walk_dir(parent: Option<&CapDir>, path: &Path) -> io::Result<CapDir> {
  match parent {
    Some(p) => open_dir_step(p, path.as_os_str(), false),
    None => open_dir_step(&open_ambient_dir(path)?, OsStr::new("."), false),
  }
}
fn open_rel_walk_dir(root_dir: &CapDir, rel: &Path) -> io::Result<CapDir> {
  reopen_rel_dir(root_dir, rel, false)
}
fn should_keep_file(leaf_matcher: Option<&GlobMatcher>, min_depth: usize, rel_buf: &mut String, name: &str, depth: usize, rel_prefix: &str) -> bool {
  let Some(matcher) = leaf_matcher else { return true };
  if depth < min_depth {
    return false;
  }
  if rel_prefix.is_empty() {
    matcher.is_match(name)
  } else {
    crate::service::join_rel_into(rel_buf, rel_prefix, name);
    matcher.is_match(rel_buf)
  }
}
fn read_local_ignore_file(dir: &CapDir, filename: &str) -> Option<String> {
  crate::local::confine::read_bounded_string_in_dir(dir, Path::new(filename), Path::new(filename), crate::service::MAX_GITIGNORE_BYTES).ok()
}
fn read_git_exclude_in_cap(anc_dir: &CapDir, anc_path: &Path, confined: Option<&ConfinedDir>, root_url: &Url, policy: Option<&FsPolicy>) -> (bool, Option<String>) {
  let Ok(m) = anc_dir.symlink_metadata(".git") else { return (false, None) };
  if m.file_type().is_symlink() {
    return (false, None);
  }
  let permits = |rel_or_abs: &Path| -> bool {
    let Some(pol) = policy else { return true };
    let url_res = match confined {
      Some(vd) => vd.join_canon_url(rel_or_abs, false, root_url),
      None => path_to_url(rel_or_abs, false, root_url),
    };
    url_res.is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ))
  };
  if m.is_dir() {
    let ex_path = anc_path.join(".git").join("info").join("exclude");
    let content = if permits(&ex_path)
      && let Ok(git_dir) = open_dir_step(anc_dir, OsStr::new(".git"), false)
      && let Ok(info_dir) = open_dir_step(&git_dir, OsStr::new("info"), false)
    {
      read_local_ignore_file(&info_dir, "exclude")
    } else {
      None
    };
    return (true, content);
  }
  if m.is_file() {
    let git_file_path = anc_path.join(".git");
    let content = if permits(&git_file_path)
      && let Some(text) = read_local_ignore_file(anc_dir, ".git")
      && let Some(raw_gitdir) = parse_gitdir_file(&text)
    {
      let raw_p = Path::new(raw_gitdir);
      match confined {
        Some(vd) => {
          let rel_gd = if raw_p.is_absolute() {
            clean_rel(&vd.canon_root, raw_p, root_url).or_else(|_| clean_rel(&vd.root, raw_p, root_url)).ok()
          } else {
            crate::local::confine::normalize_confined_rel_path(&anc_path.join(raw_p))
          };
          if let Some(gd_rel) = rel_gd
            && permits(&gd_rel.join("info").join("exclude"))
            && let Ok(gd_dir) = open_rel_walk_dir(&vd.dir, &gd_rel)
            && let Ok(info_dir) = open_dir_step(&gd_dir, OsStr::new("info"), false)
          {
            read_local_ignore_file(&info_dir, "exclude")
          } else {
            None
          }
        }
        None => {
          let gd_path = if raw_p.is_absolute() { raw_p.to_path_buf() } else { anc_path.join(raw_p) };
          if permits(&gd_path.join("info").join("exclude"))
            && let Ok(gd_dir) = open_walk_dir(None, &gd_path)
            && let Ok(info_dir) = open_dir_step(&gd_dir, OsStr::new("info"), false)
          {
            read_local_ignore_file(&info_dir, "exclude")
          } else {
            None
          }
        }
      }
    } else {
      None
    };
    return (true, content);
  }
  (false, None)
}
#[inline]
fn is_ignore_filename(gitignore: bool, ignore: bool, custom: &[String], name: &str) -> bool {
  (gitignore && name == ".gitignore") || (ignore && name == ".ignore") || custom.iter().any(|f| f == name)
}
struct ReadDirFilter<'a> {
  is_conf: bool,
  depth: usize,
  rel_prefix: &'a str,
  gitignore: bool,
  ignore: bool,
  custom_ignore_filenames: &'a [String],
  leaf_matcher: Option<&'a GlobMatcher>,
  min_depth: usize,
}

fn read_dir_entries_from_cap(dir: &CapDir, dir_url: &Url, filter: &ReadDirFilter<'_>, rel_buf: &mut String, #[cfg(unix)] dir_buf: &mut Vec<std::mem::MaybeUninit<u8>>) -> FsResult<Vec<DirEntry>> {
  let (mut entries, map_e) = (Vec::with_capacity(32), |e| err_for(filter.is_conf, e, dir_url, Op::Other));
  #[cfg(unix)]
  {
    use rustix::fs::{FileType, RawDir};
    use std::os::fd::AsFd as _;
    if dir_buf.is_empty() {
      dir_buf.resize(32 * 1024, std::mem::MaybeUninit::uninit());
    }
    let mut rd = RawDir::new(dir.as_fd(), dir_buf.as_mut_slice());
    while let Some(raw) = rd.next() {
      let ent = raw.map_err(|e| map_e(io::Error::from(e)))?;
      let name_bytes = ent.file_name().to_bytes();
      if name_bytes == b"." || name_bytes == b".." {
        continue;
      }
      let name_str = std::str::from_utf8(name_bytes).map_err(|_| inv(dir_url, "non-UTF-8 path"))?;
      let entry_type = match ent.file_type() {
        FileType::RegularFile => EntryType::File,
        FileType::Directory => EntryType::Directory,
        FileType::Symlink => EntryType::Symlink,
        FileType::Unknown => {
          let ft = dir.symlink_metadata(name_str).map_err(map_e)?.file_type();
          entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink())
        }
        _ => EntryType::Other,
      };
      if entry_type == EntryType::File
        && !is_ignore_filename(filter.gitignore, filter.ignore, filter.custom_ignore_filenames, name_str)
        && !should_keep_file(filter.leaf_matcher, filter.min_depth, rel_buf, name_str, filter.depth, filter.rel_prefix)
      {
        continue;
      }
      entries.push(DirEntry { name: name_str.to_owned(), entry_type });
    }
  }
  #[cfg(not(unix))]
  for raw in dir.entries().map_err(map_e)? {
    let ent = raw.map_err(map_e)?;
    let ft = ent.file_type().map_err(map_e)?;
    let name = decode_os(&ent.file_name(), dir_url)?;
    let entry_type = entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink());
    if entry_type == EntryType::File
      && !is_ignore_filename(filter.gitignore, filter.ignore, filter.custom_ignore_filenames, &name)
      && !should_keep_file(filter.leaf_matcher, filter.min_depth, rel_buf, &name, filter.depth, filter.rel_prefix)
    {
      continue;
    }
    entries.push(DirEntry { name, entry_type });
  }
  Ok(entries)
}

fn stat_child_in_cap(cur_dir: &CapDir, name: &str, url: &Url, is_conf: bool) -> FsResult<Option<Stats>> {
  let map = |e: io::Error| if e.kind() == ErrorKind::NotFound || (is_conf && is_escape_err(&e)) { Ok(None) } else { Err(err_for(is_conf, e, url, Op::Other)) };
  #[cfg(target_os = "linux")]
  match crate::local::io_util::statx_lstat(cur_dir, Path::new(name)) {
    Ok(st) => return Ok(Some(st)),
    Err(e) if e.raw_os_error() != Some(Errno::NOSYS.raw_os_error()) => return map(e),
    Err(_) => {}
  }
  cur_dir.symlink_metadata(name).map(|m| Some(cap_to_stats(&m))).or_else(map)
}

async fn load_local_ancestor_ignores(root_cap: &CapDir, root_anchor: &Path, confined: Option<&ConfinedDir>, root_url: &Url, opts: &WalkOptions, policy: Option<&FsPolicy>) -> Vec<AncestorIgnoreLayer> {
  struct LocalAncestorReader<'a> {
    root_cap: &'a CapDir,
    root_anchor: &'a Path,
    cur: &'a Path,
    confined: Option<&'a ConfinedDir>,
    root_url: &'a Url,
    policy: Option<&'a FsPolicy>,
  }
  impl LocalAncestorReader<'_> {
    fn permits(&self, path: &Path, is_dir: bool) -> bool {
      let Some(pol) = self.policy else { return true };
      let url_res = match self.confined {
        Some(vd) => vd.join_canon_url(path, is_dir, self.root_url),
        None => path_to_url(path, is_dir, self.root_url),
      };
      url_res.is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ))
    }
  }
  impl crate::service::AncestorIgnoreReader for LocalAncestorReader<'_> {
    type Dir = (PathBuf, Option<CapDir>);
    fn read_git_exclude_root(&self) -> impl Future<Output = (bool, Option<String>)> {
      std::future::ready(read_git_exclude_in_cap(self.root_cap, self.root_anchor, self.confined, self.root_url, self.policy))
    }
    fn step_parent(&mut self) -> Option<(String, crate::service::AncestorStep<Self::Dir>)> {
      if let Some(vd) = self.confined {
        if self.cur.as_os_str().is_empty() {
          return None;
        }
        let leaf = self.cur.file_name().and_then(OsStr::to_str)?.to_owned();
        let next = self.cur.parent().unwrap_or_else(|| Path::new(""));
        self.cur = next;
        if !self.permits(next, true) {
          return Some((leaf, crate::service::AncestorStep::Skip));
        }
        let cap = if next.as_os_str().is_empty() {
          None
        } else {
          let Ok(d) = open_rel_walk_dir(&vd.dir, next) else {
            return Some((leaf, crate::service::AncestorStep::Skip));
          };
          Some(d)
        };
        Some((leaf, crate::service::AncestorStep::Dir((next.to_path_buf(), cap))))
      } else {
        let parent = self.cur.parent()?;
        if parent == self.cur {
          return None;
        }
        let leaf = self.cur.file_name().and_then(OsStr::to_str)?.to_owned();
        self.cur = parent;
        if !self.permits(parent, true) {
          return Some((leaf, crate::service::AncestorStep::Skip));
        }
        let Ok(d) = open_walk_dir(None, parent) else {
          return Some((leaf, crate::service::AncestorStep::Skip));
        };
        Some((leaf, crate::service::AncestorStep::Dir((parent.to_path_buf(), Some(d)))))
      }
    }
    fn read_git_exclude(&self, (path, cap): &Self::Dir) -> impl Future<Output = (bool, Option<String>)> {
      let dir = cap.as_ref().or_else(|| self.confined.map(|vd| &vd.dir));
      std::future::ready(dir.map_or((false, None), |d| read_git_exclude_in_cap(d, path, self.confined, self.root_url, self.policy)))
    }
    fn read_ignore_file(&self, (path, cap): &Self::Dir, filename: &str) -> impl Future<Output = Option<String>> {
      let dir = cap.as_ref().or_else(|| self.confined.map(|vd| &vd.dir));
      let content = if self.permits(&path.join(filename), false) { dir.and_then(|d| read_local_ignore_file(d, filename)) } else { None };
      std::future::ready(content)
    }
    fn read_global_ignore(&self) -> impl Future<Output = Option<String>> {
      let content = if self.confined.is_none()
        && let Some(global_path) = crate::service::resolve_global_gitignore_path(self.policy)
        && self.permits(&global_path, false)
      {
        crate::local::confine::read_bounded_string(&global_path, crate::service::MAX_GITIGNORE_BYTES).ok()
      } else {
        None
      };
      std::future::ready(content)
    }
  }
  crate::service::collect_ancestor_ignores(LocalAncestorReader { root_cap, root_anchor, cur: root_anchor, confined, root_url, policy }, opts).await
}

impl LocalWalkBackend {
  fn read_dir_entries(&mut self, dir_url: &Url, is_conf: bool, depth: usize, rel_prefix: &str) -> FsResult<Option<Vec<DirEntry>>> {
    let Some(dir) = self.dir_stack.top() else { return Ok(None) };
    let filter = ReadDirFilter {
      is_conf,
      depth,
      rel_prefix,
      gitignore: self.gitignore,
      ignore: self.ignore,
      custom_ignore_filenames: &self.custom_ignore_filenames,
      leaf_matcher: self.leaf_matcher.as_ref(),
      min_depth: self.min_depth,
    };
    read_dir_entries_from_cap(
      dir, dir_url, &filter, &mut self.rel_buf, #[cfg(unix)]
      &mut self.dir_buf,
    )
    .map(Some)
  }
  fn read_dir_inner(&mut self, dir: &LocalWalkDir, dir_url: &Url, depth: usize, rel_prefix: &str) -> FsResult<Option<Vec<DirEntry>>> {
    let is_conf = matches!(self.root, WalkRoot::Confined { .. });
    if !matches!(dir, LocalWalkDir::Root) {
      let target_len = depth.saturating_sub(1);
      self.dir_stack.truncate(target_len);
      if self.follow_symlinks {
        self.path_stack.truncate(target_len);
      }
      let open_res = match dir {
        LocalWalkDir::Child(leaf) => {
          if let Err(e) = self.dir_stack.reopen_top(&self.root) {
            Err(e)
          } else {
            if self.dir_stack.open_count >= self.dir_stack.max_open && self.dir_stack.oldest_open + 1 < self.dir_stack.slots.len() {
              self.dir_stack.evict_oldest();
            }
            let Some(parent) = self.dir_stack.top() else { return Ok(None) };
            open_walk_dir(Some(parent), Path::new(leaf)).map(|d| (d, SlotPath::Child(leaf.clone()), self.follow_symlinks.then(|| self.path_stack.last().map(|p| p.join(leaf))).flatten()))
          }
        }
        LocalWalkDir::Jump(tp) => {
          if self.dir_stack.open_count >= self.dir_stack.max_open {
            self.dir_stack.evict_oldest();
          }
          match &self.root {
            WalkRoot::Confined { vd } => open_rel_walk_dir(&vd.dir, tp),
            WalkRoot::Unconfined => open_walk_dir(None, tp),
            WalkRoot::Uninit { .. } => return Ok(None),
          }
          .map(|d| (d, SlotPath::Anchor(tp.clone()), self.follow_symlinks.then(|| tp.clone())))
        }
        LocalWalkDir::Root => return Ok(None),
      };
      match open_res {
        Ok((opened, slot_path, next_path)) => {
          self.dir_stack.push(opened, slot_path);
          if let Some(p) = next_path {
            self.path_stack.push(p);
          }
        }
        Err(e) => {
          let fe = err_for(is_conf, e, dir_url, Op::Other);
          return if is_conf && fe.code == FsErrorCode::InterceptDenied { Ok(None) } else { Err(fe) };
        }
      }
    }
    self.read_dir_entries(dir_url, is_conf, depth, rel_prefix)
  }
}

impl WalkBackend for LocalWalkBackend {
  type Dir = LocalWalkDir;
  fn child_dir(_parent: &LocalWalkDir, name: &str) -> LocalWalkDir {
    LocalWalkDir::Child(name.to_owned())
  }
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> impl Future<Output = FsResult<Option<(LocalWalkDir, Option<u64>, Option<Url>)>>> {
    std::future::ready((|| {
      let WalkRoot::Uninit { root_path, roots } = std::mem::replace(&mut self.root, WalkRoot::Unconfined) else { return Ok(None) };
      self.follow_symlinks = follow_symlinks;
      let entry = to_entry(&to_path_cow(root_url)?.0).into_owned();
      let (opened, canon, root_rel) = if let Some(rp) = root_path {
        let vd = get_or_open_root(Some(&roots), &rp, root_url, Op::Other)?;
        let start_rel = clean_rel(&rp, &entry, root_url)?;
        let rr = if start_rel.as_os_str().is_empty() { PathBuf::new() } else { vd.resolve_rel(&start_rel, true, root_url, false)?.0 };
        let opened = open_rel_walk_dir(&vd.dir, &rr).map_err(|e| err_for(true, e, root_url, Op::Other))?;
        let canon = follow_symlinks.then(|| vd.join_canon_url(&rr, true, root_url)).transpose()?;
        self.root = WalkRoot::Confined { vd };
        (opened, canon, rr)
      } else {
        let opened = open_walk_dir(None, &entry).map_err(|e| io_err(e, root_url, Op::Other))?;
        let canon = follow_symlinks.then(|| resolve_realpath_sync(&entry, true, None, None, root_url, false)).transpose()?;
        (opened, canon, entry)
      };
      let dev = same_fs.then(|| opened.dir_metadata().ok().and_then(|m| cap_to_stats(&m).dev)).flatten();
      if follow_symlinks {
        self.path_stack.push(root_rel.clone());
      }
      self.dir_stack.push_root(opened, root_rel);
      Ok(Some((LocalWalkDir::Root, dev, canon)))
    })())
  }
  fn read_dir(&mut self, dir: &LocalWalkDir, dir_url: &Url, depth: usize) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready(self.read_dir_inner(dir, dir_url, depth, ""))
  }
  fn read_dir_with_rel(&mut self, dir: &LocalWalkDir, dir_url: &Url, depth: usize, rel: &str) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready(self.read_dir_inner(dir, dir_url, depth, rel))
  }
  fn stat_child(&self, _parent: &LocalWalkDir, name: &str, url: &Url) -> impl Future<Output = FsResult<Option<Stats>>> {
    std::future::ready((|| {
      let Some(cur_dir) = self.dir_stack.top() else { return Ok(None) };
      stat_child_in_cap(cur_dir, name, url, matches!(self.root, WalkRoot::Confined { .. }))
    })())
  }
  fn resolve_symlink(&mut self, _parent: &LocalWalkDir, name: &str, sym_url: &Url) -> impl Future<Output = FsResult<Option<WalkSymTarget<LocalWalkDir>>>> {
    std::future::ready((|| {
      let path = self.path_stack.last().map_or_else(|| PathBuf::from(name), |p| p.join(name));
      match &self.root {
        WalkRoot::Confined { vd } => {
          let (rr, _, leaf_meta) = vd.resolve_rel(&path, false, sym_url, false)?;
          let m = leaf_meta.map_or_else(|| cap_meta(&vd.dir, &rr, true).map_err(|e| err_for(true, e, sym_url, Op::Other)), Ok)?;
          let st = cap_to_stats(&m);
          Ok(Some(WalkSymTarget { canonical: vd.join_canon_url(&rr, st.entry_type == EntryType::Directory, sym_url)?, entry_type: st.entry_type, target_dir: LocalWalkDir::Jump(rr), stats: Some(st) }))
        }
        WalkRoot::Unconfined => {
          let canon = resolve_realpath_sync(&path, false, None, None, sym_url, false)?;
          let cp = to_path_cow(&canon)?.0.into_owned();
          let st = std_to_stats(&std::fs::metadata(&cp).map_err(|e| io_err(e, sym_url, Op::Other))?);
          Ok(Some(WalkSymTarget { canonical: canon, entry_type: st.entry_type, target_dir: LocalWalkDir::Jump(cp), stats: Some(st) }))
        }
        WalkRoot::Uninit { .. } => Ok(None),
      }
    })())
  }
  fn read_ignore_file(&self, _dir: &LocalWalkDir, _dir_url: &Url, filename: &str) -> impl Future<Output = Option<String>> {
    std::future::ready(self.dir_stack.top().and_then(|dir| read_local_ignore_file(dir, filename)))
  }
  async fn load_ancestor_ignores(&self, root_url: &Url, opts: &WalkOptions, policy: Option<&FsPolicy>) -> Vec<AncestorIgnoreLayer> {
    let Some(SlotPath::Anchor(root_anchor)) = self.dir_stack.slots.first().map(|s| &s.path) else {
      return Vec::new();
    };
    let Some(top) = self.dir_stack.top() else {
      return Vec::new();
    };
    let confined = match &self.root {
      WalkRoot::Confined { vd } => Some(vd.as_ref()),
      WalkRoot::Unconfined => None,
      WalkRoot::Uninit { .. } => return Vec::new(),
    };
    load_local_ancestor_ignores(top, root_anchor, confined, root_url, opts, policy).await
  }
}

impl LocalWalkState {
  pub(in crate::local) fn new(
    root_url: Url, root_path: Option<PathBuf>, roots: Arc<RootCache>, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>,
  ) -> Self {
    let leaf_matcher = (!opts.follow_symlinks && opts.filter_entry.is_none()).then(|| matcher.clone()).flatten();
    let (min_depth, max_open, gitignore, ignore, custom_ignore_filenames) = (opts.min_depth, opts.max_open.max(1), opts.gitignore, opts.ignore, opts.custom_ignore_filenames.clone());
    let driver = WalkDriver::new(root_url, opts, exclude, matcher, policy);
    let backend = LocalWalkBackend {
      root: WalkRoot::Uninit { root_path, roots },
      follow_symlinks: false,
      gitignore,
      ignore,
      custom_ignore_filenames,
      leaf_matcher,
      min_depth,
      rel_buf: String::new(),
      dir_stack: DirStack::new(max_open),
      path_stack: Vec::new(),
      #[cfg(unix)]
      dir_buf: Vec::new(),
    };
    Self { driver, backend }
  }
}
pub(in crate::local) fn walk_next_batch(mut state: LocalWalkState) -> (VecDeque<FsResult<WalkEntry>>, Option<LocalWalkState>) {
  let mut batch = VecDeque::with_capacity(WALK_BATCH.min(1024));
  while batch.len() < WALK_BATCH && !state.driver.is_done() {
    match state.driver.next_entry_sync(&mut state.backend).transpose() {
      Some(Ok(entry)) => batch.push_back(Ok(entry)),
      Some(Err(err)) => {
        batch.push_back(Err(err));
        if state.driver.is_done() {
          return (batch, None);
        }
      }
      None => return (batch, None),
    }
  }
  (batch, (!state.driver.is_done()).then_some(state))
}

struct ParallelTask {
  path: PathBuf,
  dir_url: Url,
  canon: Option<Url>,
  rel: String,
  depth: usize,
  ignore: Option<Arc<crate::service::IgnoreChain>>,
}

struct ParallelWalkQueue {
  tasks: VecDeque<ParallelTask>,
  active: usize,
  done: bool,
}

fn poll_ready<T>(fut: impl std::future::Future<Output = T>) -> T {
  let Poll::Ready(val) = std::pin::pin!(fut).poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) else { unreachable!("sync local future yielded Pending") };
  val
}

pub(in crate::local) struct ParallelWalkConfig {
  pub(in crate::local) root_url: Url,
  pub(in crate::local) root_path: Option<PathBuf>,
  pub(in crate::local) roots: Arc<RootCache>,
  pub(in crate::local) opts: WalkOptions,
  pub(in crate::local) exclude: Option<GlobMatcher>,
  pub(in crate::local) matcher: Option<GlobMatcher>,
  pub(in crate::local) policy: Option<Arc<FsPolicy>>,
  pub(in crate::local) threads: usize,
}

struct ParallelWalkInit {
  confined: Option<Arc<ConfinedDir>>,
  root_cap: CapDir,
  init_canon: Option<Url>,
  root_anchor: PathBuf,
}

pub(in crate::local) fn walk_parallel_stream(cfg: ParallelWalkConfig) -> futures_util::stream::BoxStream<'static, FsResult<WalkEntry>> {
  let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<FsResult<WalkEntry>>>(cfg.threads.saturating_mul(2).max(2));
  let stream_url = cfg.root_url.clone();
  let spawn_res = std::thread::Builder::new().name("cordis-fs-walk".into()).spawn(move || {
    run_parallel_walk(cfg, tx);
  });
  match spawn_res {
    Ok(_handle) => batched_stream(rx, VecDeque::new(), stream_url, |rx, _| match rx.recv() {
      Ok(batch) => Ok((VecDeque::from(batch), Some(rx))),
      Err(_) => Ok((VecDeque::new(), None)),
    }),
    Err(e) => Box::pin(stream::once(std::future::ready(Err(io_err(e, &stream_url, Op::Other))))),
  }
}

fn run_parallel_walk(cfg: ParallelWalkConfig, tx: std::sync::mpsc::SyncSender<Vec<FsResult<WalkEntry>>>) {
  let ParallelWalkConfig { root_url, root_path, roots, opts, exclude, matcher, policy, threads } = cfg;
  use crate::service::{GitignoreLayer, IgnoreChain, IgnoreScope, join_child_url};
  use std::sync::{
    Condvar,
    atomic::{AtomicBool, AtomicUsize},
  };

  if let Err(e) = crate::entry::validate_walk_opts(&opts, &root_url) {
    let _ = tx.send(vec![Err(e)]);
    return;
  }
  if let Some(pol) = policy.as_deref()
    && !pol.permits(&root_url, FsPermissionSet::READ)
  {
    let _ = tx.send(vec![Err(denied(&root_url, format!("policy denied walk() for {root_url}")))]);
    return;
  }
  if opts.max_depth == Some(0) || opts.max_entries == Some(0) {
    return;
  }

  let entry = match to_path_cow(&root_url) {
    Ok((p, _)) => to_entry(&p).into_owned(),
    Err(e) => {
      let _ = tx.send(vec![Err(e)]);
      return;
    }
  };

  let init_res: FsResult<ParallelWalkInit> = (|| {
    if let Some(rp) = root_path {
      let vd = get_or_open_root(Some(&roots), &rp, &root_url, Op::Other)?;
      let start_rel = clean_rel(&rp, &entry, &root_url)?;
      let rr = if start_rel.as_os_str().is_empty() { PathBuf::new() } else { vd.resolve_rel(&start_rel, true, &root_url, false)?.0 };
      let opened = open_rel_walk_dir(&vd.dir, &rr).map_err(|e| err_for(true, e, &root_url, Op::Other))?;
      let canon = opts.follow_symlinks.then(|| vd.join_canon_url(&rr, true, &root_url)).transpose()?;
      Ok(ParallelWalkInit { confined: Some(vd), root_cap: opened, init_canon: canon, root_anchor: rr })
    } else {
      let opened = open_walk_dir(None, &entry).map_err(|e| io_err(e, &root_url, Op::Other))?;
      let canon = opts.follow_symlinks.then(|| resolve_realpath_sync(&entry, true, None, None, &root_url, false)).transpose()?;
      Ok(ParallelWalkInit { confined: None, root_cap: opened, init_canon: canon, root_anchor: entry })
    }
  })();

  let ParallelWalkInit { confined, root_cap, init_canon, root_anchor } = match init_res {
    Ok(v) => v,
    Err(e) => {
      let _ = tx.send(vec![Err(e)]);
      return;
    }
  };

  let root_dev = opts.same_file_system.then(|| root_cap.dir_metadata().ok().and_then(|m| cap_to_stats(&m).dev)).flatten();
  let visited = Mutex::new(cordis_core::FastSet::default());
  let visit_canon = |mut canon: Url| -> Option<Url> {
    crate::path::ensure_trailing_slash(&mut canon);
    let permitted = policy.as_deref().is_none_or(|p| p.permits(&canon, FsPermissionSet::READ));
    (permitted && lock_mutex(&visited).insert(canon.clone())).then_some(canon)
  };
  let init_canon = init_canon.and_then(&visit_canon);

  let init_ignore = if opts.needs_ancestor_ignores() {
    let layers = poll_ready(load_local_ancestor_ignores(&root_cap, &root_anchor, confined.as_deref(), &root_url, &opts, policy.as_deref()));
    IgnoreChain::from_ancestors(layers)
  } else {
    None
  };
  drop(root_cap);

  let leaf_matcher = (!opts.follow_symlinks && opts.filter_entry.is_none()).then(|| matcher.clone()).flatten();
  let queue = Mutex::new(ParallelWalkQueue {
    tasks: VecDeque::from([ParallelTask { path: root_anchor, dir_url: root_url.clone(), canon: init_canon, rel: String::new(), depth: 1, ignore: init_ignore }]),
    active: 0,
    done: false,
  });
  let cvar = Condvar::new();
  let stop = AtomicBool::new(false);
  let emitted = AtomicUsize::new(0);

  let worker_fn = || {
    let is_conf = confined.is_some();
    let mut rel_buf = String::new();
    let mut ignore_buf = String::new();
    let mut batch: Vec<FsResult<WalkEntry>> = Vec::with_capacity(256);
    #[cfg(unix)]
    let mut dir_buf: Vec<std::mem::MaybeUninit<u8>> = Vec::new();

    let flush_batch = |batch: &mut Vec<FsResult<WalkEntry>>| -> bool {
      if batch.is_empty() {
        return true;
      }
      if tx.send(std::mem::take(batch)).is_err() {
        stop.store(true, Ordering::Release);
        cvar.notify_all();
        return false;
      }
      true
    };

    let try_claim_slot = || -> bool {
      let Some(max) = opts.max_entries else { return true };
      let prev = emitted.fetch_add(1, Ordering::AcqRel);
      if prev < max {
        true
      } else {
        stop.store(true, Ordering::Release);
        cvar.notify_all();
        false
      }
    };

    loop {
      let task = {
        let mut q = lock_mutex(&queue);
        loop {
          if stop.load(Ordering::Acquire) || q.done {
            return;
          }
          if let Some(t) = q.tasks.pop_front() {
            q.active += 1;
            break t;
          }
          q = cvar.wait(q).unwrap_or_else(|e| e.into_inner());
        }
      };

      let mut new_tasks: Vec<ParallelTask> = Vec::new();
      let open_res = match confined.as_deref() {
        Some(vd) => open_rel_walk_dir(&vd.dir, &task.path),
        None => open_walk_dir(None, &task.path),
      };
      let dir_cap = match open_res {
        Ok(d) => Some(d),
        Err(e) => {
          let fe = err_for(is_conf, e, &task.dir_url, Op::Other);
          if !(is_conf && fe.code == FsErrorCode::InterceptDenied) {
            batch.push(Err(fe));
          }
          None
        }
      };

      if let Some(dir_cap) = dir_cap {
        let filter = ReadDirFilter {
          is_conf,
          depth: task.depth,
          rel_prefix: &task.rel,
          gitignore: opts.gitignore,
          ignore: opts.ignore,
          custom_ignore_filenames: &opts.custom_ignore_filenames,
          leaf_matcher: leaf_matcher.as_ref(),
          min_depth: opts.min_depth,
        };
        match read_dir_entries_from_cap(
          &dir_cap, &task.dir_url, &filter, &mut rel_buf, #[cfg(unix)]
          &mut dir_buf,
        ) {
          Err(fe) => batch.push(Err(fe)),
          Ok(mut entries) => {
            let mut dir_ignore = task.ignore;
            if opts.has_dir_ignore_files() {
              for filename in opts.dir_ignore_filenames() {
                if entries.iter().any(|e| e.name == filename && e.entry_type != EntryType::Directory)
                  && let Some(content) = read_local_ignore_file(&dir_cap, filename)
                  && let Some(layer) = GitignoreLayer::parse(&content)
                {
                  dir_ignore = Some(Arc::new(IgnoreChain { parent: dir_ignore.take(), scope: IgnoreScope::Descendant(task.rel.len()), layer }));
                }
              }
            }
            if let Some(cmp) = opts.sort_by.as_ref() {
              entries.sort_unstable_by(|a, b| cmp(a, b));
            } else if opts.sort {
              entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            }

            let rel_is_name = task.rel.is_empty();
            for DirEntry { name, entry_type: raw_type } in entries {
              if stop.load(Ordering::Acquire) {
                break;
              }
              let is_dir = raw_type == EntryType::Directory;
              let is_sym = raw_type == EntryType::Symlink && opts.follow_symlinks;
              let depth = task.depth;
              if !rel_is_name {
                crate::service::join_rel_into(&mut rel_buf, &task.rel, &name);
              }
              let rel_str = if rel_is_name { name.as_str() } else { rel_buf.as_str() };
              let is_ignored = (opts.ignore_hidden && name.starts_with('.')) || dir_ignore.as_deref().is_some_and(|ig| ig.is_ignored(&name, rel_str, is_dir, &mut ignore_buf));
              let is_excluded = exclude.as_ref().is_some_and(|ex| if is_dir { ex.is_match_dir(rel_str) } else { ex.is_match(rel_str) });
              let allows = |et: EntryType| opts.filter_entry.as_ref().is_none_or(|f| f(&crate::WalkFilterEntry { name: &name, relative_path: rel_str, entry_type: et, depth }));
              if is_ignored || is_excluded || (!is_sym && !allows(raw_type)) {
                continue;
              }
              let descend = (is_dir || is_sym) && opts.max_depth.is_none_or(|m| depth < m) && (!is_dir || matcher.as_ref().is_none_or(|m| m.may_match_descendant(rel_str)));
              let matches_entry =
                |d_flag: bool| depth >= opts.min_depth && (!d_flag || opts.include_dirs) && matcher.as_ref().is_none_or(|m| if d_flag { m.is_match_dir(rel_str) } else { m.is_match(rel_str) });
              let (can_yield, can_yield_dir) = (matches_entry(is_dir), is_sym && matches_entry(true));
              if !(descend || can_yield || can_yield_dir || (is_dir && opts.follow_symlinks)) {
                continue;
              }
              let entry_url = if is_sym || can_yield || (is_dir && descend) {
                match join_child_url(&task.dir_url, &name) {
                  Ok(u) => Some(u),
                  Err(e) => {
                    batch.push(Err(e));
                    continue;
                  }
                }
              } else {
                None
              };
              let canon_child = if is_dir
                && opts.follow_symlinks
                && let Some(bc) = task.canon.as_ref()
              {
                let child_canon = match join_child_url(bc, &name) {
                  Ok(u) => u,
                  Err(e) => {
                    batch.push(Err(e));
                    continue;
                  }
                };
                let Some(c) = visit_canon(child_canon) else { continue };
                Some(c)
              } else {
                None
              };
              let crosses_fs = |dev: Option<u64>| opts.same_file_system && root_dev.is_some() && dev.is_some() && dev != root_dev;
              let rel_owned = if rel_is_name { name.clone() } else { rel_buf.clone() };

              if is_dir {
                let need_stat = (opts.stat && can_yield) || (opts.same_file_system && root_dev.is_some() && descend);
                let st = if need_stat {
                  match stat_child_in_cap(&dir_cap, &name, entry_url.as_ref().unwrap_or(&root_url), is_conf) {
                    Ok(s) => s,
                    Err(e) => {
                      batch.push(Err(e));
                      continue;
                    }
                  }
                } else {
                  None
                };
                if descend && !crosses_fs(st.as_ref().and_then(|s| s.dev)) {
                  new_tasks.push(ParallelTask {
                    path: task.path.join(&name),
                    dir_url: entry_url.clone().unwrap_or_else(|| root_url.clone()),
                    canon: canon_child,
                    rel: rel_owned.clone(),
                    depth: depth + 1,
                    ignore: dir_ignore.clone(),
                  });
                }
                if can_yield && let Some(url) = entry_url {
                  if !try_claim_slot() {
                    break;
                  }
                  batch.push(Ok(WalkEntry { url, relative_path: rel_owned, entry_type: EntryType::Directory, depth, stat: opts.stat.then_some(st).flatten() }));
                }
              } else if is_sym {
                let sym_url = entry_url.unwrap_or_else(|| root_url.clone());
                let sym_path = task.path.join(&name);
                let sym_res: FsResult<(Url, EntryType, PathBuf, Stats)> = match confined.as_deref() {
                  Some(vd) => (|| {
                    let (rr, _, leaf_meta) = vd.resolve_rel(&sym_path, false, &sym_url, false)?;
                    let m = leaf_meta.map_or_else(|| cap_meta(&vd.dir, &rr, true).map_err(|e| err_for(true, e, &sym_url, Op::Other)), Ok)?;
                    let st = cap_to_stats(&m);
                    Ok((vd.join_canon_url(&rr, st.entry_type == EntryType::Directory, &sym_url)?, st.entry_type, rr, st))
                  })(),
                  None => (|| {
                    let canon = resolve_realpath_sync(&sym_path, false, None, None, &sym_url, false)?;
                    let cp = to_path_cow(&canon)?.0.into_owned();
                    let st = std_to_stats(&std::fs::metadata(&cp).map_err(|e| io_err(e, &sym_url, Op::Other))?);
                    Ok((canon, st.entry_type, cp, st))
                  })(),
                };
                match sym_res {
                  Ok((canon, et, target_path, st)) => {
                    if !policy.as_deref().is_none_or(|p| p.permits(&canon, FsPermissionSet::READ)) {
                      continue;
                    }
                    let dev = st.dev;
                    let stat = opts.stat.then_some(st);
                    if et == EntryType::Directory {
                      let dir_ignored = dir_ignore.as_deref().is_some_and(|ig| ig.is_ignored(&name, rel_str, true, &mut ignore_buf));
                      let dir_excluded = exclude.as_ref().is_some_and(|ex| ex.is_match_dir(rel_str));
                      if dir_ignored || dir_excluded || !allows(EntryType::Directory) {
                        continue;
                      }
                      let Some(c) = visit_canon(canon) else { continue };
                      if descend && !crosses_fs(dev) {
                        new_tasks.push(ParallelTask { path: target_path, dir_url: sym_url.clone(), canon: Some(c), rel: rel_owned.clone(), depth: depth + 1, ignore: dir_ignore.clone() });
                      }
                      if can_yield_dir {
                        if !try_claim_slot() {
                          break;
                        }
                        batch.push(Ok(WalkEntry { url: sym_url, relative_path: rel_owned, entry_type: EntryType::Directory, depth, stat }));
                      }
                    } else if allows(et) && can_yield {
                      if !try_claim_slot() {
                        break;
                      }
                      batch.push(Ok(WalkEntry { url: sym_url, relative_path: rel_owned, entry_type: et, depth, stat }));
                    }
                  }
                  Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
                  Err(e) if e.code == FsErrorCode::NotFound => {
                    if allows(EntryType::Symlink) && can_yield {
                      let stat = if opts.stat {
                        match stat_child_in_cap(&dir_cap, &name, &sym_url, is_conf) {
                          Ok(s) => s,
                          Err(se) => {
                            batch.push(Err(se));
                            continue;
                          }
                        }
                      } else {
                        None
                      };
                      if !try_claim_slot() {
                        break;
                      }
                      batch.push(Ok(WalkEntry { url: sym_url, relative_path: rel_owned, entry_type: EntryType::Symlink, depth, stat }));
                    }
                  }
                  Err(e) => batch.push(Err(e)),
                }
              } else if can_yield {
                let url = entry_url.unwrap_or_else(|| root_url.clone());
                let stat = if opts.stat {
                  match stat_child_in_cap(&dir_cap, &name, &url, is_conf) {
                    Ok(s) => s,
                    Err(e) => {
                      batch.push(Err(e));
                      continue;
                    }
                  }
                } else {
                  None
                };
                if !try_claim_slot() {
                  break;
                }
                batch.push(Ok(WalkEntry { url, relative_path: rel_owned, entry_type: raw_type, depth, stat }));
              }

              if batch.len() >= 256 && !flush_batch(&mut batch) {
                break;
              }
            }
          }
        }
      }

      if !flush_batch(&mut batch) {
        return;
      }

      let notify = {
        let mut q = lock_mutex(&queue);
        let pushed = !new_tasks.is_empty();
        if !stop.load(Ordering::Acquire) {
          q.tasks.extend(new_tasks);
        }
        q.active -= 1;
        if q.tasks.is_empty() && q.active == 0 {
          q.done = true;
          true
        } else {
          pushed
        }
      };
      if notify {
        cvar.notify_all();
      }
    }
  };

  std::thread::scope(|s| {
    for _ in 1..threads {
      let _ = s.spawn(worker_fn);
    }
    worker_fn();
  });
}
