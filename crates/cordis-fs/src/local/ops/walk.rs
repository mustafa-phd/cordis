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
impl LocalWalkBackend {
  fn read_dir_entries(&mut self, dir_url: &Url, is_conf: bool, depth: usize, rel_prefix: &str) -> FsResult<Option<Vec<DirEntry>>> {
    let Some(dir) = self.dir_stack.top() else { return Ok(None) };
    let (mut entries, map_e) = (Vec::with_capacity(32), |e| err_for(is_conf, e, dir_url, Op::Other));
    #[cfg(unix)]
    {
      use rustix::fs::{FileType, RawDir};
      use std::os::fd::AsFd as _;
      if self.dir_buf.is_empty() {
        self.dir_buf.resize(32 * 1024, std::mem::MaybeUninit::uninit());
      }
      let mut rd = RawDir::new(dir.as_fd(), self.dir_buf.as_mut_slice());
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
          && !is_ignore_filename(self.gitignore, self.ignore, &self.custom_ignore_filenames, name_str)
          && !should_keep_file(self.leaf_matcher.as_ref(), self.min_depth, &mut self.rel_buf, name_str, depth, rel_prefix)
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
        && !is_ignore_filename(self.gitignore, self.ignore, &self.custom_ignore_filenames, &name)
        && !should_keep_file(self.leaf_matcher.as_ref(), self.min_depth, &mut self.rel_buf, &name, depth, rel_prefix)
      {
        continue;
      }
      entries.push(DirEntry { name, entry_type });
    }
    Ok(Some(entries))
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
      let is_conf = matches!(self.root, WalkRoot::Confined { .. });
      let map = |e: io::Error| if e.kind() == ErrorKind::NotFound || (is_conf && is_escape_err(&e)) { Ok(None) } else { Err(err_for(is_conf, e, url, Op::Other)) };
      #[cfg(target_os = "linux")]
      match crate::local::io_util::statx_lstat(cur_dir, Path::new(name)) {
        Ok(st) => return Ok(Some(st)),
        Err(e) if e.raw_os_error() != Some(Errno::NOSYS.raw_os_error()) => return map(e),
        Err(_) => {}
      }
      cur_dir.symlink_metadata(name).map(|m| Some(cap_to_stats(&m))).or_else(map)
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
  fn load_ancestor_ignores(&self, root_url: &Url, opts: &WalkOptions, policy: Option<&FsPolicy>) -> impl Future<Output = Vec<AncestorIgnoreLayer>> {
    std::future::ready((|| {
      let Some(SlotPath::Anchor(root_anchor)) = self.dir_stack.slots.first().map(|s| &s.path) else {
        return Vec::new();
      };
      let want_parents = opts.parents && opts.has_dir_ignore_files();
      let mut found_git = false;
      let mut git_exclude: Option<AncestorIgnoreLayer> = None;
      let mut anc_groups: Vec<Vec<AncestorIgnoreLayer>> = Vec::new();
      let mut prefix = String::new();
      match &self.root {
        WalkRoot::Confined { vd } => {
          if opts.git_exclude
            && let Some(top) = self.dir_stack.top()
          {
            let (found, content) = read_git_exclude_in_cap(top, root_anchor, Some(vd), root_url, policy);
            found_git = found;
            if let Some(content) = content {
              git_exclude = Some(AncestorIgnoreLayer { prefix: String::new(), content });
            }
          }
          let mut cur_rel = root_anchor.as_path();
          while !cur_rel.as_os_str().is_empty() && (want_parents || (opts.git_exclude && !found_git)) {
            let Some(leaf) = cur_rel.file_name().and_then(OsStr::to_str) else { break };
            if prefix.is_empty() {
              prefix = leaf.to_owned();
            } else {
              prefix = format!("{leaf}/{prefix}");
            }
            cur_rel = cur_rel.parent().unwrap_or_else(|| Path::new(""));
            if let Some(pol) = policy
              && !vd.join_canon_url(cur_rel, true, root_url).is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ))
            {
              continue;
            }
            let opened;
            let anc_dir = if cur_rel.as_os_str().is_empty() {
              &vd.dir
            } else {
              let Ok(d) = open_rel_walk_dir(&vd.dir, cur_rel) else { continue };
              opened = d;
              &opened
            };
            if opts.git_exclude && !found_git {
              let (found, content) = read_git_exclude_in_cap(anc_dir, cur_rel, Some(vd), root_url, policy);
              found_git = found;
              if let Some(content) = content {
                git_exclude = Some(AncestorIgnoreLayer { prefix: prefix.clone(), content });
              }
            }
            if want_parents {
              let mut group = Vec::new();
              for filename in opts.dir_ignore_filenames() {
                if policy.is_none_or(|pol| vd.join_canon_url(&cur_rel.join(filename), false, root_url).is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ)))
                  && let Some(content) = read_local_ignore_file(anc_dir, filename)
                {
                  group.push(AncestorIgnoreLayer { prefix: prefix.clone(), content });
                }
              }
              if !group.is_empty() {
                anc_groups.push(group);
              }
            }
          }
        }
        WalkRoot::Unconfined => {
          if opts.git_exclude
            && let Some(top) = self.dir_stack.top()
          {
            let (found, content) = read_git_exclude_in_cap(top, root_anchor, None, root_url, policy);
            found_git = found;
            if let Some(content) = content {
              git_exclude = Some(AncestorIgnoreLayer { prefix: String::new(), content });
            }
          }
          let mut cur_path = root_anchor.as_path();
          while (want_parents || (opts.git_exclude && !found_git))
            && let Some(parent) = cur_path.parent()
          {
            if parent == cur_path {
              break;
            }
            let Some(leaf) = cur_path.file_name().and_then(OsStr::to_str) else { break };
            if prefix.is_empty() {
              prefix = leaf.to_owned();
            } else {
              prefix = format!("{leaf}/{prefix}");
            }
            cur_path = parent;
            if let Some(pol) = policy
              && !path_to_url(cur_path, true, root_url).is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ))
            {
              continue;
            }
            let Ok(anc_dir) = open_walk_dir(None, cur_path) else { continue };
            if opts.git_exclude && !found_git {
              let (found, content) = read_git_exclude_in_cap(&anc_dir, cur_path, None, root_url, policy);
              found_git = found;
              if let Some(content) = content {
                git_exclude = Some(AncestorIgnoreLayer { prefix: prefix.clone(), content });
              }
            }
            if want_parents {
              let mut group = Vec::new();
              for filename in opts.dir_ignore_filenames() {
                if policy.is_none_or(|pol| path_to_url(&cur_path.join(filename), false, root_url).is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ)))
                  && let Some(content) = read_local_ignore_file(&anc_dir, filename)
                {
                  group.push(AncestorIgnoreLayer { prefix: prefix.clone(), content });
                }
              }
              if !group.is_empty() {
                anc_groups.push(group);
              }
            }
          }
        }
        WalkRoot::Uninit { .. } => {}
      }
      let mut out = Vec::new();
      if opts.git_global
        && let Some(global_path) = crate::service::resolve_global_gitignore_path()
      {
        let content = match &self.root {
          WalkRoot::Confined { vd } => {
            if let Ok(rel) = clean_rel(&vd.canon_root, &global_path, root_url)
              && policy.is_none_or(|pol| vd.join_canon_url(&rel, false, root_url).is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ)))
            {
              crate::local::confine::read_bounded_string_in_dir(&vd.dir, &rel, &rel, crate::service::MAX_GITIGNORE_BYTES).ok()
            } else {
              None
            }
          }
          WalkRoot::Unconfined => {
            if policy.is_none_or(|pol| path_to_url(&global_path, false, root_url).is_ok_and(|u| pol.permits(&u, FsPermissionSet::READ))) {
              crate::local::confine::read_bounded_string(&global_path, crate::service::MAX_GITIGNORE_BYTES).ok()
            } else {
              None
            }
          }
          WalkRoot::Uninit { .. } => None,
        };
        if let Some(content) = content {
          out.push(AncestorIgnoreLayer { prefix: String::new(), content });
        }
      }
      if let Some(layer) = git_exclude {
        out.push(layer);
      }
      for group in anc_groups.into_iter().rev() {
        out.extend(group);
      }
      out
    })())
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
