use super::*;

#[derive(Debug, Clone)]
pub(in crate::local) struct FileRootIdentity {
  root: PathBuf,
  pub(in crate::local) canon_path: PathBuf,
  parent_dev_ino: (u64, u64),
}
impl FileRootIdentity {
  pub(in crate::local) fn is_still_valid(&self, dir: &CapDir, name: &OsStr) -> bool {
    self.root.parent().zip(self.canon_path.parent()).is_some_and(|(par, cp)| {
      let ep = to_entry(par);
      dir_is_live(dir, &ep, cp, ep.as_ref() != cp, self.parent_dev_ino)
    }) && !dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink())
  }
}

pub(in crate::local) enum ConfinedRoot {
  Dir(Arc<ConfinedDir>),
  File { identity: FileRootIdentity, dir: CapDir, name: OsString },
}
impl ConfinedRoot {
  pub(in crate::local) fn open(root: &Path, cache: Option<&RootCache>, url: &Url, op: Op, allow_missing: bool) -> FsResult<Self> {
    match get_or_open_root(cache, root, url, op) {
      Ok(vd) => Ok(Self::Dir(vd)),
      Err(e) if (e.code == FsErrorCode::NotADirectory || (allow_missing && e.code == FsErrorCode::NotFound)) && root.parent().is_some() && root.file_name().is_some() => {
        let (dir, name, par) = open_parent_nofollow(root, url, op)?;
        let mut canon_path = std::fs::canonicalize(par).map_err(|e| err_for(true, e, url, op))?;
        let parent_dev_ino = verify_dir_identity(&dir, par, &canon_path, url, op, "confinement parent changed")?;
        canon_path.push(decode_os(&name, url)?);
        Ok(Self::File { identity: FileRootIdentity { root: root.to_path_buf(), canon_path, parent_dev_ino }, dir, name })
      }
      Err(e) => Err(e),
    }
  }
  pub(in crate::local) fn refresh(&mut self, url: &Url) -> FsResult<()> {
    match self {
      Self::Dir(vd) if !vd.is_live_now() => *vd = Arc::new(ConfinedDir::open(&vd.root, url, Op::Other)?),
      Self::File { identity, dir, name } if !identity.is_still_valid(dir, name) => *self = Self::open(&identity.root.clone(), None, url, Op::Other, false)?,
      _ => {}
    }
    Ok(())
  }
  pub(in crate::local) fn symlink_meta(&self, p: &Path, url: &Url) -> Option<(bool, bool, bool)> {
    let m = match self {
      Self::Dir(vd) => {
        let rel = vd.rel_for(p, url).ok()?;
        if rel.as_os_str().is_empty() {
          vd.dir.dir_metadata().ok()?
        } else {
          match vd.dir.symlink_metadata(&rel) {
            Ok(m) => m,
            Err(e) if is_escape_err(&e) => vd.dir.symlink_metadata(vd.resolve_parent_leaf(&rel, url, false, false).ok()?).ok()?,
            Err(_) => return None,
          }
        }
      }
      Self::File { identity, dir, name } => (p == identity.root || p == identity.canon_path).then(|| dir.symlink_metadata(name).ok()).flatten()?,
    };
    Some((m.is_file(), m.is_dir(), m.file_type().is_symlink()))
  }
  pub(in crate::local) fn follow_is_dir(&self, p: &Path, url: &Url) -> bool {
    match self {
      Self::Dir(vd) => {
        let Ok(rel) = vd.rel_for(p, url) else { return false };
        let Ok((rr, _, meta)) = vd.resolve_rel(&rel, false, url, false) else { return false };
        meta.map_or_else(|| cap_meta(&vd.dir, &rr, true).is_ok_and(|m| m.is_dir()), |m| m.is_dir())
      }
      Self::File { identity, dir, name } => (p == identity.root || p == identity.canon_path) && dir.metadata(name).is_ok_and(|m| m.is_dir()),
    }
  }
  pub(in crate::local) fn resolve_path_buf(&self, p: &Path, url: &Url, deep_missing: bool) -> FsResult<PathBuf> {
    match self {
      Self::Dir(vd) => Ok(vd.canon_root.join(vd.resolve_rel(&vd.rel_for(p, url)?, false, url, deep_missing)?.0)),
      Self::File { identity, .. } => resolve_realpath_sync(p, false, Some(&identity.root), None, url, deep_missing).and_then(|u| u.to_file_path().map_err(|()| inv(url, "invalid path"))),
    }
  }
  pub(in crate::local) fn canon_root(&self) -> &Path {
    match self {
      Self::Dir(vd) => &vd.canon_root,
      Self::File { identity, .. } => &identity.canon_path,
    }
  }
  pub(in crate::local) fn read_dir(&self, dir: &Path, follow_symlinks: bool, url: &Url) -> FsResult<Vec<PathBuf>> {
    let Self::Dir(vd) = self else { return Ok(Vec::new()) };
    let rel = vd.rel_for(dir, url)?;
    let entries = if rel.as_os_str().is_empty() {
      vd.dir.entries()
    } else {
      let resolved_rel = if follow_symlinks { vd.resolve_rel(&rel, false, url, false)?.0 } else { rel };
      if resolved_rel.as_os_str().is_empty() { vd.dir.entries() } else { reopen_rel_dir(&vd.dir, &resolved_rel, false).and_then(|d| d.entries()) }
    };
    let rd = entries.map_err(|e| err_for(true, e, url, Op::Other))?;
    let mut out = Vec::new();
    for entry in rd.flatten() {
      let Ok(ft) = entry.file_type() else { continue };
      if ft.is_dir() && !ft.is_symlink() {
        out.push(dir.join(entry.file_name()));
      } else if follow_symlinks && ft.is_symlink() {
        let child = dir.join(entry.file_name());
        if let Ok(child_rel) = vd.rel_for(&child, url)
          && let Ok((target_rel, _, meta)) = vd.resolve_rel(&child_rel, false, url, false)
          && meta.map_or_else(|| cap_meta(&vd.dir, &target_rel, true).is_ok_and(|m| m.is_dir()), |m| m.is_dir())
        {
          let canon_target = vd.canon_root.join(&target_rel);
          if !child.starts_with(&canon_target) {
            out.push(child);
          }
        }
      }
    }
    Ok(out)
  }
}

pub(in crate::local) enum CapHandle {
  Cached(Arc<ConfinedDir>),
  Owned(CapDir),
}
impl Deref for CapHandle {
  type Target = CapDir;
  fn deref(&self) -> &CapDir {
    match self {
      Self::Cached(vd) => &vd.dir,
      Self::Owned(d) => d,
    }
  }
}
impl std::borrow::Borrow<CapDir> for CapHandle {
  fn borrow(&self) -> &CapDir {
    self
  }
}

pub(in crate::local) struct Target {
  pub(in crate::local) handle: CapHandle,
  pub(in crate::local) rel: PathBuf,
  pub(in crate::local) is_root: bool,
  pub(in crate::local) confined: bool,
  ambient_path: Option<PathBuf>,
}
impl Target {
  pub(in crate::local) fn open(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Self> {
    let Some(rp) = root else { return Self::open_ambient(path, url, op, parent_for_root) };
    let rel = clean_rel(rp, path, url)?;
    let (handle, rel, is_root) = if rel.as_os_str().is_empty() {
      if parent_for_root && rp.parent().is_some() && rp.file_name().is_some() {
        let (dir, name, _) = open_parent_nofollow(rp, url, op)?;
        (CapHandle::Owned(dir), PathBuf::from(name), false)
      } else {
        match ConfinedRoot::open(rp, cache, url, op, allow_missing_root)? {
          ConfinedRoot::Dir(vd) => (CapHandle::Cached(vd), PathBuf::from("."), true),
          ConfinedRoot::File { dir, name, .. } => (CapHandle::Owned(dir), PathBuf::from(name), false),
        }
      }
    } else {
      let h = if cache.is_some() { CapHandle::Cached(get_or_open_root(cache, rp, url, op)?) } else { CapHandle::Owned(open_dir_nofollow(rp).map_err(|e| err_for(true, e, url, op))?) };
      (h, rel, false)
    };
    Ok(Self { handle, rel, is_root, confined: true, ambient_path: None })
  }
  fn open_ambient(path: &Path, url: &Url, op: Op, require_parent: bool) -> FsResult<Self> {
    let (dir_path, rel, is_root) = match (path.parent(), path.file_name()) {
      (Some(par), Some(name)) => (dir_or_dot(par), PathBuf::from(name), false),
      _ => {
        ensure(!require_parent, || fserr(FsErrorCode::PermissionDenied, url, "no parent"))?;
        (path, PathBuf::from("."), true)
      }
    };
    let handle = CapHandle::Owned(CapDir::open_ambient_dir(dir_path, ambient_authority()).map_err(|e| io_err(e, url, op))?);
    Ok(Self { handle, rel, is_root, confined: false, ambient_path: Some(path.to_path_buf()) })
  }
  pub(in crate::local) fn open_pair(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, op: Op, allow_missing_dst: bool) -> FsResult<(Self, Self)> {
    Ok((Self::open(src.0, src.1, cache, src.2, op, true, false)?, Self::open(dst.0, dst.1, cache, dst.2, op, true, allow_missing_dst)?))
  }
  pub(in crate::local) fn run_pair<T>(src: &mut Self, dst: &mut Self, su: &Url, du: &Url, mut f: impl FnMut(&CapDir, &Path, &CapDir, &Path) -> io::Result<T>) -> FsResult<io::Result<T>> {
    match f(&src.handle, &src.rel, &dst.handle, &dst.rel) {
      Err(e) if (src.confined || dst.confined) && is_escape_err(&e) => {
        let (sc, dc) = (src.resolve_on_escape(false, false, su, false)?, dst.resolve_on_escape(false, false, du, false)?);
        if sc || dc { Ok(f(&src.handle, &src.rel, &dst.handle, &dst.rel)) } else { Ok(Err(e)) }
      }
      other => Ok(other),
    }
  }
  pub(in crate::local) fn resolve_on_escape(&mut self, follow: bool, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<bool> {
    if !self.confined {
      let Some(ref orig) = self.ambient_path else { return Ok(false) };
      let resolved = to_entry_owned(to_path(&resolve_realpath_sync(orig, trailing, None, None, url, deep_missing)?)?.0);
      return if resolved == *orig {
        Ok(false)
      } else {
        *self = Self::open_ambient(&resolved, url, Op::Other, false)?;
        Ok(true)
      };
    }
    let CapHandle::Cached(ref vd) = self.handle else { return Ok(false) };
    let resolved = if self.is_root {
      return Ok(false);
    } else if !follow {
      vd.resolve_parent_leaf(&self.rel, url, true, false)?
    } else {
      vd.resolve_rel(&self.rel, trailing, url, deep_missing)?.0
    };
    if resolved == self.rel {
      return Ok(false);
    }
    (self.rel, self.is_root) = if resolved.as_os_str().is_empty() { (PathBuf::from("."), true) } else { (resolved, false) };
    Ok(true)
  }
  pub(in crate::local) fn retry_io<T>(&mut self, follow: bool, trail: bool, url: &Url, deep_missing: bool, mut f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<io::Result<T>> {
    match f(self) {
      Err(e) if is_escape_err(&e) && self.resolve_on_escape(follow, trail, url, deep_missing)? => Ok(f(self)),
      other => Ok(other),
    }
  }
  pub(in crate::local) fn run_io<T>(&mut self, follow: bool, trail: bool, url: &Url, op: Op, deep_missing: bool, f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<T> {
    self.retry_io(follow, trail, url, deep_missing, f)?.map_err(|e| err_for(self.confined, e, url, op))
  }
  pub(in crate::local) fn stat_raw(&self, follow: bool) -> io::Result<Stats> {
    Ok(cap_to_stats(&cap_meta(&self.handle, if self.is_root { Path::new("") } else { &self.rel }, follow)?))
  }
  pub(in crate::local) fn set_permissions(&self, mode: u32) -> io::Result<()> {
    let perms = cap_permissions_from_mode(mode, || Ok(self.handle.metadata(&self.rel)?.permissions()))?;
    self.handle.set_permissions(&self.rel, perms)
  }
  pub(in crate::local) fn remove(&self, is_dir: bool, recursive: bool) -> io::Result<()> {
    match (is_dir, recursive) {
      (false, _) => self.handle.remove_file(&self.rel),
      (true, true) => self.handle.remove_dir_all(&self.rel),
      (true, false) => self.handle.remove_dir(&self.rel),
    }
  }
  pub(in crate::local) fn read_dir(&self) -> io::Result<cap_std::fs::ReadDir> {
    if self.is_root { self.handle.entries() } else { self.handle.read_dir(&self.rel) }
  }
  pub(in crate::local) fn require_dir_if(&mut self, trail: bool, url: &Url, op: Op) -> FsResult<()> {
    if trail { ensure_dir_stats(&self.run_io(true, true, url, op, false, |t| t.stat_raw(true))?, true, url) } else { Ok(()) }
  }
}

fn push_target_front(queue: &mut VecDeque<OsString>, target: &Path, url: &Url) -> FsResult<()> {
  let comps: Vec<OsString> = target
    .components()
    .filter_map(|c| match c {
      Component::Normal(s) => Some(Ok(s.to_os_string())),
      Component::ParentDir => Some(Ok(OsString::from(".."))),
      Component::CurDir => None,
      Component::RootDir | Component::Prefix(_) => Some(Err(denied(url, "escapes confinement"))),
    })
    .collect::<FsResult<_>>()?;
  comps.into_iter().rev().for_each(|c| queue.push_front(c));
  Ok(())
}
pub(in crate::local) fn reopen_rel_dir(root_dir: &CapDir, rel: &Path, for_hop: bool) -> io::Result<CapDir> {
  let mut comps = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).peekable();
  let Some(first) = comps.next() else {
    return open_dir_step(root_dir, OsStr::new("."), for_hop);
  };
  let mut cur = open_dir_step(root_dir, first, for_hop || comps.peek().is_some())?;
  while let Some(seg) = comps.next() {
    cur = open_dir_step(&cur, seg, for_hop || comps.peek().is_some())?;
  }
  Ok(cur)
}
pub(in crate::local) struct ResolvedRelPath {
  pub(in crate::local) rel: PathBuf,
  pub(in crate::local) is_dir: bool,
  pub(in crate::local) meta: Option<CapMetadata>,
  pub(in crate::local) parent_dir: Option<CapDir>,
}
pub(in crate::local) fn resolve_rel_in_dir(root_dir: &CapDir, root: &Path, canon_root: &Path, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<ResolvedRelPath> {
  let me = |e| err_for(true, e, url, Op::Other);
  let (mut comps, mut queue) = (rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).peekable(), None::<VecDeque<OsString>>);
  let (mut cur_rel, mut cur_dir, mut dir_flag, mut links) = (PathBuf::new(), None::<CapDir>, trailing, 0usize);
  while let Some(seg) = queue.as_mut().and_then(VecDeque::pop_front).map(Cow::Owned).or_else(|| comps.next().map(Cow::Borrowed)) {
    let seg_os: &OsStr = &seg;
    if seg_os == OsStr::new("..") {
      ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      while queue.as_ref().and_then(VecDeque::front).is_some_and(|s| s == OsStr::new("..")) {
        queue.as_mut().map(VecDeque::pop_front);
        ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      }
      let more = queue.as_ref().is_some_and(|q| !q.is_empty()) || comps.peek().is_some();
      cur_dir = (!cur_rel.as_os_str().is_empty() && more).then(|| reopen_rel_dir(root_dir, &cur_rel, true).map_err(me)).transpose()?;
      continue;
    }
    let is_last = queue.as_ref().is_none_or(VecDeque::is_empty) && comps.peek().is_none();
    let (base, seg_path) = (cur_dir.as_ref().unwrap_or(root_dir), Path::new(seg_os));
    let drain_missing = |cur_rel: &mut PathBuf, q: Option<VecDeque<OsString>>, rem_comps: &mut dyn Iterator<Item = &OsStr>, e: io::Error| {
      ensure(deep_missing, || me(e))?;
      cur_rel.push(seg_os);
      for rem in q.into_iter().flatten().map(Cow::Owned).chain(rem_comps.map(Cow::Borrowed)) {
        if &*rem == OsStr::new("..") { ensure(cur_rel.pop(), || denied(url, "escapes confinement"))? } else { cur_rel.push(decode_os(&rem, url)?) }
      }
      Ok(ResolvedRelPath { rel: std::mem::take(cur_rel), is_dir: dir_flag, meta: None, parent_dir: None })
    };
    let meta = if !is_last {
      match open_dir_step(base, seg_os, true) {
        Ok(next_dir) => {
          cur_rel.push(seg_os);
          cur_dir = Some(next_dir);
          continue;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return drain_missing(&mut cur_rel, queue, &mut comps, e),
        Err(hop_err) => match base.symlink_metadata(seg_path) {
          Ok(m) if m.file_type().is_symlink() => m,
          Ok(m) if !m.is_dir() => return Err(not_dir(url)),
          Ok(_) => return Err(me(hop_err)),
          Err(e) if e.kind() == ErrorKind::NotFound => return drain_missing(&mut cur_rel, queue, &mut comps, e),
          Err(e) => return Err(me(e)),
        },
      }
    } else {
      match base.symlink_metadata(seg_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
          cur_rel.push(seg_os);
          return Ok(ResolvedRelPath { rel: cur_rel, is_dir: dir_flag, meta: None, parent_dir: cur_dir });
        }
        Err(e) => return Err(me(e)),
      }
    };
    if meta.file_type().is_symlink() {
      ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
      links += 1;
      let target = base.read_link_contents(seg_path).map_err(me)?;
      dir_flag |= is_last && has_trailing_sep(&decode_os(target.as_os_str(), url)?);
      let target_rel = if target.is_absolute() {
        cur_rel.clear();
        cur_dir = None;
        target.strip_prefix(canon_root).or_else(|_| target.strip_prefix(root)).map_err(|_| denied(url, "escapes confinement"))?
      } else {
        target.as_path()
      };
      push_target_front(queue.get_or_insert_with(VecDeque::new), target_rel, url)?;
    } else {
      ensure(meta.is_dir() || (is_last && !dir_flag), || not_dir(url))?;
      cur_rel.push(seg_os);
      if is_last {
        return Ok(ResolvedRelPath { rel: cur_rel, is_dir: false, meta: Some(meta), parent_dir: cur_dir });
      }
    }
  }
  Ok(ResolvedRelPath { rel: cur_rel, is_dir: false, meta: None, parent_dir: None })
}

pub(in crate::local) fn validate_symlink_target_in_dir(root_dir: &CapDir, root: &Path, canon_root: &Path, par_rel: &Path, target: &str, url: &Url) -> FsResult<()> {
  let (deny, me, t) = (|| denied(url, "symlink escapes confinement"), |e| err_for(true, e, url, Op::Other), Path::new(target));
  let mut queue = VecDeque::new();
  let mut cur_rel = if t.is_absolute() {
    let stripped = t.strip_prefix(canon_root).or_else(|_| t.strip_prefix(root)).map_err(|_| deny())?;
    push_target_front(&mut queue, stripped, url)?;
    PathBuf::new()
  } else {
    push_target_front(&mut queue, t, url)?;
    par_rel.to_path_buf()
  };
  let mut cur_dir = (!cur_rel.as_os_str().is_empty() && !queue.is_empty()).then(|| reopen_rel_dir(root_dir, &cur_rel, true).map_err(me)).transpose()?;
  let (mut missing_depth, mut links) = (0usize, 0usize);
  while let Some(seg) = queue.pop_front() {
    if seg == OsStr::new("..") {
      if missing_depth > 0 {
        missing_depth -= 1;
        cur_rel.pop();
      } else {
        ensure(cur_rel.pop(), deny)?;
        cur_dir = (!cur_rel.as_os_str().is_empty() && !queue.is_empty()).then(|| reopen_rel_dir(root_dir, &cur_rel, true).map_err(me)).transpose()?;
      }
      continue;
    }
    if missing_depth > 0 {
      cur_rel.push(seg);
      missing_depth += 1;
      continue;
    }
    let (base, seg_path) = (cur_dir.as_ref().unwrap_or(root_dir), Path::new(&seg));
    let is_symlink = match base.symlink_metadata(seg_path) {
      Ok(m) if m.file_type().is_symlink() => true,
      Ok(m) if m.is_dir() => {
        if queue.is_empty() {
          cur_rel.push(&seg);
          continue;
        }
        match open_dir_step(base, &seg, true) {
          Ok(next) => {
            cur_rel.push(&seg);
            cur_dir = Some(next);
            continue;
          }
          Err(e) if e.kind() == ErrorKind::NotFound => {
            cur_rel.push(&seg);
            missing_depth = 1;
            continue;
          }
          Err(e) => match base.symlink_metadata(seg_path) {
            Ok(m) if m.file_type().is_symlink() => true,
            Err(e2) if e2.kind() == ErrorKind::NotFound => {
              cur_rel.push(&seg);
              missing_depth = 1;
              continue;
            }
            Ok(_) => return Err(me(e)),
            Err(e2) => return Err(me(e2)),
          },
        }
      }
      Ok(_) => {
        cur_rel.push(&seg);
        missing_depth = 1;
        continue;
      }
      Err(e) if e.kind() == ErrorKind::NotFound => {
        cur_rel.push(&seg);
        missing_depth = 1;
        continue;
      }
      Err(e) => return Err(me(e)),
    };
    if is_symlink {
      ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
      links += 1;
      let lt = base.read_link_contents(seg_path).map_err(me)?;
      let lt_rel = if lt.is_absolute() {
        cur_rel.clear();
        cur_dir = None;
        lt.strip_prefix(canon_root).or_else(|_| lt.strip_prefix(root)).map_err(|_| deny())?
      } else {
        lt.as_path()
      };
      push_target_front(&mut queue, lt_rel, url)?;
    }
  }
  Ok(())
}
pub(in crate::local) fn resolve_realpath_sync(path: &Path, trailing: bool, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, deep_missing: bool) -> FsResult<Url> {
  if let Some(rp) = root {
    let entry = to_entry(path);
    let rel = clean_rel_cow(rp, &entry, url)?;
    return match ConfinedRoot::open(rp, cache, url, Op::Other, false) {
      Ok(ConfinedRoot::Dir(vd)) => {
        let (cur_rel, trail_u, _) = vd.resolve_rel(&rel, trailing, url, deep_missing)?;
        vd.join_canon_url(&cur_rel, trail_u, url)
      }
      Ok(ConfinedRoot::File { identity, .. }) => {
        ensure(rel.as_os_str().is_empty() && !trailing, || not_dir(url))?;
        path_to_url(&identity.canon_path, false, url)
      }
      Err(e) if e.code == FsErrorCode::NotFound => {
        let me = |err| err_for(true, err, url, Op::Other);
        let (cur, root_missing) = walk_missing_ancestors(rp, url)?;
        ensure(!root_missing.is_empty(), || e)?;
        ensure(deep_missing || root_missing.len() + rel.components().count() <= 1, || fserr(FsErrorCode::NotFound, url, "not found"))?;
        open_dir_nofollow(cur).map_err(me)?;
        let mut c = std::fs::canonicalize(cur).map_err(me)?;
        for seg in root_missing.into_iter().rev().chain(rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None })) {
          c.push(decode_os(seg, url)?);
        }
        path_to_url(&c, trailing, url)
      }
      Err(e) => Err(e),
    };
  }
  let me = |e| io_err(e, url, Op::Other);
  if let Ok(c) = std::fs::canonicalize(path) {
    ensure(!trailing || std::fs::metadata(&c).map_err(me)?.is_dir(), || not_dir(url))?;
    return path_to_url(&c, false, url);
  }
  let (mut entry, mut dir, mut suffix, mut links) = (to_entry(path).into_owned(), trailing, Vec::<OsString>::new(), 0usize);
  loop {
    match std::fs::symlink_metadata(&entry) {
      Ok(m) if m.file_type().is_symlink() => {
        ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
        links += 1;
        let t = decode_os(std::fs::read_link(&entry).map_err(me)?.as_os_str(), url)?;
        dir |= suffix.is_empty() && has_trailing_sep(&t);
        let tp = Path::new(&t);
        entry = to_entry_owned(if tp.is_absolute() { tp.to_path_buf() } else { entry.parent().map_or_else(|| tp.to_path_buf(), |p| p.join(tp)) });
        suffix.drain(..).rev().for_each(|s| entry.push(s));
      }
      Ok(m) => {
        ensure(!(suffix.is_empty() && dir && !m.is_dir()), || not_dir(url))?;
        let mut c = std::fs::canonicalize(&entry).map_err(me)?;
        for seg in suffix.iter().rev() {
          c.push(decode_os(seg, url)?);
        }
        return path_to_url(&c, !suffix.is_empty() && dir, url);
      }
      Err(e) if e.kind() == ErrorKind::NotFound => {
        ensure(deep_missing || suffix.is_empty(), || me(e))?;
        suffix.push(entry.file_name().ok_or_else(|| inv(url, "no filename"))?.to_os_string());
        entry = entry.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no parent"))?.to_path_buf();
      }
      Err(e) => return Err(me(e)),
    }
  }
}
