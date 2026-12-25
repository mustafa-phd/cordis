use super::{
  confine::normalize_confined_rel_path,
  io_util::{Op, cap_meta, cap_to_stats, decode_os, denied, err_for, has_trailing_sep, inv, io_err, is_escape_err, not_dir, path_to_url, to_entry, to_entry_owned, to_path},
  ops::{ensure_dir_stats, walk_missing_ancestors},
  safe_open::{SafeOpenOptions, open_dir_nofollow, open_dir_step},
};
use crate::{
  FsError, FsErrorCode, FsResult, Stats,
  error::{ensure, fserr},
  path::MAX_LINKS,
};
#[cfg(unix)]
use cap_std::fs::MetadataExt as CapMetadataExt;
use cap_std::{
  ambient_authority,
  fs::{Dir as CapDir, Metadata as CapMetadata, Permissions as CapPermissions},
};
use cordis_core::{LruCache, lock::lock};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
  collections::VecDeque,
  ffi::{OsStr, OsString},
  io::{self, ErrorKind},
  ops::Deref,
  path::{Component, Path, PathBuf},
  sync::{Arc, Mutex},
};
use url::Url;

const ROOT_CACHE_MAX: usize = 256;

pub(super) type RootCache = Mutex<LruCache<PathBuf, Arc<ConfinedDir>>>;

pub(super) fn new_root_cache() -> RootCache {
  Mutex::new(LruCache::with_capacity(ROOT_CACHE_MAX))
}

pub(super) fn clean_rel(root: &Path, path: &Path, url: &Url) -> FsResult<PathBuf> {
  path.strip_prefix(root).ok().and_then(normalize_confined_rel_path).ok_or_else(|| denied(url, "escapes confinement"))
}

// Canonical confinement layer backed by `safe_open::open_dir_nofollow`.

#[cfg(unix)]
fn verify_dir_identity(dir: &CapDir, root: &Path, canon: &Path, url: &Url, op: Op, msg: &str) -> FsResult<(u64, u64)> {
  let dm = dir.dir_metadata().map_err(|e| err_for(true, e, url, op))?;
  ensure(dm.nlink() > 0, || denied(url, msg))?;
  let entry = to_entry(root);
  let rm = std::fs::symlink_metadata(&entry).map_err(|e| err_for(true, e, url, op))?;
  ensure(!rm.file_type().is_symlink() && rm.is_dir() && (dm.dev(), dm.ino()) == (rm.dev(), rm.ino()), || denied(url, msg))?;
  if entry.as_ref() != canon {
    let cm = std::fs::symlink_metadata(canon).map_err(|e| err_for(true, e, url, op))?;
    ensure((dm.dev(), dm.ino()) == (cm.dev(), cm.ino()), || denied(url, msg))?;
  }
  Ok((dm.dev(), dm.ino()))
}

fn dir_is_live(dir: &CapDir, entry_path: &Path, canon: &Path, canon_same: bool, #[cfg(unix)] dev_ino: (u64, u64)) -> bool {
  #[cfg(unix)]
  {
    let same = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir() && (m.dev(), m.ino()) == dev_ino);
    dir.dir_metadata().is_ok_and(|dm| dm.nlink() > 0 && (dm.dev(), dm.ino()) == dev_ino) && same(entry_path) && (canon_same || same(canon))
  }
  #[cfg(not(unix))]
  {
    let _ = (dir, canon_same);
    std::fs::symlink_metadata(entry_path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir() && std::fs::canonicalize(entry_path).ok().as_deref() == Some(canon))
  }
}

#[derive(Debug)]
pub(super) struct ConfinedDir {
  pub(super) root: PathBuf,
  entry_root: PathBuf,
  pub(super) canon_root: PathBuf,
  canon_same: bool,
  pub(super) dir: CapDir,
  #[cfg(unix)]
  dev_ino: (u64, u64),
}
impl ConfinedDir {
  pub(super) fn open(root: &Path, url: &Url, op: Op) -> FsResult<Self> {
    let dir = open_dir_nofollow(root).map_err(|e| err_for(true, e, url, op))?;
    let canon_root = std::fs::canonicalize(root).map_err(|e| err_for(true, e, url, op))?;
    #[cfg(unix)]
    let dev_ino = verify_dir_identity(&dir, root, &canon_root, url, op, "confinement root changed")?;
    let entry_root = to_entry(root).into_owned();
    let canon_same = entry_root == canon_root;
    Ok(Self {
      root: root.to_path_buf(),
      entry_root,
      canon_root,
      canon_same,
      dir,
      #[cfg(unix)]
      dev_ino,
    })
  }
  pub(super) fn rel_for(&self, p: &Path, url: &Url) -> FsResult<PathBuf> {
    let entry = to_entry(p);
    clean_rel(&self.canon_root, &entry, url).or_else(|_| clean_rel(&self.root, &entry, url))
  }
  pub(super) fn is_still_valid(&self) -> bool {
    dir_is_live(
      &self.dir, &self.entry_root, &self.canon_root, self.canon_same, #[cfg(unix)]
      self.dev_ino,
    )
  }
  pub(super) fn resolve_rel(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
    let (p, t, m, _) = resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)?;
    Ok((p, t, m))
  }
  pub(super) fn resolve_rel_with_parent(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>, Option<CapDir>)> {
    resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)
  }
  pub(super) fn resolve_parent_leaf(&self, rel: &Path, url: &Url, deep_missing: bool, decode: bool) -> FsResult<PathBuf> {
    let leaf = rel.file_name().ok_or_else(|| inv(url, "no filename"))?;
    let mut rp = self.resolve_rel(rel.parent().unwrap_or_else(|| Path::new("")), false, url, deep_missing)?.0;
    if decode {
      rp.push(decode_os(leaf, url)?)
    } else {
      rp.push(leaf)
    }
    Ok(rp)
  }
}
pub(super) fn get_or_open_root(cache: Option<&RootCache>, root: &Path, url: &Url, op: Op) -> FsResult<Arc<ConfinedDir>> {
  let cached = cache.and_then(|c| lock(c).get(root).cloned());
  if let Some(vd) = cached {
    if vd.is_still_valid() {
      return Ok(vd);
    }
    if let Some(c) = cache {
      lock(c).remove(root);
    }
  }
  match ConfinedDir::open(root, url, op) {
    Ok(vd) => {
      let arc = Arc::new(vd);
      if let Some(c) = cache {
        lock(c).insert(root.to_path_buf(), Arc::clone(&arc));
      }
      Ok(arc)
    }
    Err(e) => {
      if let Some(c) = cache {
        lock(c).remove(root);
      }
      Err(e)
    }
  }
}
pub(super) fn open_parent_nofollow<'a>(root: &'a Path, url: &Url, op: Op) -> FsResult<(CapDir, OsString, &'a Path)> {
  let (par, name) = (root.parent().ok_or_else(|| denied(url, "no parent"))?, root.file_name().ok_or_else(|| denied(url, "no filename"))?);
  let dir = open_dir_nofollow(par).map_err(|e| err_for(true, e, url, op))?;
  ensure(!dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "confinement root is symlink"))?;
  Ok((dir, name.to_os_string(), par))
}

#[derive(Debug, Clone)]
pub(super) struct FileRootIdentity {
  pub(super) root: PathBuf,
  pub(super) canon_path: PathBuf,
  #[cfg(unix)]
  pub(super) parent_dev_ino: (u64, u64),
}
impl FileRootIdentity {
  pub(super) fn is_still_valid(&self, dir: &CapDir, name: &OsStr) -> bool {
    let Some(par) = self.root.parent() else { return false };
    let entry_par = to_entry(par);
    self.canon_path.parent().is_some_and(|cp| {
      dir_is_live(
        dir,
        &entry_par,
        cp,
        entry_par.as_ref() == cp,
        #[cfg(unix)]
        self.parent_dev_ino,
      )
    }) && !dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink())
  }
}

pub(super) enum ConfinedRoot {
  Dir(Arc<ConfinedDir>),
  File { identity: FileRootIdentity, dir: CapDir, name: OsString },
}
impl ConfinedRoot {
  pub(super) fn open(root: &Path, cache: Option<&RootCache>, url: &Url, op: Op, allow_missing: bool) -> FsResult<Self> {
    match get_or_open_root(cache, root, url, op) {
      Ok(vd) => Ok(Self::Dir(vd)),
      Err(e) if (e.code == FsErrorCode::NotADirectory || (allow_missing && e.code == FsErrorCode::NotFound)) && root.parent().is_some() && root.file_name().is_some() => {
        let (dir, name, par) = open_parent_nofollow(root, url, op)?;
        let mut canon_path = std::fs::canonicalize(par).map_err(|e| err_for(true, e, url, op))?;
        #[cfg(unix)]
        let parent_dev_ino = verify_dir_identity(&dir, par, &canon_path, url, op, "confinement parent changed")?;
        canon_path.push(decode_os(&name, url)?);
        Ok(Self::File {
          identity: FileRootIdentity {
            root: root.to_path_buf(),
            canon_path,
            #[cfg(unix)]
            parent_dev_ino,
          },
          dir,
          name,
        })
      }
      Err(e) => Err(e),
    }
  }
  pub(super) fn refresh(&mut self, url: &Url) -> FsResult<()> {
    match self {
      Self::Dir(vd) => {
        if !vd.is_still_valid() {
          *vd = Arc::new(ConfinedDir::open(&vd.root, url, Op::Other)?);
        }
        Ok(())
      }
      Self::File { identity, dir, name } => {
        if !identity.is_still_valid(dir, name) {
          let root = identity.root.clone();
          *self = Self::open(&root, None, url, Op::Other, false)?;
        }
        Ok(())
      }
    }
  }
  pub(super) fn symlink_meta(&self, p: &Path, url: &Url) -> Option<(bool, bool, bool)> {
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
  pub(super) fn follow_is_dir(&self, p: &Path, url: &Url) -> bool {
    match self {
      Self::Dir(vd) => {
        let Ok(rel) = vd.rel_for(p, url) else { return false };
        let Ok((rr, _, meta)) = vd.resolve_rel(&rel, false, url, false) else { return false };
        meta.map_or_else(|| cap_meta(&vd.dir, &rr, true).is_ok_and(|m| m.is_dir()), |m| m.is_dir())
      }
      Self::File { identity, dir, name } => (p == identity.root || p == identity.canon_path) && dir.metadata(name).is_ok_and(|m| m.is_dir()),
    }
  }
  pub(super) fn resolve_path_buf(&self, p: &Path, url: &Url, deep_missing: bool) -> FsResult<PathBuf> {
    match self {
      Self::Dir(vd) => Ok(vd.canon_root.join(vd.resolve_rel(&vd.rel_for(p, url)?, false, url, deep_missing)?.0)),
      Self::File { identity, .. } => resolve_realpath_sync(p, false, Some(&identity.root), None, url, deep_missing).and_then(|u| u.to_file_path().map_err(|()| inv(url, "invalid path"))),
    }
  }
  pub(super) fn read_dir(&self, dir: &Path, url: &Url) -> FsResult<impl Iterator<Item = PathBuf> + use<>> {
    let rd = match self {
      Self::Dir(vd) => {
        let rel = vd.rel_for(dir, url)?;
        let entries = if rel.as_os_str().is_empty() { vd.dir.entries() } else { reopen_rel_dir(&vd.dir, &rel).and_then(|d| d.entries()) };
        Some(entries.map_err(|e| err_for(true, e, url, Op::Other))?)
      }
      Self::File { .. } => None,
    };
    let base = dir.to_path_buf();
    Ok(rd.into_iter().flatten().flatten().filter_map(move |entry| entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()).then(|| base.join(entry.file_name()))))
  }
}

pub(super) enum CapHandle {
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

pub(super) struct Target {
  pub(super) handle: CapHandle,
  pub(super) rel: PathBuf,
  pub(super) is_root: bool,
  pub(super) confined: bool,
  pub(super) ambient_path: Option<PathBuf>,
}
impl Target {
  pub(super) fn open(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Self> {
    let Some(rp) = root else { return Self::open_ambient(path, url, op, parent_for_root) };
    let rel = clean_rel(rp, path, url)?;
    if rel.as_os_str().is_empty() {
      if parent_for_root && rp.parent().is_some() && rp.file_name().is_some() {
        let (dir, name, _) = open_parent_nofollow(rp, url, op)?;
        return Ok(Self { handle: CapHandle::Owned(dir), rel: PathBuf::from(name), is_root: false, confined: true, ambient_path: None });
      }
      return match ConfinedRoot::open(rp, cache, url, op, allow_missing_root)? {
        ConfinedRoot::Dir(vd) => Ok(Self { handle: CapHandle::Cached(vd), rel: PathBuf::from("."), is_root: true, confined: true, ambient_path: None }),
        ConfinedRoot::File { dir, name, .. } => Ok(Self { handle: CapHandle::Owned(dir), rel: PathBuf::from(name), is_root: false, confined: true, ambient_path: None }),
      };
    }
    let handle = match cache {
      Some(_) => CapHandle::Cached(get_or_open_root(cache, rp, url, op)?),
      None => CapHandle::Owned(open_dir_nofollow(rp).map_err(|e| err_for(true, e, url, op))?),
    };
    Ok(Self { handle, rel, is_root: false, confined: true, ambient_path: None })
  }
  pub(super) fn open_ambient(path: &Path, url: &Url, op: Op, require_parent: bool) -> FsResult<Self> {
    if let (Some(par), Some(name)) = (path.parent(), path.file_name()) {
      let par_dir = if par.as_os_str().is_empty() { Path::new(".") } else { par };
      let dir = CapDir::open_ambient_dir(par_dir, ambient_authority()).map_err(|e| io_err(e, url, op))?;
      return Ok(Self { handle: CapHandle::Owned(dir), rel: PathBuf::from(name), is_root: false, confined: false, ambient_path: Some(path.to_path_buf()) });
    }
    if require_parent {
      return Err(fserr(FsErrorCode::PermissionDenied, url, "no parent"));
    }
    let dir = CapDir::open_ambient_dir(path, ambient_authority()).map_err(|e| io_err(e, url, op))?;
    Ok(Self { handle: CapHandle::Owned(dir), rel: PathBuf::from("."), is_root: true, confined: false, ambient_path: Some(path.to_path_buf()) })
  }
  pub(super) fn open_pair(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, op: Op, allow_missing_dst: bool) -> FsResult<(Self, Self)> {
    Ok((Self::open(src.0, src.1, cache, src.2, op, true, false)?, Self::open(dst.0, dst.1, cache, dst.2, op, true, allow_missing_dst)?))
  }
  pub(super) fn run_pair<T>(src: &mut Self, dst: &mut Self, su: &Url, du: &Url, mut f: impl FnMut(&CapDir, &Path, &CapDir, &Path) -> io::Result<T>) -> FsResult<io::Result<T>> {
    match f(&src.handle, &src.rel, &dst.handle, &dst.rel) {
      Err(e) if (src.confined || dst.confined) && is_escape_err(&e) => {
        let (sc, dc) = (src.resolve_on_escape(false, false, su, false)?, dst.resolve_on_escape(false, false, du, false)?);
        if sc || dc { Ok(f(&src.handle, &src.rel, &dst.handle, &dst.rel)) } else { Ok(Err(e)) }
      }
      other => Ok(other),
    }
  }
  pub(super) fn map_err(&self, err: io::Error, url: &Url, op: Op) -> FsError {
    err_for(self.confined, err, url, op)
  }
  pub(super) fn resolve_on_escape(&mut self, follow: bool, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<bool> {
    if !self.confined {
      let Some(ref orig) = self.ambient_path else { return Ok(false) };
      let resolved_url = resolve_realpath_sync(orig, trailing, None, None, url, deep_missing)?;
      let resolved = to_entry_owned(to_path(&resolved_url)?.0);
      if resolved == *orig {
        return Ok(false);
      }
      let next = Self::open_ambient(&resolved, url, Op::Other, false)?;
      *self = next;
      return Ok(true);
    }
    let CapHandle::Cached(ref vd) = self.handle else { return Ok(false) };
    if self.is_root {
      return Ok(false);
    }
    let resolved = if !follow { vd.resolve_parent_leaf(&self.rel, url, true, false)? } else { vd.resolve_rel(&self.rel, trailing, url, deep_missing)?.0 };
    if resolved == self.rel {
      return Ok(false);
    }
    if resolved.as_os_str().is_empty() {
      (self.rel, self.is_root) = (PathBuf::from("."), true);
    } else {
      self.rel = resolved;
    }
    Ok(true)
  }
  pub(super) fn retry_io<T>(&mut self, follow: bool, trail: bool, url: &Url, deep_missing: bool, mut f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<io::Result<T>> {
    match f(self) {
      Err(e) if is_escape_err(&e) && self.resolve_on_escape(follow, trail, url, deep_missing)? => Ok(f(self)),
      other => Ok(other),
    }
  }
  pub(super) fn run_io<T>(&mut self, follow: bool, trail: bool, url: &Url, op: Op, deep_missing: bool, f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<T> {
    self.retry_io(follow, trail, url, deep_missing, f)?.map_err(|e| self.map_err(e, url, op))
  }
  pub(super) fn stat_raw(&self, follow: bool) -> io::Result<Stats> {
    Ok(cap_to_stats(&cap_meta(&self.handle, if self.is_root { Path::new("") } else { &self.rel }, follow)?))
  }
  pub(super) fn open_file(&self, s: SafeOpenOptions) -> io::Result<std::fs::File> {
    self.handle.open_with(&self.rel, &s.to_cap_options(false)).map(cap_std::fs::File::into_std)
  }
  pub(super) fn set_permissions(&self, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    let perms = CapPermissions::from_std(std::fs::Permissions::from_mode(mode & 0o7777));
    #[cfg(not(unix))]
    let perms = {
      let mut p = self.handle.metadata(&self.rel)?.permissions();
      p.set_readonly((mode & 0o222) == 0);
      p
    };
    self.handle.set_permissions(&self.rel, perms)
  }
  pub(super) fn create_dir(&self, recursive: bool) -> io::Result<()> {
    if recursive { self.handle.create_dir_all(&self.rel) } else { self.handle.create_dir(&self.rel) }
  }
  pub(super) fn remove(&self, is_dir: bool, recursive: bool) -> io::Result<()> {
    match (is_dir, recursive) {
      (false, _) => self.handle.remove_file(&self.rel),
      (true, true) => self.handle.remove_dir_all(&self.rel),
      (true, false) => self.handle.remove_dir(&self.rel),
    }
  }
  pub(super) fn read_dir(&self) -> io::Result<cap_std::fs::ReadDir> {
    if self.is_root { self.handle.entries() } else { self.handle.read_dir(&self.rel) }
  }
  pub(super) fn require_dir_if(&mut self, trail: bool, url: &Url, op: Op) -> FsResult<()> {
    if !trail {
      return Ok(());
    }
    let st = self.run_io(true, true, url, op, false, |t| t.stat_raw(true))?;
    ensure_dir_stats(&st, true, url)
  }
}

fn push_target_front(queue: &mut VecDeque<OsString>, target: &Path, url: &Url) -> FsResult<()> {
  let mut comps = Vec::new();
  for c in target.components() {
    match c {
      Component::Normal(s) => comps.push(s.to_os_string()),
      Component::ParentDir => comps.push(OsString::from("..")),
      Component::CurDir => {}
      Component::RootDir | Component::Prefix(_) => return Err(denied(url, "escapes confinement")),
    }
  }
  comps.into_iter().rev().for_each(|c| queue.push_front(c));
  Ok(())
}
fn reopen_rel_dir(root_dir: &CapDir, rel: &Path) -> io::Result<CapDir> {
  let mut comps = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None });
  let Some(first) = comps.next() else {
    return Err(io::Error::new(ErrorKind::InvalidInput, "empty relative path"));
  };
  let mut cur = open_dir_step(root_dir, first, true)?;
  for seg in comps {
    cur = open_dir_step(&cur, seg, true)?;
  }
  Ok(cur)
}
pub(super) fn resolve_rel_in_dir(
  root_dir: &CapDir, root: &Path, canon_root: &Path, rel: &Path, trailing: bool, url: &Url, deep_missing: bool,
) -> FsResult<(PathBuf, bool, Option<CapMetadata>, Option<CapDir>)> {
  let mut queue: VecDeque<OsString> = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s.to_os_string()) } else { None }).collect();
  let (mut cur_rel, mut cur_dir, mut dir_flag, mut links) = (PathBuf::new(), None::<CapDir>, trailing, 0usize);
  let drain_missing = |cur_rel: &mut PathBuf, seg: &OsStr, q: VecDeque<OsString>| -> FsResult<()> {
    cur_rel.push(seg);
    for rem in q {
      if rem == OsStr::new("..") { ensure(cur_rel.pop(), || denied(url, "escapes confinement"))? } else { cur_rel.push(decode_os(&rem, url)?) }
    }
    Ok(())
  };
  while let Some(seg) = queue.pop_front() {
    if seg == OsStr::new("..") {
      ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      while queue.front().is_some_and(|s| s == OsStr::new("..")) {
        queue.pop_front();
        ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      }
      cur_dir = if cur_rel.as_os_str().is_empty() || queue.is_empty() { None } else { Some(reopen_rel_dir(root_dir, &cur_rel).map_err(|e| err_for(true, e, url, Op::Other))?) };
      continue;
    }
    let (is_last, base, seg_path) = (queue.is_empty(), cur_dir.as_ref().unwrap_or(root_dir), Path::new(&seg));
    let meta = if !is_last {
      match open_dir_step(base, &seg, true) {
        Ok(next_dir) => {
          cur_rel.push(&seg);
          cur_dir = Some(next_dir);
          continue;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
          ensure(deep_missing, || err_for(true, e, url, Op::Other))?;
          drain_missing(&mut cur_rel, &seg, queue)?;
          return Ok((cur_rel, dir_flag, None, None));
        }
        Err(hop_err) => match base.symlink_metadata(seg_path) {
          Ok(m) if m.file_type().is_symlink() => m,
          Ok(m) if !m.is_dir() => return Err(not_dir(url)),
          Ok(_) => return Err(err_for(true, hop_err, url, Op::Other)),
          Err(e) if e.kind() == ErrorKind::NotFound => {
            ensure(deep_missing, || err_for(true, e, url, Op::Other))?;
            drain_missing(&mut cur_rel, &seg, queue)?;
            return Ok((cur_rel, dir_flag, None, None));
          }
          Err(e) => return Err(err_for(true, e, url, Op::Other)),
        },
      }
    } else {
      match base.symlink_metadata(seg_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
          cur_rel.push(&seg);
          return Ok((cur_rel, dir_flag, None, cur_dir));
        }
        Err(e) => return Err(err_for(true, e, url, Op::Other)),
      }
    };
    if meta.file_type().is_symlink() {
      ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
      links += 1;
      let target = base.read_link_contents(seg_path).map_err(|e| err_for(true, e, url, Op::Other))?;
      dir_flag |= is_last && has_trailing_sep(&decode_os(target.as_os_str(), url)?);
      let target_rel = if target.is_absolute() {
        cur_rel.clear();
        cur_dir = None;
        target.strip_prefix(canon_root).or_else(|_| target.strip_prefix(root)).map_err(|_| denied(url, "escapes confinement"))?
      } else {
        target.as_path()
      };
      push_target_front(&mut queue, target_rel, url)?;
    } else {
      ensure(meta.is_dir() || (is_last && !dir_flag), || not_dir(url))?;
      cur_rel.push(&seg);
      if is_last {
        return Ok((cur_rel, false, Some(meta), cur_dir));
      }
    }
  }
  Ok((cur_rel, false, None, None))
}
pub(super) fn resolve_realpath_sync(path: &Path, trailing: bool, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, deep_missing: bool) -> FsResult<Url> {
  if let Some(rp) = root {
    let rel = clean_rel(rp, &to_entry(path), url)?;
    return match ConfinedRoot::open(rp, cache, url, Op::Other, false) {
      Ok(ConfinedRoot::Dir(vd)) => {
        let (cur_rel, trail_u, _) = vd.resolve_rel(&rel, trailing, url, deep_missing)?;
        path_to_url(&vd.canon_root.join(&cur_rel), trail_u, url)
      }
      Ok(ConfinedRoot::File { identity, .. }) => {
        ensure(rel.as_os_str().is_empty() && !trailing, || not_dir(url))?;
        path_to_url(&identity.canon_path, false, url)
      }
      Err(e) if e.code == FsErrorCode::NotFound => {
        let (cur, root_missing) = walk_missing_ancestors(rp, url)?;
        ensure(!root_missing.is_empty(), || e)?;
        ensure(deep_missing || root_missing.len() + rel.components().count() <= 1, || fserr(FsErrorCode::NotFound, url, "not found"))?;
        let _ = open_dir_nofollow(cur).map_err(|err| err_for(true, err, url, Op::Other))?;
        let mut c = std::fs::canonicalize(cur).map_err(|err| err_for(true, err, url, Op::Other))?;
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
