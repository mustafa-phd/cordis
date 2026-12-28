use super::{
  confinement::{CapHandle, ConfinedDir, ConfinedRoot, FileRootIdentity, RootCache, clean_rel_cow, open_file_nofollow_in_dir, resolve_realpath_sync},
  io_util::{Op, cap_to_stats, classify_io, denied, err_for, io_err, is_dir_err, mismatch, not_dir, to_path},
  safe_open::SafeOpenOptions,
  safe_open_prim::walk_dirs_nofollow_ref,
};
use crate::{
  FsError, FsErrorCode, FsResult, Stats, WriteOptions,
  entry::{match_version, validate_atomic_target},
  error::ensure,
  path::next_temp_name,
  service::{ATOMIC_RENAME_RETRIES, ATOMIC_TEMP_ATTEMPTS, busy_retry_backoff_ms},
};
#[cfg(unix)]
use cap_std::fs::MetadataExt as CapMetadataExt;
use cap_std::{ambient_authority, fs::Dir as CapDir};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
  ffi::{OsStr, OsString},
  io::{self, ErrorKind, Write},
  path::{Component, Path, PathBuf},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
};
use url::Url;

fn retry_sync<T, E>(attempts: usize, mut f: impl FnMut() -> Result<T, (E, bool)>, mut on_retry: impl FnMut(usize)) -> Result<T, E> {
  for a in 0..attempts {
    match f() {
      Ok(v) => return Ok(v),
      Err((_, true)) if a + 1 < attempts => on_retry(a),
      Err((e, _)) => return Err(e),
    }
  }
  unreachable!()
}

pub(super) fn flush_file(f: &mut std::fs::File, data: &[u8], sync: bool) -> io::Result<()> {
  (!data.is_empty()).then(|| f.write_all(data)).transpose()?;
  f.flush()?;
  sync.then(|| f.sync_all()).transpose().map(|_| ())
}

pub(super) fn sync_dir(dir: &CapDir) -> io::Result<()> {
  #[cfg(unix)]
  {
    dir.open_with(Path::new("."), &SafeOpenOptions::read_only().to_cap_options(true))?.sync_all()
  }
  #[cfg(not(unix))]
  {
    let _ = dir;
    Ok(())
  }
}

pub(super) struct TempFileGuard {
  parent: CapHandle,
  temp_name: String,
  committed: AtomicBool,
}
impl TempFileGuard {
  pub(super) fn parent(&self) -> &CapDir {
    &self.parent
  }
  pub(super) fn commit(&self, leaf: &OsStr, exclusive: bool) -> io::Result<()> {
    if exclusive {
      self.parent.hard_link(&self.temp_name, &self.parent, leaf)?;
      let _ = self.parent.remove_file(&self.temp_name);
    } else {
      self.parent.rename(&self.temp_name, &self.parent, leaf)?;
    }
    (self.committed.store(true, Ordering::Release), Ok(())).1
  }
}
impl Drop for TempFileGuard {
  fn drop(&mut self) {
    (!self.committed.load(Ordering::Acquire)).then(|| _ = self.parent.remove_file(&self.temp_name));
  }
}
pub(super) struct GuardedFile {
  pub(super) file: std::fs::File,
  _guard: Arc<TempFileGuard>,
}
pub(super) fn alloc_temp_file(parent: CapHandle, leaf: &OsStr, mode: Option<u32>, nofollow: bool) -> io::Result<(GuardedFile, Arc<TempFileGuard>)> {
  let opts = SafeOpenOptions { mode, ..SafeOpenOptions::write_create_new() };
  let cap_o = opts.to_cap_options(false);
  let (temp_name, file) = retry_sync(
    ATOMIC_TEMP_ATTEMPTS,
    || {
      let name = next_temp_name(&leaf.to_string_lossy());
      let opened = if nofollow { open_file_nofollow_in_dir(&parent, Path::new(&name), opts) } else { parent.open_with(&name, &cap_o).map(|f| f.into_std()) };
      opened.map(|f| (name, f)).map_err(|e| (e.kind() == ErrorKind::AlreadyExists, e)).map_err(|(r, e)| (e, r))
    },
    |_| {},
  )?;
  let guard = Arc::new(TempFileGuard { parent, temp_name, committed: AtomicBool::new(false) });
  let gf = GuardedFile { file, _guard: Arc::clone(&guard) };
  #[cfg(unix)]
  mode.map(|m| gf.file.set_permissions(std::fs::Permissions::from_mode(m & 0o7777))).transpose()?;
  Ok((gf, guard))
}
enum AtomicRoot {
  Dir(Arc<ConfinedDir>, Option<(PathBuf, (u64, u64))>),
  File(FileRootIdentity),
}
pub(super) struct AtomicTempTarget {
  guard: Arc<TempFileGuard>,
  leaf: OsString,
  conf_root: Option<AtomicRoot>,
}
impl AtomicTempTarget {
  pub(super) fn is_conf(&self) -> bool {
    self.conf_root.is_some()
  }
}
fn stat_leaf_opt(dir: &CapDir, leaf: &OsStr, is_conf: bool, reject_sym: bool, url: &Url) -> FsResult<Option<Stats>> {
  match dir.symlink_metadata(leaf) {
    Ok(m) if reject_sym && m.file_type().is_symlink() => Err(denied(url, "leaf symlink rejected")),
    Ok(m) => Ok(Some(cap_to_stats(&m))),
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
    Err(e) => Err(err_for(is_conf, e, url, Op::Mut)),
  }
}
pub(super) fn open_atomic_temp(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &WriteOptions) -> FsResult<(GuardedFile, AtomicTempTarget)> {
  let map_miss = |e: FsError| if e.code == FsErrorCode::NotFound { opts.if_match.as_deref().map_or(e, |exp| mismatch(url, exp, "no entry")) } else { e };
  let (parent_handle, leaf, conf_root) = if let Some(rp) = root {
    let rel = clean_rel_cow(rp, path, url)?;
    match ConfinedRoot::open(rp, cache, url, Op::Mut, rel.as_os_str().is_empty()).map_err(&map_miss)? {
      ConfinedRoot::File { identity, dir, name } => {
        ensure(rel.as_os_str().is_empty(), || not_dir(url))?;
        (CapHandle::Owned(dir), name, Some(AtomicRoot::File(identity)))
      }
      ConfinedRoot::Dir(vd) => {
        let comps: Vec<&OsStr> = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).collect();
        let (&leaf_os, parents) = comps.split_last().ok_or_else(|| is_dir_err(url))?;
        let (h, subdir) = match walk_dirs_nofollow_ref(&vd.dir, parents, None).map_err(|e| map_miss(err_for(true, e, url, Op::Mut)))? {
          Some(dir) => {
            #[cfg(unix)]
            let dev_ino = {
              let m = dir.dir_metadata().map_err(|e| err_for(true, e, url, Op::Mut))?;
              (m.dev(), m.ino())
            };
            #[cfg(not(unix))]
            let dev_ino = (0, 0);
            (CapHandle::Owned(dir), Some((parents.iter().collect(), dev_ino)))
          }
          None => (CapHandle::Cached(Arc::clone(&vd)), None),
        };
        (h, leaf_os.to_os_string(), Some(AtomicRoot::Dir(vd, subdir)))
      }
    }
  } else {
    let dp = if !opts.exclusive && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
      to_path(&resolve_realpath_sync(path, false, None, None, url, false).map_err(&map_miss)?)?.0
    } else {
      path.to_path_buf()
    };
    let (par, leaf) = (dp.parent().ok_or_else(|| is_dir_err(url))?, dp.file_name().ok_or_else(|| is_dir_err(url))?.to_os_string());
    (CapHandle::Owned(CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| map_miss(io_err(e, url, Op::Mut)))?), leaf, None)
  };
  let is_conf = conf_root.is_some();
  let existing = stat_leaf_opt(&parent_handle, &leaf, is_conf, matches!(conf_root, Some(AtomicRoot::Dir(_, _))), url).map_err(&map_miss)?;
  opts.if_match.as_deref().map(|exp| match_version(url, existing.as_ref(), exp, "local")).transpose()?;
  validate_atomic_target(existing.as_ref(), url, url, opts.exclusive)?;
  let (gf, guard) = alloc_temp_file(parent_handle, &leaf, opts.mode.or_else(|| existing.as_ref().and_then(|s| s.mode)), false).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
  Ok((gf, AtomicTempTarget { guard, leaf, conf_root }))
}
pub(super) fn commit_atomic_temp(mut gf: GuardedFile, tail: &[u8], target: AtomicTempTarget, url: &Url, opts: &WriteOptions) -> FsResult<()> {
  let is_conf = target.is_conf();
  flush_file(&mut gf.file, tail, opts.sync).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
  drop(gf);
  let pdir = target.guard.parent();
  if let Some(ref root) = target.conf_root {
    let valid = match root {
      AtomicRoot::Dir(vd, subdir) => vd.is_still_valid() && subdir.as_ref().is_none_or(|(rel, di)| vd.is_subdir_still_valid(pdir, rel, *di)),
      AtomicRoot::File(id) => id.is_still_valid(pdir, &target.leaf),
    };
    ensure(valid, || denied(url, "confinement root changed"))?;
    #[cfg(unix)]
    ensure(matches!(target.guard.parent, CapHandle::Cached(_)) || pdir.dir_metadata().is_ok_and(|m| m.nlink() > 0), || denied(url, "confinement root unlinked"))?;
    ensure(!pdir.symlink_metadata(&target.leaf).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "leaf symlink rejected"))?;
  }
  opts.if_match.as_deref().map(|exp| match_version(url, stat_leaf_opt(pdir, &target.leaf, is_conf, false, url)?.as_ref(), exp, "local")).transpose()?;
  if opts.exclusive {
    target.guard.commit(&target.leaf, true).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
  } else {
    retry_sync(
      ATOMIC_RENAME_RETRIES + 1,
      || target.guard.commit(&target.leaf, false).map_err(|e| (classify_io(&e, Op::DirMut) == FsErrorCode::Busy, e)).map_err(|(r, e)| (err_for(is_conf, e, url, Op::DirMut), r)),
      |r| std::thread::sleep(std::time::Duration::from_millis(busy_retry_backoff_ms(r))),
    )?;
  }
  if opts.sync {
    sync_dir(pdir).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
  }
  Ok(())
}
