use super::{
  confinement::{CapHandle, ConfinedDir, ConfinedRoot, FileRootIdentity, RootCache, clean_rel_cow, resolve_realpath_sync},
  io_util::{Op, cap_to_stats, classify_io, denied, err_for, io_err, is_dir_err, mismatch, not_dir, to_path},
  safe_open::{SafeOpenOptions, open_dir_step, walk_dirs_nofollow},
};
use crate::{
  FsError, FsErrorCode, FsResult, Stats, WriteOptions,
  entry::{match_version, validate_atomic_target},
  error::ensure,
  path::{next_temp_name, retry_on_busy, retry_temp_alloc},
};
#[cfg(unix)]
use cap_std::fs::MetadataExt as CapMetadataExt;
use cap_std::{ambient_authority, fs::Dir as CapDir};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
  ffi::{OsStr, OsString},
  io::{self, ErrorKind, Write},
  path::{Component, Path},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
};
use url::Url;

pub(super) fn flush_file(f: &mut std::fs::File, data: &[u8], sync: bool) -> io::Result<()> {
  if !data.is_empty() {
    f.write_all(data)?;
  }
  f.flush()?;
  if sync {
    f.sync_all()?;
  }
  Ok(())
}

struct TempFileGuard {
  parent: CapHandle,
  temp_name: String,
  committed: AtomicBool,
}
impl Drop for TempFileGuard {
  fn drop(&mut self) {
    if !self.committed.load(Ordering::Acquire) {
      let _ = self.parent.remove_file(&self.temp_name);
    }
  }
}
pub(super) struct GuardedFile {
  pub(super) file: std::fs::File,
  _guard: Arc<TempFileGuard>,
}
enum AtomicRoot {
  Dir(Arc<ConfinedDir>),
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
fn stat_leaf_opt(dir: &CapDir, leaf: &OsStr, is_conf: bool, url: &Url) -> FsResult<Option<Stats>> {
  match dir.symlink_metadata(leaf) {
    Ok(m) => Ok(Some(cap_to_stats(&m))),
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
    Err(e) => Err(err_for(is_conf, e, url, Op::Mut)),
  }
}
pub(super) fn open_atomic_temp(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &WriteOptions) -> FsResult<(GuardedFile, AtomicTempTarget)> {
  let map_miss = |e: FsError| match &opts.if_match {
    Some(exp) if e.code == FsErrorCode::NotFound => mismatch(url, exp, "no entry"),
    _ => e,
  };
  let mut pre_existing: Option<Option<Stats>> = None;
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
        let h = match parents.split_first() {
          None => CapHandle::Cached(Arc::clone(&vd)),
          Some((&first, rest)) => {
            let d = open_dir_step(&vd.dir, first, false).and_then(|cur| walk_dirs_nofollow(cur, rest, None)).map_err(|e| map_miss(err_for(true, e, url, Op::Mut)))?;
            CapHandle::Owned(d)
          }
        };
        let st = match h.symlink_metadata(leaf_os) {
          Ok(m) if m.file_type().is_symlink() => return Err(denied(url, "leaf symlink rejected")),
          Ok(m) => Some(cap_to_stats(&m)),
          Err(e) if e.kind() == ErrorKind::NotFound => None,
          Err(e) => return Err(map_miss(err_for(true, e, url, Op::Mut))),
        };
        pre_existing = Some(st);
        (h, leaf_os.to_os_string(), Some(AtomicRoot::Dir(vd)))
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
  let existing = match pre_existing {
    Some(e) => e,
    None => stat_leaf_opt(&parent_handle, &leaf, is_conf, url)?,
  };
  if let Some(ref exp) = opts.if_match {
    match_version(url, existing.as_ref(), exp, "local")?;
  }
  validate_atomic_target(existing.as_ref(), url, url, opts.exclusive)?;
  let target_mode = opts.mode.or_else(|| existing.as_ref().and_then(|s| s.mode));
  let cap_o = SafeOpenOptions { mode: target_mode, ..SafeOpenOptions::write_create_new() }.to_cap_options(false);
  let (temp_name, f) = retry_temp_alloc(|| {
    let name = next_temp_name(&leaf.to_string_lossy());
    parent_handle.open_with(&name, &cap_o).map(|f| (name, f.into_std())).map_err(|e| {
      let retry = e.kind() == ErrorKind::AlreadyExists;
      (err_for(is_conf, e, url, Op::Mut), retry)
    })
  })?;
  let guard = Arc::new(TempFileGuard { parent: parent_handle, temp_name, committed: AtomicBool::new(false) });
  let gf = GuardedFile { file: f, _guard: Arc::clone(&guard) };
  #[cfg(unix)]
  if let Some(m) = target_mode {
    gf.file.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
  }
  Ok((gf, AtomicTempTarget { guard, leaf, conf_root }))
}
pub(super) fn commit_atomic_temp(mut gf: GuardedFile, tail: &[u8], target: AtomicTempTarget, url: &Url, opts: &WriteOptions) -> FsResult<()> {
  let is_conf = target.is_conf();
  flush_file(&mut gf.file, tail, opts.sync).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
  drop(gf);
  let pdir = &*target.guard.parent;
  if let Some(ref root) = target.conf_root {
    let valid = match root {
      AtomicRoot::Dir(vd) => vd.is_still_valid(),
      AtomicRoot::File(id) => id.is_still_valid(pdir, &target.leaf),
    };
    ensure(valid, || denied(url, "confinement root changed"))?;
    #[cfg(unix)]
    if !matches!(target.guard.parent, CapHandle::Cached(_)) {
      ensure(pdir.dir_metadata().is_ok_and(|m| m.nlink() > 0), || denied(url, "confinement root unlinked"))?;
    }
    ensure(!pdir.symlink_metadata(&target.leaf).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "leaf symlink rejected"))?;
  }
  if let Some(ref exp) = opts.if_match {
    match_version(url, stat_leaf_opt(pdir, &target.leaf, is_conf, url)?.as_ref(), exp, "local")?;
  }
  if opts.exclusive {
    pdir.hard_link(&target.guard.temp_name, pdir, &target.leaf).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
    let _ = pdir.remove_file(&target.guard.temp_name);
    target.guard.committed.store(true, Ordering::Release);
    return Ok(());
  }
  retry_on_busy(
    || {
      pdir.rename(&target.guard.temp_name, pdir, &target.leaf).map(|()| target.guard.committed.store(true, Ordering::Release)).map_err(|e| {
        let retry = classify_io(&e, Op::DirMut) == FsErrorCode::Busy;
        (err_for(is_conf, e, url, Op::DirMut), retry)
      })
    },
    |ms| std::thread::sleep(std::time::Duration::from_millis(ms)),
  )
}
