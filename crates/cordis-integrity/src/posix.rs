//! Shared `cap-std` POSIX confinement, symlink-rejection, bounded reads, temp-file staging,
//! directory syncing, and exclusive OS file-locking helpers for `PosixTileStore` and
//! `PosixWitnessStore`.

use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use cap_std::ambient_authority;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::fs::{Dir as CapDir, OpenOptions as CapOpenOptions};

use crate::error::IntegrityError;

pub(crate) const WRITE_LOCK_STRIPES: usize = 64;
pub(crate) type WriteLockStripes = Box<[Mutex<()>; WRITE_LOCK_STRIPES]>;

pub(crate) fn new_write_lock_stripes() -> WriteLockStripes {
  Box::new(std::array::from_fn(|_| Mutex::new(())))
}

#[inline]
pub(crate) fn stripe_index(hash: u64) -> usize {
  (hash as usize) & (WRITE_LOCK_STRIPES - 1)
}

static POSIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_FLAG: i32 = 0x10000;
#[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "aarch64", target_arch = "arm"))))]
const O_NOFOLLOW_FLAG: i32 = 0x20000;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

pub(crate) fn io_err(path: &Path, err: std::io::Error) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: err.to_string() }
}

pub(crate) fn rel_io_err(root: &Path, rel: &Path, err: std::io::Error) -> IntegrityError {
  io_err(&root.join(rel), err)
}

pub(crate) fn open_root_dir(root: &Path) -> Result<CapDir, IntegrityError> {
  fs::create_dir_all(root).map_err(|e| io_err(root, e))?;
  CapDir::open_ambient_dir(root, ambient_authority()).map_err(|e| io_err(root, e))
}

fn apply_nofollow(opts: &mut CapOpenOptions) {
  #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
  {
    opts.custom_flags(O_NOFOLLOW_FLAG);
  }
  #[cfg(windows)]
  {
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }
}

pub(crate) fn read_nofollow_opts() -> CapOpenOptions {
  let mut opts = CapOpenOptions::new();
  opts.read(true);
  apply_nofollow(&mut opts);
  opts
}

fn create_new_nofollow_opts() -> CapOpenOptions {
  let mut opts = CapOpenOptions::new();
  opts.write(true).create_new(true);
  apply_nofollow(&mut opts);
  opts
}

pub(crate) fn reject_symlink_components(root: &Path, root_dir: &CapDir, rel: &Path, store_kind: &str) -> Result<(), IntegrityError> {
  let mut cur = PathBuf::new();
  for comp in rel.components() {
    let Component::Normal(seg) = comp else {
      return Err(IntegrityError::Serialization(format!("invalid relative {store_kind} path: {}", rel.display())));
    };
    cur.push(seg);
    match root_dir.symlink_metadata(&cur) {
      Ok(meta) if meta.file_type().is_symlink() => {
        return Err(IntegrityError::Io { path: root.join(&cur).display().to_string(), message: format!("refusing to traverse symlink inside {store_kind} store") });
      }
      Ok(_) => {}
      Err(e) if e.kind() == ErrorKind::NotFound => break,
      Err(e) => return Err(rel_io_err(root, &cur, e)),
    }
  }
  Ok(())
}

pub(crate) fn ensure_dir_all(root: &Path, root_dir: &CapDir, rel_dir: &Path, store_kind: &str) -> Result<(), IntegrityError> {
  if rel_dir.as_os_str().is_empty() {
    return Ok(());
  }
  let mut cur = PathBuf::new();
  for comp in rel_dir.components() {
    let Component::Normal(seg) = comp else {
      return Err(IntegrityError::Serialization(format!("invalid {store_kind} directory path: {}", rel_dir.display())));
    };
    cur.push(seg);
    match root_dir.symlink_metadata(&cur) {
      Ok(meta) if meta.file_type().is_symlink() => {
        return Err(IntegrityError::Io { path: root.join(&cur).display().to_string(), message: format!("refusing to traverse symlink inside {store_kind} store") });
      }
      Ok(meta) if meta.is_dir() => continue,
      Ok(_) => {
        return Err(rel_io_err(root, &cur, std::io::Error::new(ErrorKind::AlreadyExists, format!("non-directory component blocks {store_kind} directory creation"))));
      }
      Err(e) if e.kind() == ErrorKind::NotFound => match root_dir.create_dir(&cur) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
          let meta = root_dir.symlink_metadata(&cur).map_err(|e| rel_io_err(root, &cur, e))?;
          if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(rel_io_err(root, &cur, err));
          }
        }
        Err(err) => return Err(rel_io_err(root, &cur, err)),
      },
      Err(e) => return Err(rel_io_err(root, &cur, e)),
    }
  }
  Ok(())
}

pub(crate) fn read_file_nofollow_bounded(root: &Path, root_dir: &CapDir, rel: &Path, max_bytes: usize, limit_kind: &'static str, store_kind: &str) -> Result<Option<Vec<u8>>, IntegrityError> {
  reject_symlink_components(root, root_dir, rel, store_kind)?;
  let file = match root_dir.open_with(rel, &read_nofollow_opts()) {
    Ok(f) => f,
    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(rel_io_err(root, rel, e)),
  };
  let mut bytes = Vec::new();
  file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut bytes).map_err(|e| rel_io_err(root, rel, e))?;
  if bytes.len() > max_bytes {
    return Err(IntegrityError::LimitExceeded { kind: limit_kind, limit: max_bytes, actual: bytes.len() });
  }
  Ok(Some(bytes))
}

pub(crate) fn stage_temp_file(root: &Path, root_dir: &CapDir, target_rel: &Path, bytes: &[u8], store_kind: &str) -> Result<PathBuf, IntegrityError> {
  const MAX_TEMP_RETRIES: usize = 64;
  let parent = target_rel.parent().unwrap_or_else(|| Path::new(""));
  ensure_dir_all(root, root_dir, parent, store_kind)?;
  let pid = std::process::id();
  let opts = create_new_nofollow_opts();
  for attempt in 0..MAX_TEMP_RETRIES {
    let tmp_name = format!(".tmp.{pid}.{}", POSIX_TEMP_SEQ.fetch_add(1, Ordering::Relaxed));
    let tmp = if parent.as_os_str().is_empty() { PathBuf::from(tmp_name) } else { parent.join(tmp_name) };
    let mut file = match root_dir.open_with(&tmp, &opts) {
      Ok(f) => f,
      Err(err) if err.kind() == ErrorKind::AlreadyExists && attempt + 1 < MAX_TEMP_RETRIES => continue,
      Err(err) if err.kind() == ErrorKind::NotFound && !parent.as_os_str().is_empty() && attempt + 1 < MAX_TEMP_RETRIES => {
        ensure_dir_all(root, root_dir, parent, store_kind)?;
        continue;
      }
      Err(err) => return Err(rel_io_err(root, &tmp, err)),
    };
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
      drop(file);
      let _ = root_dir.remove_file(&tmp);
      return Err(rel_io_err(root, &tmp, err));
    }
    return Ok(tmp);
  }
  Err(IntegrityError::Io { path: root.join(target_rel).display().to_string(), message: format!("failed to allocate unique temporary {store_kind} file") })
}

pub(crate) fn sync_dir(root: &Path, root_dir: &CapDir, rel_dir: &Path, store_kind: &str) -> Result<(), IntegrityError> {
  #[cfg(unix)]
  {
    let dir_path = if rel_dir.as_os_str().is_empty() { Path::new(".") } else { rel_dir };
    if dir_path != Path::new(".") {
      reject_symlink_components(root, root_dir, dir_path, store_kind)?;
    }
    root_dir.open_with(dir_path, &read_nofollow_opts()).and_then(|f| f.sync_all()).map_err(|e| rel_io_err(root, rel_dir, e))?;
  }
  #[cfg(not(unix))]
  let _ = (root, root_dir, rel_dir, store_kind);
  Ok(())
}

#[cfg(feature = "c2sp")]
pub(crate) fn lock_exclusive_nofollow(root: &Path, root_dir: &CapDir, rel: &Path, store_kind: &str) -> Result<fs::File, IntegrityError> {
  reject_symlink_components(root, root_dir, rel, store_kind)?;
  let mut opts = CapOpenOptions::new();
  opts.read(true).write(true).create(true);
  apply_nofollow(&mut opts);
  let file = root_dir.open_with(rel, &opts).map_err(|e| rel_io_err(root, rel, e))?.into_std();
  file.lock().map_err(|e| rel_io_err(root, rel, e))?;
  Ok(file)
}
