//! Pure-Rust local filesystem provider for Cordis.

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default, Clone)]
pub struct LocalFs;
#[cfg(target_arch = "wasm32")]
impl LocalFs {
  pub fn new() -> Self {
    Self
  }
}
#[cfg(target_arch = "wasm32")]
impl crate::FsProvider for LocalFs {
  fn capabilities(&self) -> crate::Capabilities {
    Default::default()
  }
  fn supported_ops(&self) -> crate::SupportedOps {
    Default::default()
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
  use super::watcher::watch_path;
  use crate::{
    BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry, DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability, ReadOptions, ReadResult,
    RealpathResult, ResolveAndStatResult, Stats, SupportedOps, TransferOptions, WatchDisposer, Watcher, WriteResult, entry::system_time_ms, error::fserr, fs::current_local_confinement,
    path::ensure_trailing_slash,
  };
  #[cfg(unix)]
  use cap_std::fs::{MetadataExt as CapMetadataExt, OpenOptionsExt as CapOpenOptionsExt};
  use cap_std::{
    ambient_authority,
    fs::{Dir as CapDir, Metadata as CapMetadata, OpenOptions as CapOpenOptions, Permissions as CapPermissions},
  };
  use futures_util::{StreamExt, stream};
  #[cfg(unix)]
  use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
  use std::{
    collections::VecDeque,
    ffi::{OsStr, OsString},
    fs::{FileType, Metadata},
    io::{self, ErrorKind, SeekFrom},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
  };
  use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
  use url::Url;

  const CHUNK: usize = 256 * 1024;
  const MAX_LINKS: usize = 40;

  #[derive(Clone, Copy, PartialEq, Eq)]
  pub(super) enum Op {
    Read,
    Mut,
    DirMut,
    Other,
  }

  fn is_eloop(err: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return err.raw_os_error() == Some(40);
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
    return err.raw_os_error() == Some(62);
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd")))]
    {
      let _ = err;
      false
    }
  }

  pub(super) fn classify_io(err: &io::Error, op: Op) -> FsErrorCode {
    use {ErrorKind as K, FsErrorCode as C};
    #[cfg(windows)]
    if let Some(c) = err.raw_os_error() {
      match c {
        5 if matches!(op, Op::Mut | Op::DirMut) => return C::Busy,
        32 | 33 => return C::Busy,
        17 => return C::CrossesDevices,
        145 => return C::DirectoryNotEmpty,
        1921 | 206 => return C::InvalidPath,
        _ => {}
      }
    }
    if is_eloop(err) {
      return C::InvalidPath;
    }
    match err.kind() {
      K::NotFound => C::NotFound,
      K::AlreadyExists if op == Op::DirMut => C::DirectoryNotEmpty,
      K::AlreadyExists => C::AlreadyExists,
      K::NotADirectory => C::NotADirectory,
      K::IsADirectory => C::IsADirectory,
      K::DirectoryNotEmpty => C::DirectoryNotEmpty,
      K::PermissionDenied if cfg!(windows) && matches!(op, Op::Mut | Op::DirMut) => C::Busy,
      K::PermissionDenied | K::ReadOnlyFilesystem => C::PermissionDenied,
      K::ResourceBusy => C::Busy,
      K::CrossesDevices => C::CrossesDevices,
      K::InvalidFilename => C::InvalidPath,
      K::Unsupported => C::NotSupported,
      _ => C::Unknown,
    }
  }

  pub(super) fn io_err(err: io::Error, url: &Url, op: Op) -> FsError {
    let (c, m) = (classify_io(&err, op), err.to_string());
    fserr(c, url, m).with_cause(err)
  }

  fn is_escape_err(err: &io::Error) -> bool {
    err.kind() == ErrorKind::CrossesDevices || is_eloop(err) || (err.kind() == ErrorKind::PermissionDenied && err.raw_os_error().is_none())
  }

  fn map_conf_err(err: io::Error, url: &Url, op: Op) -> FsError {
    if is_escape_err(&err) { fserr(FsErrorCode::InterceptDenied, url, "confinement blocked").with_cause(err) } else { io_err(err, url, op) }
  }

  fn map_open_err(err: io::Error, url: &Url, op: Op, im: Option<&str>, conf: bool) -> FsError {
    if conf && is_escape_err(&err) {
      return fserr(FsErrorCode::InterceptDenied, url, "confinement blocked").with_cause(err);
    }
    if let Some(exp) = im {
      match err.kind() {
        ErrorKind::NotFound => return mismatch(url, exp, "no entry").with_cause(err),
        ErrorKind::IsADirectory => return mismatch(url, exp, "a directory").with_cause(err),
        _ => {}
      }
    }
    io_err(err, url, op)
  }

  fn to_path(url: &Url) -> FsResult<(PathBuf, bool)> {
    if url.scheme() != "file" {
      return Err(fserr(FsErrorCode::InvalidPath, url, "expected file URL"));
    }
    let p = url.to_file_path().map_err(|()| fserr(FsErrorCode::InvalidPath, url, "invalid file URL"))?;
    let raw = p.as_os_str().to_string_lossy();
    Ok((p.clone(), (raw.ends_with('/') || (cfg!(windows) && raw.ends_with('\\'))) && p.parent().is_some()))
  }

  fn to_entry(p: &Path) -> PathBuf {
    let s = p.as_os_str().to_string_lossy();
    let t = if cfg!(windows) { s.trim_end_matches(['/', '\\']) } else { s.trim_end_matches('/') };
    if t.is_empty() || t.len() == s.len() || (cfg!(windows) && t.ends_with(':')) { p.to_path_buf() } else { PathBuf::from(t) }
  }

  fn assert_file(trail: bool, url: &Url) -> FsResult<()> {
    if trail { Err(fserr(FsErrorCode::IsADirectory, url, "is a directory")) } else { Ok(()) }
  }

  fn decode_os(s: &OsStr, url: &Url) -> FsResult<String> {
    s.to_str().map(str::to_owned).ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "non-UTF-8 path"))
  }

  fn path_to_url(p: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
    let mut u = (if dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }).map_err(|()| fserr(FsErrorCode::InvalidPath, orig, "invalid path"))?;
    if dir {
      ensure_trailing_slash(&mut u);
    }
    Ok(u)
  }

  fn entry_type(ft: FileType) -> EntryType {
    if ft.is_file() {
      EntryType::File
    } else if ft.is_dir() {
      EntryType::Directory
    } else if ft.is_symlink() {
      EntryType::Symlink
    } else {
      EntryType::Other
    }
  }

  fn cap_entry_type(ft: cap_std::fs::FileType) -> EntryType {
    if ft.is_file() {
      EntryType::File
    } else if ft.is_dir() {
      EntryType::Directory
    } else if ft.is_symlink() {
      EntryType::Symlink
    } else {
      EntryType::Other
    }
  }

  fn version_str(len: u64, modified: Option<SystemTime>, dev_ino: Option<(u64, u64)>) -> String {
    let mt = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    match dev_ino {
      Some((dev, ino)) => format!("{dev:x}:{ino:x}:{len:x}:{mt:x}"),
      None => format!("{len:x}:{mt:x}"),
    }
  }

  fn build_stats(et: EntryType, len: u64, modified: Option<SystemTime>, mode: Option<u32>, dev_ino: Option<(u64, u64)>) -> Stats {
    let size = if et == EntryType::File { len } else { 0 };
    Stats {
      entry_type: et,
      size,
      mtime_ms: modified.map_or(0, system_time_ms),
      mode,
      version: (et == EntryType::File).then(|| version_str(len, modified, dev_ino)),
      dev: dev_ino.map(|(d, _)| d),
      ino: dev_ino.map(|(_, i)| i),
    }
  }

  fn to_version(m: &Metadata) -> String {
    #[cfg(unix)]
    let dev_ino = Some((m.dev(), m.ino()));
    #[cfg(not(unix))]
    let dev_ino = None;
    version_str(m.len(), m.modified().ok(), dev_ino)
  }

  fn std_to_stats(m: &Metadata) -> Stats {
    #[cfg(unix)]
    let (mode, dev_ino) = (Some(m.mode() & 0o7777), Some((m.dev(), m.ino())));
    #[cfg(not(unix))]
    let (mode, dev_ino) = (Some(if m.permissions().readonly() { 0o444 } else { 0o666 }), None);
    build_stats(entry_type(m.file_type()), m.len(), m.modified().ok(), mode, dev_ino)
  }

  fn cap_to_stats(m: &CapMetadata) -> Stats {
    #[cfg(unix)]
    let (mode, dev_ino) = (Some(m.mode() & 0o7777), Some((m.dev(), m.ino())));
    #[cfg(not(unix))]
    let (mode, dev_ino) = (Some(if m.permissions().readonly() { 0o444 } else { 0o666 }), None);
    build_stats(cap_entry_type(m.file_type()), m.len(), m.modified().ok().map(cap_std::time::SystemTime::into_std), mode, dev_ino)
  }

  fn mismatch(url: &Url, exp: &str, found: &str) -> FsError {
    fserr(FsErrorCode::VersionMismatch, url, format!("version mismatch: expected {exp:?}, found {found}"))
  }

  async fn spawn_fs<T: Send + 'static>(url: &Url, f: impl FnOnce() -> FsResult<T> + Send + 'static) -> FsResult<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| fserr(FsErrorCode::Unknown, url, format!("task failed: {e}")))?
  }

  fn link_target(file: &Path, target: &str) -> PathBuf {
    let t = Path::new(target);
    if t.is_absolute() { t.to_path_buf() } else { file.parent().map_or_else(|| t.to_path_buf(), |p| p.join(t)) }
  }

  fn clean_rel(root: &Path, path: &Path, url: &Url) -> FsResult<PathBuf> {
    let rel = path.strip_prefix(root).map_err(|_| fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"))?;
    let mut clean = PathBuf::new();
    for c in rel.components() {
      match c {
        Component::Normal(s) => clean.push(s),
        Component::CurDir => {}
        _ => return Err(fserr(FsErrorCode::InterceptDenied, url, "escapes confinement")),
      }
    }
    Ok(clean)
  }

  fn open_root_strict(root: &Path, url: &Url, op: Op) -> FsResult<CapDir> {
    if let (Some(par), Some(name)) = (root.parent(), root.file_name()) {
      let pdir = CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| map_conf_err(e, url, op))?;
      let lmeta = pdir.symlink_metadata(name).map_err(|e| map_conf_err(e, url, op))?;
      if lmeta.file_type().is_symlink() {
        return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root is symlink"));
      }
      if !lmeta.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "confinement root is not a directory"));
      }
      let dir = pdir.open_dir(name).map_err(|e| map_conf_err(e, url, op))?;
      #[cfg(unix)]
      {
        let dmeta = dir.dir_metadata().map_err(|e| map_conf_err(e, url, op))?;
        if dmeta.dev() != lmeta.dev() || dmeta.ino() != lmeta.ino() {
          return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root changed"));
        }
      }
      return Ok(dir);
    }
    CapDir::open_ambient_dir(root, ambient_authority()).map_err(|e| map_conf_err(e, url, op))
  }

  struct Confined {
    dir: CapDir,
    rel: PathBuf,
    is_root: bool,
  }

  fn open_confined(root: &Path, path: &Path, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Confined> {
    let rel = clean_rel(root, path, url)?;
    if rel.as_os_str().is_empty() {
      if parent_for_root && let (Some(par), Some(name)) = (root.parent(), root.file_name()) {
        let dir = CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| map_conf_err(e, url, op))?;
        if dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) {
          return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root is symlink"));
        }
        return Ok(Confined { dir, rel: PathBuf::from(name), is_root: false });
      }
      match open_root_strict(root, url, op) {
        Ok(dir) => return Ok(Confined { dir, rel: PathBuf::from("."), is_root: true }),
        Err(e) if (e.code == FsErrorCode::NotADirectory || (allow_missing_root && e.code == FsErrorCode::NotFound)) && root.parent().is_some() && root.file_name().is_some() => {
          let dir = CapDir::open_ambient_dir(root.parent().unwrap(), ambient_authority()).map_err(|err| map_conf_err(err, url, op))?;
          let name = root.file_name().unwrap();
          if dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root is symlink"));
          }
          return Ok(Confined { dir, rel: PathBuf::from(name), is_root: false });
        }
        Err(e) => return Err(e),
      }
    }
    let dir = open_root_strict(root, url, op)?;
    Ok(Confined { dir, rel, is_root: false })
  }

  #[derive(Default, Clone, Copy)]
  struct OpenSpec {
    read: bool,
    write: bool,
    append: bool,
    create: bool,
    create_new: bool,
    truncate: bool,
    mode: Option<u32>,
  }

  fn check_preopen_type(is_file: bool, is_dir: bool, url: &Url, im: Option<&str>) -> FsResult<()> {
    if let Some(exp) = im {
      if !is_file {
        return Err(mismatch(url, exp, if is_dir { "a directory" } else { "other type" }));
      }
    } else if is_dir {
      return Err(fserr(FsErrorCode::IsADirectory, url, "is a directory"));
    } else if !is_file {
      return Err(fserr(FsErrorCode::NotSupported, url, "non-regular file"));
    }
    Ok(())
  }

  fn open_local(path: &Path, root: Option<&Path>, url: &Url, op: Op, s: OpenSpec, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
    let file = if let Some(rp) = root {
      let c = open_confined(rp, path, url, op, false, s.create || s.create_new)?;
      match c.dir.metadata(&c.rel) {
        Ok(m) => check_preopen_type(m.is_file(), m.is_dir(), url, im)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {
          if let Some(exp) = im {
            return Err(mismatch(url, exp, "no entry").with_cause(e));
          }
        }
        Err(e) if is_escape_err(&e) => return Err(map_conf_err(e, url, op)),
        Err(_) => {}
      }
      let mut o = CapOpenOptions::new();
      o.read(s.read).write(s.write).append(s.append).create_new(s.create_new).create(!s.create_new && s.create).truncate(s.truncate);
      #[cfg(unix)]
      if let Some(m) = s.mode {
        o.mode(m & 0o7777);
      }
      c.dir.open_with(&c.rel, &o).map_err(|e| map_open_err(e, url, op, im, true))?.into_std()
    } else {
      match std::fs::metadata(path) {
        Ok(m) => check_preopen_type(m.is_file(), m.is_dir(), url, im)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {
          if let Some(exp) = im {
            return Err(mismatch(url, exp, "no entry").with_cause(e));
          }
        }
        Err(_) => {}
      }
      let mut o = std::fs::OpenOptions::new();
      o.read(s.read).write(s.write).append(s.append).create_new(s.create_new).create(!s.create_new && s.create).truncate(s.truncate);
      #[cfg(unix)]
      if let Some(m) = s.mode {
        o.mode(m & 0o7777);
      }
      o.open(path).map_err(|e| map_open_err(e, url, op, im, false))?
    };
    let meta = file.metadata().map_err(|e| io_err(e, url, op))?;
    check_preopen_type(meta.is_file(), meta.is_dir(), url, im)?;
    if let Some(exp) = im {
      let ver = to_version(&meta);
      if ver != exp {
        return Err(mismatch(url, exp, &format!("version {ver:?}")));
      }
    }
    Ok((file, meta))
  }

  fn stat_sync(path: &Path, root: Option<&Path>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
    let fl = follow || trail;
    if let Some(rp) = root {
      let c = open_confined(rp, path, url, Op::Other, false, false)?;
      let m = if c.is_root {
        c.dir.dir_metadata()
      } else if fl {
        c.dir.metadata(&c.rel)
      } else {
        c.dir.symlink_metadata(&c.rel)
      }
      .map_err(|e| map_conf_err(e, url, Op::Other))?;
      if trail && !m.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      Ok(cap_to_stats(&m))
    } else {
      let m = if fl { std::fs::metadata(path) } else { std::fs::symlink_metadata(path) }.map_err(|e| io_err(e, url, Op::Other))?;
      if trail && !m.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      Ok(std_to_stats(&m))
    }
  }

  fn set_perms_sync(path: &Path, root: Option<&Path>, mode: u32, trail: bool, url: &Url) -> FsResult<()> {
    if let Some(rp) = root {
      let c = open_confined(rp, path, url, Op::Mut, false, false)?;
      if trail && !c.dir.metadata(&c.rel).map_err(|e| map_conf_err(e, url, Op::Mut))?.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      #[cfg(unix)]
      let perms = CapPermissions::from_std(std::fs::Permissions::from_mode(mode & 0o7777));
      #[cfg(not(unix))]
      let perms = {
        let mut p = c.dir.metadata(&c.rel).map_err(|e| map_conf_err(e, url, Op::Mut))?.permissions();
        p.set_readonly((mode & 0o222) == 0);
        p
      };
      c.dir.set_permissions(&c.rel, perms).map_err(|e| map_conf_err(e, url, Op::Mut))
    } else {
      let me = |err| io_err(err, url, Op::Mut);
      if trail && !std::fs::metadata(path).map_err(me)?.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      #[cfg(unix)]
      let perms = std::fs::Permissions::from_mode(mode & 0o7777);
      #[cfg(not(unix))]
      let perms = {
        let mut p = std::fs::metadata(path).map_err(me)?.permissions();
        p.set_readonly((mode & 0o222) == 0);
        p
      };
      std::fs::set_permissions(path, perms).map_err(me)
    }
  }

  fn unlink_if_inode_confined(path: &Path, root: &Path, dev_ino: (u64, u64), url: &Url) {
    let Ok(c) = open_confined(root, path, url, Op::DirMut, true, false) else {
      return;
    };
    #[cfg(unix)]
    {
      let Ok(meta) = c.dir.symlink_metadata(&c.rel) else {
        return;
      };
      if meta.dev() != dev_ino.0 || meta.ino() != dev_ino.1 {
        return;
      }
    }
    #[cfg(not(unix))]
    {
      let _ = dev_ino;
    }
    let _ = c.dir.remove_file(&c.rel);
  }

  fn mkdir_sync(path: &Path, root: Option<&Path>, recursive: bool, url: &Url) -> FsResult<()> {
    let Some(rp) = root else {
      return (if recursive { std::fs::create_dir_all(path) } else { std::fs::create_dir(path) }).map_err(|e| io_err(e, url, Op::Other));
    };
    let rel = clean_rel(rp, path, url)?;
    let create_root = |ignore_exists: bool| -> FsResult<CapDir> {
      if !recursive {
        let (par, name) = (rp.parent().ok_or_else(|| fserr(FsErrorCode::InterceptDenied, url, "no parent"))?, rp.file_name().ok_or_else(|| fserr(FsErrorCode::InterceptDenied, url, "no filename"))?);
        let pdir = CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| map_conf_err(e, url, Op::Other))?;
        if let Err(e) = pdir.create_dir(name)
          && !(ignore_exists && e.kind() == ErrorKind::AlreadyExists)
        {
          return Err(map_conf_err(e, url, Op::Other));
        }
        return open_root_strict(rp, url, Op::Other);
      }
      let mut cur = rp;
      let mut missing = Vec::new();
      while std::fs::symlink_metadata(cur).is_err() {
        let Some(name) = cur.file_name() else {
          return Err(fserr(FsErrorCode::NotFound, url, "no existing ancestor"));
        };
        missing.push(name);
        cur = cur.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?;
      }
      if !missing.is_empty() {
        let base_dir = open_root_strict(cur, url, Op::Other)?;
        let mut sub = PathBuf::new();
        for seg in missing.into_iter().rev() {
          sub.push(seg);
        }
        base_dir.create_dir_all(&sub).map_err(|e| map_conf_err(e, url, Op::Other))?;
      }
      open_root_strict(rp, url, Op::Other)
    };
    if rel.as_os_str().is_empty() {
      return match open_root_strict(rp, url, Op::Other) {
        Ok(_) if recursive => Ok(()),
        Ok(_) => Err(fserr(FsErrorCode::AlreadyExists, url, "already exists")),
        Err(e) if e.code == FsErrorCode::NotFound => create_root(recursive).map(|_| ()),
        Err(e) => Err(e),
      };
    }
    let dir = match open_root_strict(rp, url, Op::Other) {
      Ok(d) => d,
      Err(e) if recursive && e.code == FsErrorCode::NotFound => create_root(true)?,
      Err(e) => return Err(e),
    };
    (if recursive { dir.create_dir_all(&rel) } else { dir.create_dir(&rel) }).map_err(|e| map_conf_err(e, url, Op::Other))
  }

  fn remove_sync(path: &Path, root: Option<&Path>, recursive: bool, trail: bool, url: &Url) -> FsResult<()> {
    if let Some(rp) = root {
      let c = open_confined(rp, path, url, Op::DirMut, true, false)?;
      let me = |e| map_conf_err(e, url, Op::DirMut);
      if trail && !c.dir.metadata(&c.rel).map_err(me)?.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      let meta = c.dir.symlink_metadata(&c.rel).map_err(me)?;
      if !meta.is_dir() {
        c.dir.remove_file(&c.rel)
      } else if recursive {
        c.dir.remove_dir_all(&c.rel)
      } else {
        c.dir.remove_dir(&c.rel)
      }
      .map_err(me)
    } else {
      let me = |e| io_err(e, url, Op::DirMut);
      let meta = std::fs::symlink_metadata(path).map_err(me)?;
      if trail && !std::fs::metadata(path).map_err(me)?.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      if !meta.is_dir() {
        std::fs::remove_file(path)
      } else if recursive {
        std::fs::remove_dir_all(path)
      } else {
        std::fs::remove_dir(path)
      }
      .map_err(me)
    }
  }

  fn rename_sync(src: &Path, dst: &Path, s_root: Option<&Path>, d_root: Option<&Path>, require_dir: bool, su: &Url, du: &Url) -> FsResult<()> {
    if s_root.is_some() || d_root.is_some() {
      let sr = s_root.or(d_root).unwrap();
      let dr = d_root.unwrap_or(sr);
      let sc = open_confined(sr, src, su, Op::DirMut, true, false)?;
      let dc = open_confined(dr, dst, du, Op::DirMut, true, true)?;
      if require_dir && !sc.dir.metadata(&sc.rel).map_err(|e| map_conf_err(e, su, Op::DirMut))?.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, su, "expected dir"));
      }
      sc.dir.rename(&sc.rel, &dc.dir, &dc.rel).map_err(|e| map_conf_err(e, su, Op::DirMut))
    } else {
      let me = |e| io_err(e, su, Op::DirMut);
      if require_dir && !std::fs::metadata(src).map_err(me)?.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, su, "expected dir"));
      }
      std::fs::rename(src, dst).map_err(me)
    }
  }

  fn readdir_sync(path: &Path, root: Option<&Path>, url: &Url) -> FsResult<Vec<FsResult<DirEntry>>> {
    let mut out = Vec::new();
    if let Some(rp) = root {
      let c = open_confined(rp, path, url, Op::Other, false, false)?;
      let me = |e| map_conf_err(e, url, Op::Other);
      let rd = if c.is_root { c.dir.entries() } else { c.dir.read_dir(&c.rel) }.map_err(me)?;
      for ent in rd {
        let item = ent.map_err(me).and_then(|ent| Ok(DirEntry { name: decode_os(&ent.file_name(), url)?, entry_type: cap_entry_type(ent.file_type().map_err(me)?) }));
        let is_err = item.is_err();
        out.push(item);
        if is_err {
          break;
        }
      }
    } else {
      let me = |e| io_err(e, url, Op::Other);
      for ent in std::fs::read_dir(path).map_err(me)? {
        let item = ent.map_err(me).and_then(|ent| Ok(DirEntry { name: decode_os(&ent.file_name(), url)?, entry_type: entry_type(ent.file_type().map_err(me)?) }));
        let is_err = item.is_err();
        out.push(item);
        if is_err {
          break;
        }
      }
    }
    Ok(out)
  }

  enum WalkComp {
    Normal(OsString),
    Parent,
  }

  fn push_target_front(queue: &mut VecDeque<WalkComp>, target: &Path, url: &Url) -> FsResult<()> {
    let mut comps = Vec::new();
    for c in target.components() {
      match c {
        Component::Normal(s) => comps.push(WalkComp::Normal(s.to_os_string())),
        Component::ParentDir => comps.push(WalkComp::Parent),
        Component::CurDir => {}
        Component::RootDir | Component::Prefix(_) => return Err(fserr(FsErrorCode::InterceptDenied, url, "escapes confinement")),
      }
    }
    for c in comps.into_iter().rev() {
      queue.push_front(c);
    }
    Ok(())
  }

  fn resolve_realpath_confined(root: &Path, path: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<Url> {
    let entry = to_entry(path);
    let rel = clean_rel(root, &entry, url)?;
    let root_dir = match open_root_strict(root, url, Op::Other) {
      Ok(d) => d,
      Err(e) if e.code == FsErrorCode::InterceptDenied => return Err(e),
      Err(e) if e.code == FsErrorCode::NotADirectory => {
        if rel.as_os_str().is_empty()
          && !trailing
          && let (Some(par), Some(name)) = (root.parent(), root.file_name())
        {
          let pdir = CapDir::open_ambient_dir(par, ambient_authority()).map_err(|err| map_conf_err(err, url, Op::Other))?;
          let lmeta = pdir.symlink_metadata(name).map_err(|err| map_conf_err(err, url, Op::Other))?;
          if lmeta.file_type().is_symlink() {
            return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root is symlink"));
          }
          let mut c = std::fs::canonicalize(par).map_err(|err| map_conf_err(err, url, Op::Other))?;
          c.push(decode_os(name, url)?);
          return path_to_url(&c, false, url);
        }
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      Err(e) if e.code == FsErrorCode::NotFound => {
        let mut cur = root;
        let mut root_missing = Vec::new();
        while let Err(err) = std::fs::symlink_metadata(cur) {
          if err.kind() == ErrorKind::NotFound {
            let Some(name) = cur.file_name() else {
              return Err(fserr(FsErrorCode::NotFound, url, "no existing ancestor"));
            };
            root_missing.push(name);
            cur = cur.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?;
          } else {
            return Err(map_conf_err(err, url, Op::Other));
          }
        }
        if root_missing.is_empty() {
          return Err(e);
        }
        let rel_count = rel.components().count();
        if !deep_missing && root_missing.len() + rel_count > 1 {
          return Err(fserr(FsErrorCode::NotFound, url, "not found"));
        }
        let meta = std::fs::metadata(cur).map_err(|err| map_conf_err(err, url, Op::Other))?;
        if !meta.is_dir() {
          return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
        }
        let mut c = std::fs::canonicalize(cur).map_err(|err| map_conf_err(err, url, Op::Other))?;
        for seg in root_missing.into_iter().rev() {
          c.push(decode_os(seg, url)?);
        }
        for seg in rel.components() {
          if let Component::Normal(s) = seg {
            c.push(decode_os(s, url)?);
          }
        }
        return path_to_url(&c, trailing, url);
      }
      Err(e) => return Err(e),
    };

    let canon_root = std::fs::canonicalize(root).map_err(|e| map_conf_err(e, url, Op::Other))?;
    #[cfg(unix)]
    {
      let dmeta = root_dir.dir_metadata().map_err(|e| map_conf_err(e, url, Op::Other))?;
      let cmeta = std::fs::symlink_metadata(&canon_root).map_err(|e| map_conf_err(e, url, Op::Other))?;
      if dmeta.dev() != cmeta.dev() || dmeta.ino() != cmeta.ino() {
        return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root changed"));
      }
    }

    let mut queue: VecDeque<WalkComp> = rel
      .components()
      .filter_map(|c| match c {
        Component::Normal(s) => Some(WalkComp::Normal(s.to_os_string())),
        _ => None,
      })
      .collect();
    let (mut cur_rel, mut dir_flag, mut links) = (PathBuf::new(), trailing, 0usize);

    while let Some(comp) = queue.pop_front() {
      match comp {
        WalkComp::Parent => {
          if !cur_rel.pop() {
            return Err(fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"));
          }
        }
        WalkComp::Normal(seg) => {
          cur_rel.push(&seg);
          match root_dir.symlink_metadata(&cur_rel) {
            Ok(m) if m.file_type().is_symlink() => {
              if links >= MAX_LINKS {
                return Err(fserr(FsErrorCode::InvalidPath, url, "too many symlinks"));
              }
              links += 1;
              let target = root_dir.read_link_contents(&cur_rel).map_err(|e| map_conf_err(e, url, Op::Other))?;
              let t_str = decode_os(target.as_os_str(), url)?;
              if queue.is_empty() && (t_str.ends_with('/') || (cfg!(windows) && t_str.ends_with('\\'))) {
                dir_flag = true;
              }
              cur_rel.pop();
              if target.is_absolute() {
                let stripped = target.strip_prefix(&canon_root).or_else(|_| target.strip_prefix(root)).map_err(|_| fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"))?;
                cur_rel.clear();
                push_target_front(&mut queue, stripped, url)?;
              } else {
                push_target_front(&mut queue, &target, url)?;
              }
            }
            Ok(m) => {
              if queue.is_empty() {
                if dir_flag && !m.is_dir() {
                  return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
                }
                return path_to_url(&canon_root.join(&cur_rel), false, url);
              }
              if !m.is_dir() {
                return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
              }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
              if !deep_missing {
                if !queue.is_empty() {
                  return Err(map_conf_err(e, url, Op::Other));
                }
                return path_to_url(&canon_root.join(&cur_rel), dir_flag, url);
              }
              for rem in queue {
                match rem {
                  WalkComp::Normal(s) => cur_rel.push(decode_os(&s, url)?),
                  WalkComp::Parent => {
                    if !cur_rel.pop() {
                      return Err(fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"));
                    }
                  }
                }
              }
              return path_to_url(&canon_root.join(&cur_rel), dir_flag, url);
            }
            Err(e) => return Err(map_conf_err(e, url, Op::Other)),
          }
        }
      }
    }
    path_to_url(&canon_root.join(&cur_rel), false, url)
  }

  fn resolve_realpath_sync(path: &Path, trailing: bool, root: Option<&Path>, url: &Url, deep_missing: bool) -> FsResult<Url> {
    if let Some(rp) = root {
      return resolve_realpath_confined(rp, path, trailing, url, deep_missing);
    }
    let me = |e| io_err(e, url, Op::Other);
    if let Ok(c) = std::fs::canonicalize(path) {
      if trailing && !std::fs::metadata(&c).map_err(me)?.is_dir() {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      return path_to_url(&c, false, url);
    }
    let (mut entry, mut dir, mut suffix, mut links) = (to_entry(path), trailing, Vec::<OsString>::new(), 0usize);
    loop {
      match std::fs::symlink_metadata(&entry) {
        Ok(m) if m.file_type().is_symlink() => {
          if links >= MAX_LINKS {
            return Err(fserr(FsErrorCode::InvalidPath, url, "too many symlinks"));
          }
          links += 1;
          let t = decode_os(std::fs::read_link(&entry).map_err(me)?.as_os_str(), url)?;
          if suffix.is_empty() && (t.ends_with('/') || (cfg!(windows) && t.ends_with('\\'))) {
            dir = true;
          }
          let mut next = to_entry(&link_target(&entry, &t));
          suffix.drain(..).rev().for_each(|s| next.push(s));
          entry = next;
        }
        Ok(m) => {
          if suffix.is_empty() && dir && !m.is_dir() {
            return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
          }
          let mut c = std::fs::canonicalize(&entry).map_err(me)?;
          for seg in suffix.iter().rev() {
            c.push(decode_os(seg, url)?);
          }
          return path_to_url(&c, !suffix.is_empty() && dir, url);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
          if !deep_missing && !suffix.is_empty() {
            return Err(me(e));
          }
          let leaf = entry.file_name().ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?.to_os_string();
          let par = entry.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no parent"))?.to_path_buf();
          suffix.push(leaf);
          entry = par;
        }
        Err(e) => return Err(me(e)),
      }
    }
  }

  #[derive(Debug, Default, Clone)]
  pub struct LocalFs;
  impl LocalFs {
    pub fn new() -> Self {
      Self
    }
  }

  impl FsProvider for LocalFs {
    fn capabilities(&self) -> Capabilities {
      Capabilities { range: Some(RangeCapability::Unsigned), atomic: false, exclusive: true, conditional: ConditionalCapabilities { stat: true, read: true, write: true }, append: true }
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps::ALL
    }
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
      let (p, _) = to_path(watcher.url())?;
      watch_path(watcher, to_entry(&p))
    }
    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      let (p, t) = match to_path(url) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
      };
      let root = current_local_confinement().primary;
      Some(resolve_realpath_sync(&p, t, root.as_deref(), url, true))
    }
    fn resolve_policy_url(&self, url: Url) -> BoxFuture<'_, Option<FsResult<Url>>> {
      Box::pin(async move {
        let (p, t) = match to_path(&url) {
          Ok(v) => v,
          Err(e) => return Some(Err(e)),
        };
        let (root, u) = (current_local_confinement().primary, url.clone());
        Some(spawn_fs(&url, move || resolve_realpath_sync(&p, t, root.as_deref(), &u, true)).await)
      })
    }
    fn read(&self, url: Url, opts: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
      Box::pin(async move {
        let (p, t) = to_path(&url)?;
        assert_file(t, &url)?;
        let (start, end, root, u, im) = (opts.start.unwrap_or(0).max(0) as u64, opts.end.map(|e| e.max(0) as u64), current_local_confinement().primary, url.clone(), opts.if_match);
        let (sf, meta) = spawn_fs(&url, move || open_local(&p, root.as_deref(), &u, Op::Read, OpenSpec { read: true, ..Default::default() }, im.as_deref())).await?;
        let ver = Some(to_version(&meta));
        let limit = end.map_or(meta.len(), |e| e.min(meta.len()));
        let rem = limit.saturating_sub(start);
        if rem == 0 {
          return Ok(ReadResult { stream: crate::empty_stream(), version: ver });
        }
        let mut f = tokio::fs::File::from_std(sf);
        if start > 0 {
          f.seek(SeekFrom::Start(start)).await.map_err(|e| io_err(e, &url, Op::Read))?;
        }
        let st = stream::unfold((f, rem, url, false), |(mut f, rem, u, done)| async move {
          if done || rem == 0 {
            return None;
          }
          let mut buf = vec![0u8; rem.min(CHUNK as u64) as usize];
          match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
              buf.truncate(n);
              Some((Ok(buf), (f, rem.saturating_sub(n as u64), u, false)))
            }
            Err(e) => Some((Err(io_err(e, &u, Op::Read)), (f, 0, u, true))),
          }
        });
        Ok(ReadResult { stream: Box::pin(st), version: ver })
      })
    }
    fn write(&self, url: Url, mut body: ByteStream, opts: TransferOptions) -> BoxFuture<'_, FsResult<WriteResult>> {
      Box::pin(async move {
        let (p, t) = to_path(&url)?;
        assert_file(t, &url)?;
        let (root, op_p, op_u, im) = (current_local_confinement().primary, p.clone(), url.clone(), opts.if_match.clone());
        let cleanup_root = root.clone();
        let spec = OpenSpec {
          write: !opts.append,
          append: opts.append,
          create: im.is_none() && !opts.exclusive,
          create_new: im.is_none() && opts.exclusive,
          truncate: im.is_none() && !opts.append && !opts.exclusive,
          mode: im.is_none().then_some(opts.mode).flatten(),
          ..Default::default()
        };
        let sf = spawn_fs(&url, move || open_local(&op_p, root.as_deref(), &op_u, Op::Mut, spec, im.as_deref()).map(|(f, _)| f)).await?;
        let mut f = tokio::fs::File::from_std(sf);
        let created: Option<(u64, u64)> = if opts.exclusive {
          #[cfg(unix)]
          {
            f.metadata().await.ok().map(|m| (m.dev(), m.ino()))
          }
          #[cfg(not(unix))]
          {
            Some((0, 0))
          }
        } else {
          None
        };
        let me = |e| io_err(e, &url, Op::Mut);
        let res: FsResult<()> = async {
          #[cfg(unix)]
          if let Some(m) = opts.mode {
            f.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).await.map_err(me)?;
          }
          if opts.if_match.is_some() && !opts.append {
            f.set_len(0).await.map_err(me)?;
          }
          while let Some(c) = body.next().await {
            f.write_all(&c?).await.map_err(me)?;
          }
          f.flush().await.map_err(me)?;
          if opts.sync {
            f.sync_all().await.map_err(me)?;
          }
          Ok(())
        }
        .await;
        drop(f);
        if let Err(err) = res {
          if let Some((dev, ino)) = created {
            if let Some(cr) = cleanup_root {
              let u = url.clone();
              let _ = spawn_fs(&url, move || {
                unlink_if_inode_confined(&p, &cr, (dev, ino), &u);
                Ok(())
              })
              .await;
            } else {
              #[cfg(unix)]
              if tokio::fs::symlink_metadata(&p).await.is_ok_and(|m| m.dev() == dev && m.ino() == ino) {
                let _ = tokio::fs::remove_file(&p).await;
              }
              #[cfg(not(unix))]
              {
                let _ = (dev, ino);
                let _ = tokio::fs::remove_file(&p).await;
              }
            }
          }
          return Err(err);
        }
        Ok(WriteResult::default())
      })
    }
    fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(async move {
        let ((p, t), root, u) = (to_path(&url)?, current_local_confinement().primary, url.clone());
        let e = to_entry(&p);
        spawn_fs(&url, move || set_perms_sync(&e, root.as_deref(), mode, t, &u)).await
      })
    }
    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(async move {
        let ((fp, ft), (tp, tt), conf) = (to_path(&src)?, to_path(&dest)?, current_local_confinement());
        let (s, d, su, du) = (to_entry(&fp), to_entry(&tp), src.clone(), dest.clone());
        spawn_fs(&src, move || rename_sync(&s, &d, conf.primary.as_deref(), conf.secondary.as_deref(), ft || tt, &su, &du)).await
      })
    }
    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(async move {
        let ((p, t), root, u) = (to_path(&url)?, current_local_confinement().primary, url.clone());
        let e = to_entry(&p);
        spawn_fs(&url, move || remove_sync(&e, root.as_deref(), recursive, t, &u)).await
      })
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
      Box::pin(async move {
        let ((p, t), root, u) = (to_path(&url)?, current_local_confinement().primary, url.clone());
        let e = to_entry(&p);
        spawn_fs(&url, move || stat_sync(&e, root.as_deref(), follow, t, &u)).await
      })
    }
    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      Box::pin(async move {
        let ((p, _), root, u) = (to_path(&url)?, current_local_confinement().primary, url.clone());
        let e = to_entry(&p);
        let items = spawn_fs(&url, move || readdir_sync(&e, root.as_deref(), &u)).await?;
        Ok(Box::pin(stream::iter(items)) as DirEntryStream)
      })
    }
    fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(async move {
        let ((p, _), root, u) = (to_path(&url)?, current_local_confinement().primary, url.clone());
        let e = to_entry(&p);
        spawn_fs(&url, move || mkdir_sync(&e, root.as_deref(), recursive, &u)).await
      })
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
      Box::pin(async move {
        let ((p, t), root, u) = (to_path(&url)?, current_local_confinement().primary, url.clone());
        Ok(RealpathResult { url: spawn_fs(&url, move || resolve_realpath_sync(&p, t, root.as_deref(), &u, false)).await? })
      })
    }
    fn resolve_and_stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      Box::pin(async move {
        let (u, root) = (url.clone(), current_local_confinement().primary);
        spawn_fs(&url, move || resolve_and_stat_one_sync(&u, root.as_deref(), follow)).await
      })
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: crate::StatOptions) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
      let urls = urls.to_vec();
      Box::pin(async move {
        let Some(first) = urls.first().cloned() else {
          return Vec::new();
        };
        let (len, root, follow) = (urls.len(), current_local_confinement().primary, opts.follow);
        match spawn_fs(&first, move || Ok(urls.iter().map(|u| resolve_and_stat_one_sync(u, root.as_deref(), follow)).collect())).await {
          Ok(out) => out,
          Err(e) => vec![Err(e); len],
        }
      })
    }
  }

  fn resolve_and_stat_one_sync(url: &Url, root: Option<&Path>, follow: bool) -> FsResult<ResolveAndStatResult> {
    let (p, t) = to_path(url)?;
    let fl = follow || t;
    let canonical = if fl {
      resolve_realpath_sync(&p, t, root, url, false)?
    } else {
      let e = to_entry(&p);
      if root.is_some_and(|rp| rp == e) {
        resolve_realpath_sync(&p, false, root, url, false)?
      } else if let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
        let (mut c, _) = to_path(&resolve_realpath_sync(par, false, root, url, true)?)?;
        c.push(decode_os(leaf, url)?);
        path_to_url(&c, false, url)?
      } else {
        resolve_realpath_sync(&p, false, root, url, false)?
      }
    };
    let (cp, _) = to_path(&canonical)?;
    let stats = stat_sync(&to_entry(&cp), root, fl, t, &canonical)?;
    Ok(ResolveAndStatResult { url: canonical, stats })
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod watcher {
  use super::imp::{Op, classify_io, io_err};
  use crate::{CompiledWatchFilter, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file};
  use cordis_core::lock::lock;
  use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    event::{ModifyKind, RemoveKind, RenameMode},
  };
  use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsStr,
    ops::Bound,
    path::{Path, PathBuf},
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, Ordering},
      mpsc::{self, RecvTimeoutError, TryRecvError, TrySendError},
    },
    time::{Duration, Instant},
  };
  use url::Url;

  #[derive(Default)]
  struct SymlinkAliases {
    by_target: HashMap<PathBuf, HashSet<PathBuf>>,
    by_link: BTreeMap<PathBuf, PathBuf>,
    watched_targets: HashSet<PathBuf>,
  }

  impl SymlinkAliases {
    fn is_empty(&self) -> bool {
      self.by_target.is_empty()
    }
    fn contains_link(&self, link: &Path) -> bool {
      self.by_link.contains_key(link)
    }
    fn is_covered_by_watch(&self, target: &Path) -> bool {
      self.watched_targets.iter().any(|w| target.starts_with(w))
    }
    fn register(&mut self, root: &Path, link: PathBuf, target: PathBuf, mut nw: Option<&mut RecommendedWatcher>) {
      if !link.starts_with(root) {
        return;
      }
      if self.by_link.get(&link).is_some_and(|old| old == &target) {
        if !target.starts_with(root)
          && !self.is_covered_by_watch(&target)
          && let Some(nw) = nw
          && nw.watch(&target, RecursiveMode::Recursive).is_ok()
        {
          self.watched_targets.insert(target);
        }
        return;
      }
      if self.by_link.contains_key(&link) {
        self.remove_link(root, &link, nw.as_deref_mut());
      }
      if link.starts_with(&target) {
        return;
      }
      if !target.starts_with(root) && !self.is_covered_by_watch(&target) {
        let Some(nw) = nw else {
          return;
        };
        if nw.watch(&target, RecursiveMode::Recursive).is_err() {
          return;
        }
        self.watched_targets.insert(target.clone());
      }
      self.by_link.insert(link.clone(), target.clone());
      self.by_target.entry(target).or_default().insert(link);
    }
    fn remove_link(&mut self, root: &Path, link: &Path, nw: Option<&mut RecommendedWatcher>) {
      let Some(old_target) = self.by_link.remove(link) else {
        return;
      };
      let remove_target = if let Some(links) = self.by_target.get_mut(&old_target) {
        links.remove(link);
        links.is_empty()
      } else {
        false
      };
      if !remove_target {
        return;
      }
      self.by_target.remove(&old_target);
      if !self.watched_targets.remove(&old_target) {
        return;
      }
      if self.by_target.keys().any(|rem| old_target.starts_with(rem)) {
        return;
      }
      let Some(nw) = nw else {
        return;
      };
      let _ = nw.unwatch(&old_target);
      self.watched_targets.retain(|w| !w.starts_with(&old_target));
      let mut descendants: Vec<PathBuf> = self.by_target.keys().filter(|rem| rem.starts_with(&old_target) && !rem.starts_with(root)).cloned().collect();
      descendants.sort_by_key(|p| p.components().count());
      for desc in descendants {
        if !self.is_covered_by_watch(&desc) && nw.watch(&desc, RecursiveMode::Recursive).is_ok() {
          self.watched_targets.insert(desc);
        }
      }
    }
    fn remove_prefix(&mut self, root: &Path, dir: &Path, mut nw: Option<&mut RecommendedWatcher>) {
      let to_remove: Vec<PathBuf> = self.by_link.range::<Path, _>((Bound::Included(dir), Bound::Unbounded)).take_while(|(link, _)| link.starts_with(dir)).map(|(link, _)| link.clone()).collect();
      for link in to_remove {
        self.remove_link(root, &link, nw.as_deref_mut());
      }
    }
    fn prune_watched_target(&mut self, p: &Path, cp: Option<&Path>, mut nw: Option<&mut RecommendedWatcher>) {
      if self.watched_targets.is_empty() {
        return;
      }
      let stale: Vec<PathBuf> = self.watched_targets.iter().filter(|w| w.starts_with(p) || cp.is_some_and(|c| w.starts_with(c))).cloned().collect();
      if stale.is_empty() {
        return;
      }
      for w in stale {
        self.watched_targets.remove(&w);
        if let Some(nw) = nw.as_deref_mut() {
          let _ = nw.unwatch(&w);
        }
      }
    }
    fn scan_root(&mut self, root: &Path, pol: Option<&FsPolicy>, mut nw: Option<&mut RecommendedWatcher>, known_dirs: &mut HashSet<PathBuf>) {
      for (path, canon) in scan_subdirs(root, root, pol, known_dirs) {
        self.register(root, path, canon, nw.as_deref_mut());
      }
    }
    fn sync_event(&mut self, root: &Path, p: &Path, update: AliasUpdate, cp: Option<&Path>, nw: &Mutex<Option<RecommendedWatcher>>) {
      match update {
        AliasUpdate::RemoveDir if !self.is_empty() => self.remove_prefix(root, p, lock(nw).as_mut()),
        AliasUpdate::LinkDir => {
          let target = cp.map(Path::to_path_buf).unwrap_or_else(|| canonicalize_event_path(p));
          if !target.starts_with(root) || self.contains_link(p) {
            self.register(root, p.to_path_buf(), target, lock(nw).as_mut());
          } else {
            self.register(root, p.to_path_buf(), target, None);
          }
        }
        _ if self.contains_link(p) => self.remove_link(root, p, lock(nw).as_mut()),
        _ => {}
      }
    }
    fn fanout(&self, cp: &Path, original: &Path, out: &mut Vec<PathBuf>) {
      let Some(parent) = cp.parent() else {
        return;
      };
      let mut seen: Option<HashSet<PathBuf>> = None;
      for anc in parent.ancestors() {
        let Some(links) = self.by_target.get(anc) else {
          continue;
        };
        let Ok(rel) = cp.strip_prefix(anc) else {
          continue;
        };
        let seen = seen.get_or_insert_with(|| out.iter().cloned().collect());
        for link in links {
          let logical = link.join(rel);
          if logical != original && seen.insert(logical.clone()) {
            out.push(logical);
          }
        }
      }
    }
  }

  enum AliasUpdate {
    RemoveDir,
    LinkDir,
    Other,
  }

  fn path_url(p: &Path, is_dir: bool) -> Result<Url, ()> {
    if is_dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }
  }
  fn permits_dir(pol: Option<&FsPolicy>, canonical_dir: &Path) -> bool {
    pol.is_none_or(|p| Url::from_directory_path(canonical_dir).is_ok_and(|u| p.permits(&u, FsPermissionSet::WATCH)))
  }
  fn scan_subdirs(root: &Path, start: &Path, pol: Option<&FsPolicy>, known_dirs: &mut HashSet<PathBuf>) -> Vec<(PathBuf, PathBuf)> {
    let mut stack = vec![start.to_path_buf()];
    let mut links = Vec::new();
    while let Some(dir) = stack.pop() {
      let Ok(entries) = std::fs::read_dir(&dir) else {
        continue;
      };
      for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
          continue;
        };
        if !ft.is_dir() && !ft.is_symlink() {
          continue;
        }
        let path = entry.path();
        if ft.is_dir() {
          if permits_dir(pol, &path) {
            known_dirs.insert(path.clone());
            stack.push(path);
          }
        } else if path.starts_with(root) {
          let Ok(canon) = std::fs::canonicalize(&path) else {
            continue;
          };
          if permits_dir(pol, &canon) && std::fs::metadata(&canon).is_ok_and(|m| m.is_dir()) {
            links.push((path, canon));
          }
        }
      }
    }
    links
  }
  fn canonicalize_event_path(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.parent().and_then(|par| std::fs::canonicalize(par).ok()).zip(p.file_name()).map_or_else(|| p.to_path_buf(), |(par, name)| par.join(name)))
  }
  pub fn map_event_kind(kind: &EventKind) -> Option<WatchEventKind> {
    match kind {
      EventKind::Create(_) => Some(WatchEventKind::Create),
      EventKind::Modify(_) => Some(WatchEventKind::Modify),
      EventKind::Remove(_) => Some(WatchEventKind::Remove),
      EventKind::Any => Some(WatchEventKind::Any),
      _ => None,
    }
  }
  pub fn classify_event_kind(kind: &EventKind, exists: bool, is_dir: bool, was_dir: bool) -> Option<WatchEventKind> {
    let base = map_event_kind(kind)?;
    let is_remove_folder = matches!(kind, EventKind::Remove(RemoveKind::Folder));
    let is_remove_or_rename_from = matches!(kind, EventKind::Remove(RemoveKind::Folder | RemoveKind::Any) | EventKind::Modify(ModifyKind::Name(RenameMode::From)))
      || (matches!(kind, EventKind::Modify(ModifyKind::Name(RenameMode::Any))) && !exists);
    if is_remove_or_rename_from && (is_remove_folder || was_dir) {
      return Some(WatchEventKind::RemoveDir);
    }
    match base {
      WatchEventKind::Create if is_dir => Some(WatchEventKind::CreateDir),
      WatchEventKind::Modify | WatchEventKind::Any if is_dir => None,
      k => Some(k),
    }
  }
  pub fn merge_event_kind(prev: WatchEventKind, next: WatchEventKind) -> WatchEventKind {
    use WatchEventKind as K;
    match (prev, next) {
      (_, K::Remove) => K::Remove,
      (_, K::RemoveDir) => K::RemoveDir,
      (_, K::CreateDir) => K::CreateDir,
      (K::Create, K::Create | K::Modify | K::Any) => K::Create,
      (K::Any, o) => o,
      (_, K::Create) => K::Create,
      (_, K::Modify | K::Any) => K::Modify,
    }
  }
  pub fn classify_notify_error(kind: &notify::ErrorKind) -> FsErrorCode {
    match kind {
      notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
      notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
      notify::ErrorKind::Io(e) => classify_io(e, Op::Other),
      _ => FsErrorCode::Unknown,
    }
  }
  pub fn notify_error_to_fs_error(err: notify::Error, url: &Url) -> FsError {
    let (c, m) = (classify_notify_error(&err.kind), err.to_string());
    fserr(c, url, m).with_cause(err)
  }
  fn emit_one(w: &Watcher, p: &Path, kind: WatchEventKind) {
    if let Ok(url) = path_url(p, kind.is_dir()).or_else(|_| Url::from_file_path(p)) {
      w.emit_event(WatchEvent { url, kind });
    }
  }
  enum Msg {
    Ev(notify::Result<Event>),
    Stop,
  }
  pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
    let (map_io, map_n) = (|e| io_err(e, watcher.url(), Op::Other), |e| notify_error_to_fs_error(e, watcher.url()));
    let meta = std::fs::metadata(&filename).map_err(map_io)?;
    let is_file = meta.is_file();
    if !is_file && !meta.is_dir() {
      return Err(FsError::not_supported(Some(watcher.url().clone()), "cannot watch non-regular path"));
    }
    let filter = watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?;
    let debounce = Duration::from_millis(watcher.options().debounce_ms.unwrap_or(50));
    let (root, target_file) = if is_file {
      let par = filename.parent().ok_or_else(|| FsError::invalid_path(Some(watcher.url().clone()), "no parent"))?;
      (std::fs::canonicalize(par).map_err(map_io)?, filename.file_name().map(OsStr::to_os_string))
    } else {
      (std::fs::canonicalize(&filename).map_err(map_io)?, None)
    };
    let ((tx, rx), overflow, stop) = (mpsc::sync_channel::<Msg>(4096), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (ctx, cov, cst) = (tx.clone(), Arc::clone(&overflow), Arc::clone(&stop));
    let mut nw = RecommendedWatcher::new(
      move |res| {
        if !cst.load(Ordering::Acquire) && matches!(ctx.try_send(Msg::Ev(res)), Err(TrySendError::Full(_))) {
          cov.store(true, Ordering::Release);
        }
      },
      Config::default().with_follow_symlinks(false),
    )
    .map_err(map_n)?;
    nw.watch(&root, if is_file { RecursiveMode::NonRecursive } else { RecursiveMode::Recursive }).map_err(map_n)?;
    let mut aliases = SymlinkAliases::default();
    let mut known_dirs = HashSet::new();
    if !is_file {
      aliases.scan_root(&root, watcher.policy().map(Arc::as_ref), Some(&mut nw), &mut known_dirs);
    }
    let nw_slot = Arc::new(Mutex::new(Some(nw)));
    let (nw_w, weak, st_w) = (Arc::clone(&nw_slot), Arc::downgrade(&watcher), Arc::clone(&stop));
    std::thread::Builder::new()
      .name("cordis-fs-watcher".into())
      .spawn(move || {
        type PendingMap = HashMap<PathBuf, (WatchEventKind, Instant, u64)>;
        let (mut pending, mut next_due, mut seq, mut candidates) = (PendingMap::new(), None::<Instant>, 0u64, Vec::new());
        let mut handle_ev = |res: notify::Result<Event>, pending: &mut PendingMap, next_due: &mut Option<Instant>, seq: &mut u64| -> bool {
          let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
            return false;
          };
          let ev = match res {
            Err(e) => {
              w.emit_error(notify_error_to_fs_error(e, w.url()));
              return true;
            }
            Ok(ev) => ev,
          };
          if map_event_kind(&ev.kind).is_none() {
            return true;
          }
          let (pol, now) = (w.policy().map(Arc::as_ref), Instant::now());
          for p in ev.paths {
            if st_w.load(Ordering::Acquire) {
              return false;
            }
            if is_file {
              if target_file.as_deref() != p.file_name() {
                continue;
              }
            } else if p.file_name().and_then(OsStr::to_str).is_some_and(is_temporary_file) {
              continue;
            }
            let m = std::fs::symlink_metadata(&p).ok();
            if m.as_ref().is_some_and(|m| !m.is_file() && !m.is_dir() && !m.file_type().is_symlink()) {
              continue;
            }
            let is_symlink = m.as_ref().is_some_and(|m| m.file_type().is_symlink());
            let is_real_dir = m.as_ref().is_some_and(|m| m.is_dir());
            let is_dir = is_real_dir || (is_symlink && std::fs::metadata(&p).is_ok_and(|t| t.is_dir()));
            let is_remove_or_rename_from = matches!(ev.kind, EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(RenameMode::From)))
              || (matches!(ev.kind, EventKind::Modify(ModifyKind::Name(RenameMode::Any))) && m.is_none());
            let was_dir = !is_file && is_remove_or_rename_from && known_dirs.remove(&p);
            if !is_file
              && ((is_remove_or_rename_from && (was_dir || matches!(ev.kind, EventKind::Remove(RemoveKind::Folder))))
                || (!is_remove_or_rename_from && m.is_some() && !is_real_dir && known_dirs.remove(&p)))
            {
              known_dirs.retain(|d| !d.starts_with(&p));
            }
            let classified = classify_event_kind(&ev.kind, m.is_some(), is_dir, was_dir);
            let is_removed_dir = classified == Some(WatchEventKind::RemoveDir);
            let is_remove_prefix = is_removed_dir || matches!(ev.kind, EventKind::Remove(RemoveKind::Folder | RemoveKind::Any) | EventKind::Modify(ModifyKind::Name(RenameMode::From)));
            let cp = (pol.is_some() || (!is_file && (is_symlink || !aliases.is_empty()))).then(|| canonicalize_event_path(&p));
            if let Some(pol) = pol {
              let cp_ref = cp.as_deref().unwrap_or(&p);
              if !path_url(cp_ref, is_dir || is_removed_dir).is_ok_and(|u| pol.permits(&u, FsPermissionSet::WATCH)) {
                if !is_file && aliases.contains_link(&p) {
                  aliases.remove_link(&root, &p, lock(&nw_w).as_mut());
                }
                continue;
              }
            }
            if !is_file && !is_remove_or_rename_from && is_real_dir {
              known_dirs.insert(p.clone());
              if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(RenameMode::To | RenameMode::Any | RenameMode::Both))) {
                let links = scan_subdirs(&root, &p, pol, &mut known_dirs);
                if !links.is_empty() {
                  let mut nw_guard = lock(&nw_w);
                  for (link, canon) in links {
                    aliases.register(&root, link, canon, nw_guard.as_mut());
                  }
                }
              }
            }
            if !is_file {
              if is_remove_or_rename_from && !p.starts_with(&root) {
                aliases.prune_watched_target(&p, cp.as_deref(), lock(&nw_w).as_mut());
              }
              let upd = if is_remove_prefix && p.starts_with(&root) {
                AliasUpdate::RemoveDir
              } else if !is_remove_or_rename_from && p.starts_with(&root) && is_symlink && is_dir {
                AliasUpdate::LinkDir
              } else {
                AliasUpdate::Other
              };
              aliases.sync_event(&root, &p, upd, cp.as_deref(), &nw_w);
            }
            let Some(k) = classified else {
              continue;
            };
            candidates.clear();
            if is_file || p.starts_with(&root) {
              candidates.push(p.clone());
            }
            if !is_file && !aliases.is_empty() {
              aliases.fanout(cp.as_deref().unwrap_or(&p), &p, &mut candidates);
            }
            for cand in candidates.drain(..) {
              if !is_file && let Some(ref f) = filter {
                let rel = cand.strip_prefix(&root).ok().and_then(|r| r.components().map(|c| c.as_os_str().to_str()).collect::<Option<Vec<_>>>()).filter(|v| !v.is_empty()).map(|v| v.join("/"));
                if !rel.is_some_and(|r| f.matches(&r, is_dir || k.is_dir())) {
                  continue;
                }
              }
              if debounce.is_zero() || (pending.len() >= 16_384 && !pending.contains_key(&cand)) {
                emit_one(&w, &cand, k);
              } else {
                let due = now + debounce;
                *seq = seq.wrapping_add(1);
                let s = *seq;
                pending
                  .entry(cand)
                  .and_modify(|(pk, t, ps)| {
                    *pk = merge_event_kind(*pk, k);
                    *t = due;
                    *ps = s;
                  })
                  .or_insert((k, due, s));
                *next_due = Some(next_due.map_or(due, |d| d.min(due)));
              }
            }
          }
          true
        };
        'outer: while !st_w.load(Ordering::Acquire) {
          if overflow.swap(false, Ordering::AcqRel)
            && let Some(w) = weak.upgrade().filter(|w| !w.is_closed())
          {
            w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
          }
          let timeout = next_due.map_or(Duration::from_millis(50), |t| t.saturating_duration_since(Instant::now()).min(Duration::from_millis(50)));
          match rx.recv_timeout(timeout) {
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Msg::Ev(res)) => {
              if !handle_ev(res, &mut pending, &mut next_due, &mut seq) {
                break;
              }
              for _ in 1..256 {
                if st_w.load(Ordering::Acquire) {
                  break 'outer;
                }
                match rx.try_recv() {
                  Ok(Msg::Stop) | Err(TryRecvError::Disconnected) => break 'outer,
                  Err(TryRecvError::Empty) => break,
                  Ok(Msg::Ev(res)) => {
                    if !handle_ev(res, &mut pending, &mut next_due, &mut seq) {
                      break 'outer;
                    }
                  }
                }
              }
            }
            Err(RecvTimeoutError::Timeout) => {}
          }
          if let Some(d) = next_due
            && Instant::now() >= d
          {
            let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
              break;
            };
            let (now, mut ready, mut min_rem) = (Instant::now(), Vec::new(), None::<Instant>);
            pending.retain(|p, &mut (k, due, s)| {
              if due <= now {
                ready.push((s, p.clone(), k));
                false
              } else {
                min_rem = Some(min_rem.map_or(due, |m| m.min(due)));
                true
              }
            });
            next_due = min_rem;
            ready.sort_unstable_by_key(|(s, _, _)| *s);
            for (_, p, k) in ready {
              if st_w.load(Ordering::Acquire) {
                break;
              }
              emit_one(&w, &p, k);
            }
          }
        }
        *lock(&nw_w) = None;
      })
      .map_err(map_io)?;
    watcher.emit_ready();
    Ok(Box::new(move || {
      stop.store(true, Ordering::Release);
      let _ = tx.try_send(Msg::Stop);
      *lock(&nw_slot) = None;
    }))
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use imp::LocalFs;
