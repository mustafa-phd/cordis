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
    fs::Metadata,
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
    #[cfg(unix)]
    {
      err.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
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

  fn classify_entry_type(is_file: bool, is_dir: bool, is_symlink: bool) -> EntryType {
    if is_file {
      EntryType::File
    } else if is_dir {
      EntryType::Directory
    } else if is_symlink {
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

  fn to_version(m: &Metadata) -> String {
    #[cfg(unix)]
    let dev_ino = Some((m.dev(), m.ino()));
    #[cfg(not(unix))]
    let dev_ino = None;
    version_str(m.len(), m.modified().ok(), dev_ino)
  }

  fn build_stats(et: EntryType, len: u64, modified: Option<SystemTime>, mode: u32, dev_ino: Option<(u64, u64)>) -> Stats {
    Stats {
      entry_type: et,
      size: if et == EntryType::File { len } else { 0 },
      mtime_ms: modified.map_or(0, system_time_ms),
      mode: Some(mode),
      version: (et == EntryType::File).then(|| version_str(len, modified, dev_ino)),
      dev: dev_ino.map(|(d, _)| d),
      ino: dev_ino.map(|(_, i)| i),
    }
  }

  fn std_to_stats(m: &Metadata) -> Stats {
    let ft = m.file_type();
    #[cfg(unix)]
    let (mode, dev_ino) = (m.mode() & 0o7777, Some((m.dev(), m.ino())));
    #[cfg(not(unix))]
    let (mode, dev_ino) = (if m.permissions().readonly() { 0o444 } else { 0o666 }, None);
    build_stats(classify_entry_type(ft.is_file(), ft.is_dir(), ft.is_symlink()), m.len(), m.modified().ok(), mode, dev_ino)
  }

  fn cap_to_stats(m: &CapMetadata) -> Stats {
    let ft = m.file_type();
    #[cfg(unix)]
    let (mode, dev_ino) = (m.mode() & 0o7777, Some((m.dev(), m.ino())));
    #[cfg(not(unix))]
    let (mode, dev_ino) = (if m.permissions().readonly() { 0o444 } else { 0o666 }, None);
    build_stats(classify_entry_type(ft.is_file(), ft.is_dir(), ft.is_symlink()), m.len(), m.modified().ok().map(cap_std::time::SystemTime::into_std), mode, dev_ino)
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

  pub(super) fn clean_rel(root: &Path, path: &Path, url: &Url) -> FsResult<PathBuf> {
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

  pub(super) fn open_root_strict(root: &Path, url: &Url, op: Op) -> FsResult<CapDir> {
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

  fn open_parent_entry(root: &Path, url: &Url, op: Op) -> FsResult<Confined> {
    let (par, name) = (root.parent().ok_or_else(|| fserr(FsErrorCode::InterceptDenied, url, "no parent"))?, root.file_name().ok_or_else(|| fserr(FsErrorCode::InterceptDenied, url, "no filename"))?);
    let dir = CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| map_conf_err(e, url, op))?;
    if dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root is symlink"));
    }
    Ok(Confined { dir, rel: PathBuf::from(name), is_root: false })
  }

  fn open_confined(root: &Path, path: &Path, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Confined> {
    let rel = clean_rel(root, path, url)?;
    if rel.as_os_str().is_empty() {
      if parent_for_root && root.parent().is_some() && root.file_name().is_some() {
        return open_parent_entry(root, url, op);
      }
      return match open_root_strict(root, url, op) {
        Ok(dir) => Ok(Confined { dir, rel: PathBuf::from("."), is_root: true }),
        Err(e) if (e.code == FsErrorCode::NotADirectory || (allow_missing_root && e.code == FsErrorCode::NotFound)) && root.parent().is_some() && root.file_name().is_some() => {
          open_parent_entry(root, url, op)
        }
        Err(e) => Err(e),
      };
    }
    Ok(Confined { dir: open_root_strict(root, url, op)?, rel, is_root: false })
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

  enum Target<'a> {
    Confined(Confined),
    Ambient(&'a Path),
  }

  impl<'a> Target<'a> {
    fn open(path: &'a Path, root: Option<&Path>, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Self> {
      match root {
        Some(rp) => Ok(Self::Confined(open_confined(rp, path, url, op, parent_for_root, allow_missing_root)?)),
        None => Ok(Self::Ambient(path)),
      }
    }
    fn is_confined(&self) -> bool {
      matches!(self, Self::Confined(_))
    }
    fn map_err(&self, err: io::Error, url: &Url, op: Op) -> FsError {
      if self.is_confined() { map_conf_err(err, url, op) } else { io_err(err, url, op) }
    }
    fn stat_raw(&self, follow: bool) -> io::Result<Stats> {
      match self {
        Self::Confined(c) => {
          let m = if c.is_root {
            c.dir.dir_metadata()
          } else if follow {
            c.dir.metadata(&c.rel)
          } else {
            c.dir.symlink_metadata(&c.rel)
          }?;
          Ok(cap_to_stats(&m))
        }
        Self::Ambient(p) => Ok(std_to_stats(&(if follow { std::fs::metadata(p) } else { std::fs::symlink_metadata(p) })?)),
      }
    }
    fn require_dir_if(&self, trail: bool, url: &Url, op: Op) -> FsResult<()> {
      if trail && self.stat_raw(true).map_err(|e| self.map_err(e, url, op))?.entry_type != EntryType::Directory {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      Ok(())
    }
  }

  fn open_local(path: &Path, root: Option<&Path>, url: &Url, op: Op, s: OpenSpec, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
    let target = Target::open(path, root, url, op, false, s.create || s.create_new)?;
    match target.stat_raw(true) {
      Ok(st) => check_preopen_type(st.entry_type == EntryType::File, st.entry_type == EntryType::Directory, url, im)?,
      Err(e) if e.kind() == ErrorKind::NotFound => {
        if let Some(exp) = im {
          return Err(mismatch(url, exp, "no entry").with_cause(e));
        }
      }
      Err(e) if target.is_confined() && is_escape_err(&e) => return Err(map_conf_err(e, url, op)),
      Err(_) => {}
    }
    let file = match &target {
      Target::Confined(c) => {
        let mut o = CapOpenOptions::new();
        o.read(s.read).write(s.write).append(s.append).create_new(s.create_new).create(!s.create_new && s.create).truncate(s.truncate);
        #[cfg(unix)]
        if let Some(m) = s.mode {
          o.mode(m & 0o7777);
        }
        c.dir.open_with(&c.rel, &o).map_err(|e| map_open_err(e, url, op, im, true))?.into_std()
      }
      Target::Ambient(p) => {
        let mut o = std::fs::OpenOptions::new();
        o.read(s.read).write(s.write).append(s.append).create_new(s.create_new).create(!s.create_new && s.create).truncate(s.truncate);
        #[cfg(unix)]
        if let Some(m) = s.mode {
          o.mode(m & 0o7777);
        }
        o.open(p).map_err(|e| map_open_err(e, url, op, im, false))?
      }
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

  pub(super) fn stat_sync(path: &Path, root: Option<&Path>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
    let target = Target::open(path, root, url, Op::Other, false, false)?;
    let st = target.stat_raw(follow || trail).map_err(|e| target.map_err(e, url, Op::Other))?;
    if trail && st.entry_type != EntryType::Directory {
      return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
    }
    Ok(st)
  }

  fn set_perms_sync(path: &Path, root: Option<&Path>, mode: u32, trail: bool, url: &Url) -> FsResult<()> {
    let target = Target::open(path, root, url, Op::Mut, false, false)?;
    target.require_dir_if(trail, url, Op::Mut)?;
    let res = match &target {
      Target::Confined(c) => {
        #[cfg(unix)]
        let perms = CapPermissions::from_std(std::fs::Permissions::from_mode(mode & 0o7777));
        #[cfg(not(unix))]
        let perms = {
          let mut p = c.dir.metadata(&c.rel).map_err(|e| target.map_err(e, url, Op::Mut))?.permissions();
          p.set_readonly((mode & 0o222) == 0);
          p
        };
        c.dir.set_permissions(&c.rel, perms)
      }
      Target::Ambient(p) => {
        #[cfg(unix)]
        let perms = std::fs::Permissions::from_mode(mode & 0o7777);
        #[cfg(not(unix))]
        let perms = {
          let mut pm = std::fs::metadata(p).map_err(|e| target.map_err(e, url, Op::Mut))?.permissions();
          pm.set_readonly((mode & 0o222) == 0);
          pm
        };
        std::fs::set_permissions(p, perms)
      }
    };
    res.map_err(|e| target.map_err(e, url, Op::Mut))
  }

  fn unlink_if_inode(path: &Path, root: Option<&Path>, dev_ino: (u64, u64), url: &Url) {
    let Ok(target) = Target::open(path, root, url, Op::DirMut, true, false) else {
      return;
    };
    #[cfg(unix)]
    if !target.stat_raw(false).is_ok_and(|s| s.dev == Some(dev_ino.0) && s.ino == Some(dev_ino.1)) {
      return;
    }
    #[cfg(not(unix))]
    let _ = dev_ino;
    let _ = match target {
      Target::Confined(c) => c.dir.remove_file(&c.rel),
      Target::Ambient(p) => std::fs::remove_file(p),
    };
  }

  fn walk_missing_ancestors<'a>(start: &'a Path, url: &Url) -> FsResult<(&'a Path, Vec<&'a OsStr>)> {
    let (mut cur, mut missing) = (start, Vec::new());
    while let Err(err) = std::fs::symlink_metadata(cur) {
      if err.kind() == ErrorKind::NotFound {
        let name = cur.file_name().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?;
        missing.push(name);
        cur = cur.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?;
      } else {
        return Err(map_conf_err(err, url, Op::Other));
      }
    }
    Ok((cur, missing))
  }

  fn mkdir_sync(path: &Path, root: Option<&Path>, recursive: bool, url: &Url) -> FsResult<()> {
    let Some(rp) = root else {
      return (if recursive { std::fs::create_dir_all(path) } else { std::fs::create_dir(path) }).map_err(|e| io_err(e, url, Op::Other));
    };
    let rel = clean_rel(rp, path, url)?;
    let create_root = || -> FsResult<CapDir> {
      let (cur, missing) = walk_missing_ancestors(rp, url)?;
      if !recursive && missing.len() > 1 {
        return Err(fserr(FsErrorCode::NotFound, url, "parent not found"));
      }
      if !missing.is_empty() {
        let base_dir = open_root_strict(cur, url, Op::Other)?;
        let sub: PathBuf = missing.into_iter().rev().collect();
        let res = if recursive { base_dir.create_dir_all(&sub) } else { base_dir.create_dir(&sub) };
        if let Err(e) = res
          && !(recursive && e.kind() == ErrorKind::AlreadyExists)
        {
          return Err(map_conf_err(e, url, Op::Other));
        }
      }
      open_root_strict(rp, url, Op::Other)
    };
    if rel.as_os_str().is_empty() {
      return match open_root_strict(rp, url, Op::Other) {
        Ok(_) if recursive => Ok(()),
        Ok(_) => Err(fserr(FsErrorCode::AlreadyExists, url, "already exists")),
        Err(e) if e.code == FsErrorCode::NotFound => create_root().map(|_| ()),
        Err(e) => Err(e),
      };
    }
    let dir = match open_root_strict(rp, url, Op::Other) {
      Ok(d) => d,
      Err(e) if recursive && e.code == FsErrorCode::NotFound => create_root()?,
      Err(e) => return Err(e),
    };
    (if recursive { dir.create_dir_all(&rel) } else { dir.create_dir(&rel) }).map_err(|e| map_conf_err(e, url, Op::Other))
  }

  fn remove_sync(path: &Path, root: Option<&Path>, recursive: bool, trail: bool, url: &Url) -> FsResult<()> {
    let target = Target::open(path, root, url, Op::DirMut, true, false)?;
    let is_dir = target.stat_raw(false).map_err(|e| target.map_err(e, url, Op::DirMut))?.entry_type == EntryType::Directory;
    target.require_dir_if(trail, url, Op::DirMut)?;
    let res = match &target {
      Target::Confined(c) if !is_dir => c.dir.remove_file(&c.rel),
      Target::Confined(c) if recursive => c.dir.remove_dir_all(&c.rel),
      Target::Confined(c) => c.dir.remove_dir(&c.rel),
      Target::Ambient(p) if !is_dir => std::fs::remove_file(p),
      Target::Ambient(p) if recursive => std::fs::remove_dir_all(p),
      Target::Ambient(p) => std::fs::remove_dir(p),
    };
    res.map_err(|e| target.map_err(e, url, Op::DirMut))
  }

  fn open_pair(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), op: Op, parent_for_root: bool) -> FsResult<Option<(Confined, Confined)>> {
    let Some(sr) = src.1.or(dst.1) else {
      return Ok(None);
    };
    let sc = open_confined(sr, src.0, src.2, op, parent_for_root, false)?;
    let dc = open_confined(dst.1.unwrap_or(sr), dst.0, dst.2, op, parent_for_root, true)?;
    Ok(Some((sc, dc)))
  }

  fn rename_sync(src: &Path, dst: &Path, s_root: Option<&Path>, d_root: Option<&Path>, require_dir: bool, su: &Url, du: &Url) -> FsResult<()> {
    let pair = open_pair((src, s_root, su), (dst, d_root, du), Op::DirMut, true)?;
    if require_dir {
      let is_dir = match &pair {
        Some((sc, _)) => sc.dir.metadata(&sc.rel).map_err(|e| map_conf_err(e, su, Op::DirMut))?.is_dir(),
        None => std::fs::metadata(src).map_err(|e| io_err(e, su, Op::DirMut))?.is_dir(),
      };
      if !is_dir {
        return Err(fserr(FsErrorCode::NotADirectory, su, "expected dir"));
      }
    }
    match pair {
      Some((sc, dc)) => sc.dir.rename(&sc.rel, &dc.dir, &dc.rel).map_err(|e| map_conf_err(e, su, Op::DirMut)),
      None => std::fs::rename(src, dst).map_err(|e| io_err(e, su, Op::DirMut)),
    }
  }

  fn copy_sync(src: &Path, dst: &Path, s_root: Option<&Path>, d_root: Option<&Path>, su: &Url, du: &Url) -> FsResult<u64> {
    let pair = open_pair((src, s_root, su), (dst, d_root, du), Op::Mut, false)?;
    let (is_file, is_dir) = match &pair {
      Some((sc, _)) => {
        let m = sc.dir.metadata(&sc.rel).map_err(|e| map_conf_err(e, su, Op::Read))?;
        (m.is_file(), m.is_dir())
      }
      None => {
        let m = std::fs::metadata(src).map_err(|e| io_err(e, su, Op::Read))?;
        (m.is_file(), m.is_dir())
      }
    };
    check_preopen_type(is_file, is_dir, su, None)?;
    match pair {
      Some((sc, dc)) => sc.dir.copy(&sc.rel, &dc.dir, &dc.rel).map_err(|e| map_conf_err(e, su, Op::Mut)),
      None => std::fs::copy(src, dst).map_err(|e| io_err(e, su, Op::Mut)),
    }
  }

  fn validate_symlink_target_confined(root: &Path, link_rel: &Path, target: &str, url: &Url) -> FsResult<()> {
    let deny = || fserr(FsErrorCode::InterceptDenied, url, "symlink escapes confinement");
    let t = Path::new(target);
    let (mut depth, comps_path): (usize, PathBuf) = if t.is_absolute() {
      let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
      (0, t.strip_prefix(&canon_root).or_else(|_| t.strip_prefix(root)).map_err(|_| deny())?.to_path_buf())
    } else {
      (link_rel.parent().map_or(0, |p| p.components().filter(|c| matches!(c, Component::Normal(_))).count()), t.to_path_buf())
    };
    for c in comps_path.components() {
      match c {
        Component::Normal(_) => depth += 1,
        Component::CurDir => {}
        Component::ParentDir => depth = depth.checked_sub(1).ok_or_else(deny)?,
        _ => return Err(deny()),
      }
    }
    Ok(())
  }

  fn symlink_sync(target: &str, link: &Path, root: Option<&Path>, url: &Url) -> FsResult<()> {
    match Target::open(link, root, url, Op::Mut, false, false)? {
      Target::Confined(c) => {
        validate_symlink_target_confined(root.unwrap(), &c.rel, target, url)?;
        #[cfg(not(windows))]
        let res = c.dir.symlink_contents(target, &c.rel);
        #[cfg(windows)]
        let res = if c.dir.metadata(target).is_ok_and(|m| m.is_dir()) { c.dir.symlink_dir(target, &c.rel) } else { c.dir.symlink_file(target, &c.rel) };
        res.map_err(|e| map_conf_err(e, url, Op::Mut))
      }
      Target::Ambient(p) => {
        #[cfg(unix)]
        let res = std::os::unix::fs::symlink(target, p);
        #[cfg(windows)]
        let res = if std::fs::metadata(link_target(p, target)).is_ok_and(|m| m.is_dir()) { std::os::windows::fs::symlink_dir(target, p) } else { std::os::windows::fs::symlink_file(target, p) };
        #[cfg(not(any(unix, windows)))]
        let res: io::Result<()> = Err(io::Error::new(ErrorKind::Unsupported, "symlink unsupported"));
        res.map_err(|e| io_err(e, url, Op::Mut))
      }
    }
  }

  fn read_link_sync(path: &Path, root: Option<&Path>, url: &Url) -> FsResult<String> {
    match Target::open(path, root, url, Op::Read, false, false)? {
      Target::Confined(c) => {
        let target = c.dir.read_link_contents(&c.rel).map_err(|e| map_conf_err(e, url, Op::Read))?;
        let s = decode_os(target.as_os_str(), url)?;
        validate_symlink_target_confined(root.unwrap(), &c.rel, &s, url)?;
        Ok(s)
      }
      Target::Ambient(p) => {
        let target = std::fs::read_link(p).map_err(|e| io_err(e, url, Op::Read))?;
        decode_os(target.as_os_str(), url)
      }
    }
  }

  fn collect_dir<E>(iter: impl Iterator<Item = io::Result<E>>, map: impl Fn(io::Error) -> FsError, url: &Url, extract: impl Fn(E) -> io::Result<(OsString, EntryType)>) -> Vec<FsResult<DirEntry>> {
    let mut out = Vec::new();
    for ent in iter {
      let item = ent.and_then(&extract).map_err(&map).and_then(|(n, entry_type)| Ok(DirEntry { name: decode_os(&n, url)?, entry_type }));
      let is_err = item.is_err();
      out.push(item);
      if is_err {
        break;
      }
    }
    out
  }

  fn readdir_sync(path: &Path, root: Option<&Path>, url: &Url) -> FsResult<Vec<FsResult<DirEntry>>> {
    let target = Target::open(path, root, url, Op::Other, false, false)?;
    let me = |e| target.map_err(e, url, Op::Other);
    Ok(match &target {
      Target::Confined(c) => {
        let rd = if c.is_root { c.dir.entries() } else { c.dir.read_dir(&c.rel) }.map_err(me)?;
        collect_dir(rd, me, url, |e| {
          let ft = e.file_type()?;
          Ok((e.file_name(), classify_entry_type(ft.is_file(), ft.is_dir(), ft.is_symlink())))
        })
      }
      Target::Ambient(p) => collect_dir(std::fs::read_dir(p).map_err(me)?, me, url, |e| {
        let ft = e.file_type()?;
        Ok((e.file_name(), classify_entry_type(ft.is_file(), ft.is_dir(), ft.is_symlink())))
      }),
    })
  }

  fn push_target_front(queue: &mut VecDeque<OsString>, target: &Path, url: &Url) -> FsResult<()> {
    let mut comps = Vec::new();
    for c in target.components() {
      match c {
        Component::Normal(s) => comps.push(s.to_os_string()),
        Component::ParentDir => comps.push(OsString::from("..")),
        Component::CurDir => {}
        Component::RootDir | Component::Prefix(_) => return Err(fserr(FsErrorCode::InterceptDenied, url, "escapes confinement")),
      }
    }
    comps.into_iter().rev().for_each(|c| queue.push_front(c));
    Ok(())
  }

  enum VerifiedRoot {
    Dir { root: PathBuf, canon_root: PathBuf, dir: CapDir },
    File { root: PathBuf, parent_dir: CapDir, file_name: OsString, canon_path: PathBuf },
    Failed { root: PathBuf, code: FsErrorCode, message: String },
  }

  impl VerifiedRoot {
    fn open(root: &Path, url: &Url) -> Self {
      let fail = |e: FsError| Self::Failed { root: root.to_path_buf(), code: e.code, message: e.message };
      match open_root_strict(root, url, Op::Other) {
        Ok(dir) => {
          let canon_root = match std::fs::canonicalize(root) {
            Ok(c) => c,
            Err(e) => return fail(map_conf_err(e, url, Op::Other)),
          };
          #[cfg(unix)]
          {
            let dmeta = match dir.dir_metadata() {
              Ok(m) => m,
              Err(e) => return fail(map_conf_err(e, url, Op::Other)),
            };
            let cmeta = match std::fs::symlink_metadata(&canon_root) {
              Ok(m) => m,
              Err(e) => return fail(map_conf_err(e, url, Op::Other)),
            };
            if dmeta.dev() != cmeta.dev() || dmeta.ino() != cmeta.ino() {
              return Self::Failed { root: root.to_path_buf(), code: FsErrorCode::InterceptDenied, message: "confinement root changed".into() };
            }
          }
          Self::Dir { root: root.to_path_buf(), canon_root, dir }
        }
        Err(e) if e.code == FsErrorCode::NotADirectory && root.parent().is_some() && root.file_name().is_some() => {
          let par_entry = match open_parent_entry(root, url, Op::Other) {
            Ok(c) => c,
            Err(err) => return fail(err),
          };
          let mut canon_path = match std::fs::canonicalize(root.parent().unwrap()) {
            Ok(c) => c,
            Err(err) => return fail(map_conf_err(err, url, Op::Other)),
          };
          let file_name = root.file_name().unwrap().to_os_string();
          canon_path.push(&file_name);
          Self::File { root: root.to_path_buf(), parent_dir: par_entry.dir, file_name, canon_path }
        }
        Err(e) => fail(e),
      }
    }
    fn root_path(&self) -> &Path {
      match self {
        Self::Dir { root, .. } | Self::File { root, .. } | Self::Failed { root, .. } => root,
      }
    }
  }

  fn resolve_rel_in_dir(root_dir: &CapDir, root: &Path, canon_root: &Path, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool)> {
    let mut queue: VecDeque<OsString> = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s.to_os_string()) } else { None }).collect();
    let (mut cur_rel, mut dir_flag, mut links) = (PathBuf::new(), trailing, 0usize);

    while let Some(seg) = queue.pop_front() {
      if seg == OsStr::new("..") {
        if !cur_rel.pop() {
          return Err(fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"));
        }
        continue;
      }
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
            let stripped = target.strip_prefix(canon_root).or_else(|_| target.strip_prefix(root)).map_err(|_| fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"))?;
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
            return Ok((cur_rel, false));
          }
          if !m.is_dir() {
            return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
          }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
          if !deep_missing && !queue.is_empty() {
            return Err(map_conf_err(e, url, Op::Other));
          }
          for rem in queue {
            if rem == OsStr::new("..") {
              if !cur_rel.pop() {
                return Err(fserr(FsErrorCode::InterceptDenied, url, "escapes confinement"));
              }
            } else {
              cur_rel.push(decode_os(&rem, url)?);
            }
          }
          return Ok((cur_rel, dir_flag));
        }
        Err(e) => return Err(map_conf_err(e, url, Op::Other)),
      }
    }
    Ok((cur_rel, false))
  }

  pub(super) fn resolve_realpath_confined(root: &Path, path: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<Url> {
    let entry = to_entry(path);
    let rel = clean_rel(root, &entry, url)?;
    let root_dir = match open_root_strict(root, url, Op::Other) {
      Ok(d) => d,
      Err(e) if e.code == FsErrorCode::InterceptDenied => return Err(e),
      Err(e) if e.code == FsErrorCode::NotADirectory => {
        if rel.as_os_str().is_empty() && !trailing && root.parent().is_some() && root.file_name().is_some() {
          let _ = open_parent_entry(root, url, Op::Other)?;
          let mut c = std::fs::canonicalize(root.parent().unwrap()).map_err(|err| map_conf_err(err, url, Op::Other))?;
          c.push(decode_os(root.file_name().unwrap(), url)?);
          return path_to_url(&c, false, url);
        }
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      Err(e) if e.code == FsErrorCode::NotFound => {
        let (cur, root_missing) = walk_missing_ancestors(root, url)?;
        if root_missing.is_empty() {
          return Err(e);
        }
        if !deep_missing && root_missing.len() + rel.components().count() > 1 {
          return Err(fserr(FsErrorCode::NotFound, url, "not found"));
        }
        if !std::fs::metadata(cur).map_err(|err| map_conf_err(err, url, Op::Other))?.is_dir() {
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

    let (cur_rel, trailing_url) = resolve_rel_in_dir(&root_dir, root, &canon_root, &rel, trailing, url, deep_missing)?;
    path_to_url(&canon_root.join(&cur_rel), trailing_url, url)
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
    fn resolve_watch_url_with_policy(&self, url: &Url, policy: Option<&crate::FsPolicy>) -> Option<FsResult<Url>> {
      let (p, t) = match to_path(url) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
      };
      let root = policy.and_then(|pol| pol.confinement_root(url, crate::FsPermissionSet::WATCH)).and_then(|u| u.to_file_path().ok()).or_else(|| current_local_confinement().primary);
      Some(resolve_realpath_sync(&p, t, root.as_deref(), url, true))
    }
    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      self.resolve_watch_url_with_policy(url, None)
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
          if let Some(dev_ino) = created {
            let u = url.clone();
            let _ = spawn_fs(&url, move || {
              unlink_if_inode(&p, cleanup_root.as_deref(), dev_ino, &u);
              Ok(())
            })
            .await;
          }
          return Err(err);
        }
        Ok(WriteResult::default())
      })
    }
    fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
      run_entry(url, false, move |e, t, r, u| set_perms_sync(&e, r.as_deref(), mode, t, &u))
    }
    fn copy(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<u64>> {
      Box::pin(async move {
        let ((fp, ft), (tp, tt), conf) = (to_path(&src)?, to_path(&dest)?, current_local_confinement());
        assert_file(ft, &src)?;
        assert_file(tt, &dest)?;
        let (su, du) = (src.clone(), dest.clone());
        spawn_fs(&src, move || copy_sync(&fp, &tp, conf.primary.as_deref(), conf.secondary.as_deref(), &su, &du)).await
      })
    }
    fn symlink(&self, target: String, link: Url) -> BoxFuture<'_, FsResult<()>> {
      run_entry(link, true, move |e, _, r, u| symlink_sync(&target, &e, r.as_deref(), &u))
    }
    fn read_link(&self, url: Url) -> BoxFuture<'_, FsResult<String>> {
      run_entry(url, true, move |e, _, r, u| read_link_sync(&e, r.as_deref(), &u))
    }
    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(async move {
        let ((fp, ft), (tp, tt), conf) = (to_path(&src)?, to_path(&dest)?, current_local_confinement());
        let (s, d, su, du) = (to_entry(&fp), to_entry(&tp), src.clone(), dest.clone());
        spawn_fs(&src, move || rename_sync(&s, &d, conf.primary.as_deref(), conf.secondary.as_deref(), ft || tt, &su, &du)).await
      })
    }
    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
      run_entry(url, false, move |e, t, r, u| remove_sync(&e, r.as_deref(), recursive, t, &u))
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
      run_entry(url, false, move |e, t, r, u| stat_sync(&e, r.as_deref(), follow, t, &u))
    }
    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      Box::pin(async move { Ok(Box::pin(stream::iter(run_entry(url, false, move |e, _, r, u| readdir_sync(&e, r.as_deref(), &u)).await?)) as DirEntryStream) })
    }
    fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
      run_entry(url, false, move |e, _, r, u| mkdir_sync(&e, r.as_deref(), recursive, &u))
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
        let first_for_open = first.clone();
        match spawn_fs(&first, move || {
          let verified = root.as_deref().map(|rp| VerifiedRoot::open(rp, &first_for_open));
          Ok(urls.iter().map(|u| resolve_and_stat_with_root(u, verified.as_ref(), follow)).collect())
        })
        .await
        {
          Ok(out) => out,
          Err(e) => vec![Err(e); len],
        }
      })
    }
  }

  fn run_entry<T: Send + 'static>(url: Url, file_only: bool, f: impl FnOnce(PathBuf, bool, Option<PathBuf>, Url) -> FsResult<T> + Send + 'static) -> BoxFuture<'static, FsResult<T>> {
    Box::pin(async move {
      let ((p, t), root, u) = (to_path(&url)?, current_local_confinement().primary, url.clone());
      if file_only {
        assert_file(t, &url)?;
      }
      let e = to_entry(&p);
      spawn_fs(&url, move || f(e, t, root, u)).await
    })
  }

  fn resolve_and_stat_with_root(url: &Url, vr: Option<&VerifiedRoot>, follow: bool) -> FsResult<ResolveAndStatResult> {
    let (p, t) = to_path(url)?;
    let (fl, e) = (follow || t, to_entry(&p));
    let Some(vr) = vr else {
      let canonical = if !fl && let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
        let (mut c, _) = to_path(&resolve_realpath_sync(par, false, None, url, true)?)?;
        c.push(decode_os(leaf, url)?);
        path_to_url(&c, false, url)?
      } else {
        resolve_realpath_sync(&p, fl && t, None, url, false)?
      };
      let (cp, _) = to_path(&canonical)?;
      return Ok(ResolveAndStatResult { stats: stat_sync(&to_entry(&cp), None, fl, t, &canonical)?, url: canonical });
    };
    let rel = clean_rel(vr.root_path(), &e, url)?;
    match vr {
      VerifiedRoot::Failed { code, message, .. } => Err(fserr(*code, url, message.clone())),
      VerifiedRoot::File { parent_dir, file_name, canon_path, .. } => {
        if !rel.as_os_str().is_empty() || t {
          return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
        }
        let canonical = path_to_url(canon_path, false, url)?;
        let m = (if fl { parent_dir.metadata(file_name) } else { parent_dir.symlink_metadata(file_name) }).map_err(|err| map_conf_err(err, &canonical, Op::Other))?;
        Ok(ResolveAndStatResult { stats: cap_to_stats(&m), url: canonical })
      }
      VerifiedRoot::Dir { root, canon_root, dir } => {
        let (target_rel, canonical) = if !fl && !rel.as_os_str().is_empty() {
          let par_rel = rel.parent().unwrap_or_else(|| Path::new(""));
          let leaf = rel.file_name().ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?;
          let (mut resolved_par, _) = resolve_rel_in_dir(dir, root, canon_root, par_rel, false, url, true)?;
          resolved_par.push(decode_os(leaf, url)?);
          let canonical = path_to_url(&canon_root.join(&resolved_par), false, url)?;
          (resolved_par, canonical)
        } else {
          let (resolved_rel, trailing_url) = resolve_rel_in_dir(dir, root, canon_root, &rel, fl && t, url, false)?;
          let canonical = path_to_url(&canon_root.join(&resolved_rel), trailing_url, url)?;
          (resolved_rel, canonical)
        };
        let m = if target_rel.as_os_str().is_empty() {
          dir.dir_metadata()
        } else if fl {
          dir.metadata(&target_rel)
        } else {
          dir.symlink_metadata(&target_rel)
        }
        .map_err(|err| map_conf_err(err, &canonical, Op::Other))?;
        let stats = cap_to_stats(&m);
        if t && stats.entry_type != EntryType::Directory {
          return Err(fserr(FsErrorCode::NotADirectory, &canonical, "expected dir"));
        }
        Ok(ResolveAndStatResult { stats, url: canonical })
      }
    }
  }

  fn resolve_and_stat_one_sync(url: &Url, root: Option<&Path>, follow: bool) -> FsResult<ResolveAndStatResult> {
    let verified = root.map(|rp| VerifiedRoot::open(rp, url));
    resolve_and_stat_with_root(url, verified.as_ref(), follow)
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod watcher {
  use super::imp::{Op, classify_io, clean_rel, io_err, open_root_strict, resolve_realpath_confined, stat_sync};
  use crate::{CompiledWatchFilter, EntryType, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file};
  use cordis_core::lock::lock;
  use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    event::{ModifyKind, RemoveKind, RenameMode},
  };
  use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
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
    by_target: BTreeMap<PathBuf, HashSet<PathBuf>>,
    by_link: BTreeMap<PathBuf, PathBuf>,
    watched_targets: BTreeSet<PathBuf>,
  }

  impl SymlinkAliases {
    fn is_empty(&self) -> bool {
      self.by_target.is_empty()
    }
    fn contains_link(&self, link: &Path) -> bool {
      self.by_link.contains_key(link)
    }
    fn is_covered_by_watch(&self, target: &Path) -> bool {
      target.ancestors().any(|a| self.watched_targets.contains(a))
    }
    fn watch_if_needed(&mut self, root: &Path, target: &Path, nw: Option<&mut RecommendedWatcher>) -> bool {
      if target.starts_with(root) || self.is_covered_by_watch(target) {
        return true;
      }
      if let Some(nw) = nw
        && nw.watch(target, RecursiveMode::Recursive).is_ok()
      {
        self.watched_targets.insert(target.to_path_buf());
        return true;
      }
      false
    }
    fn register(&mut self, root: &Path, link: PathBuf, target: PathBuf, mut nw: Option<&mut RecommendedWatcher>) {
      if !link.starts_with(root) {
        return;
      }
      if self.by_link.get(&link).is_some_and(|old| old == &target) {
        self.watch_if_needed(root, &target, nw);
        return;
      }
      if self.by_link.contains_key(&link) {
        self.remove_link(root, &link, nw.as_deref_mut());
      }
      if link.starts_with(&target) || !self.watch_if_needed(root, &target, nw) {
        return;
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
      if old_target.ancestors().any(|a| self.by_target.contains_key(a)) {
        return;
      }
      let Some(nw) = nw else {
        return;
      };
      let _ = nw.unwatch(&old_target);
      evict_dir_subtree(&mut self.watched_targets, &old_target);
      let mut descendants: Vec<PathBuf> = self
        .by_target
        .range::<Path, _>((Bound::Included(old_target.as_path()), Bound::Unbounded))
        .take_while(|(rem, _)| rem.starts_with(&old_target))
        .filter(|(rem, _)| !rem.starts_with(root))
        .map(|(rem, _)| rem.clone())
        .collect();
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
      let mut stale: Vec<PathBuf> = self.watched_targets.range::<Path, _>((Bound::Included(p), Bound::Unbounded)).take_while(|w| w.starts_with(p)).cloned().collect();
      if let Some(c) = cp
        && c != p
      {
        stale.extend(self.watched_targets.range::<Path, _>((Bound::Included(c), Bound::Unbounded)).take_while(|w| w.starts_with(c)).cloned());
      }
      if stale.is_empty() {
        return;
      }
      for w in stale {
        if self.watched_targets.remove(&w)
          && let Some(nw) = nw.as_deref_mut()
        {
          let _ = nw.unwatch(&w);
        }
      }
    }
    fn scan_root(&mut self, root: &Path, pol: Option<&FsPolicy>, conf_root: Option<&Path>, mut nw: Option<&mut RecommendedWatcher>, known_dirs: &mut BTreeSet<PathBuf>) {
      for (path, canon) in scan_subdirs(root, root, pol, conf_root, known_dirs) {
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
  fn evict_dir_subtree(known_dirs: &mut BTreeSet<PathBuf>, dir: &Path) {
    let to_remove: Vec<PathBuf> = known_dirs.range::<Path, _>((Bound::Included(dir), Bound::Unbounded)).take_while(|d| d.starts_with(dir)).cloned().collect();
    for d in to_remove {
      known_dirs.remove(&d);
    }
  }
  fn scan_subdirs(root: &Path, start: &Path, pol: Option<&FsPolicy>, conf_root: Option<&Path>, known_dirs: &mut BTreeSet<PathBuf>) -> Vec<(PathBuf, PathBuf)> {
    let mut links = Vec::new();
    let cap = if let Some(rp) = conf_root {
      let Ok(rp_url) = Url::from_directory_path(rp) else {
        return links;
      };
      let Ok(cap_root) = open_root_strict(rp, &rp_url, Op::Other) else {
        return links;
      };
      let canon_rp = std::fs::canonicalize(rp).unwrap_or_else(|_| rp.to_path_buf());
      let Ok(start_rel) = clean_rel(&canon_rp, start, &rp_url).or_else(|_| clean_rel(rp, start, &rp_url)) else {
        return links;
      };
      Some((rp, cap_root, start_rel))
    } else {
      None
    };
    let mut stack = vec![(start.to_path_buf(), cap.as_ref().map(|(_, _, r)| r.clone()).unwrap_or_default())];
    while let Some((dir, rel)) = stack.pop() {
      let items: Vec<(std::ffi::OsString, bool, bool)> = if let Some((_, ref cap_root, _)) = cap {
        let Ok(rd) = (if rel.as_os_str().is_empty() { cap_root.entries() } else { cap_root.read_dir(&rel) }) else {
          continue;
        };
        rd.flatten().filter_map(|e| e.file_type().ok().map(|ft| (e.file_name(), ft.is_dir(), ft.is_symlink()))).collect()
      } else {
        let Ok(rd) = std::fs::read_dir(&dir) else {
          continue;
        };
        rd.flatten().filter_map(|e| e.file_type().ok().map(|ft| (e.file_name(), ft.is_dir(), ft.is_symlink()))).collect()
      };
      for (name, is_dir, is_symlink) in items {
        let path = dir.join(&name);
        if is_dir {
          if permits_dir(pol, &path) {
            known_dirs.insert(path.clone());
            stack.push((path, if cap.is_some() { rel.join(&name) } else { PathBuf::new() }));
          }
        } else if is_symlink && path.starts_with(root) {
          let canon = if let Some((rp, _, _)) = cap {
            Url::from_file_path(&path)
              .ok()
              .and_then(|u| resolve_realpath_confined(rp, &path, false, &u, false).ok())
              .and_then(|cu| cu.to_file_path().ok().filter(|c| permits_dir(pol, c) && stat_sync(c, Some(rp), true, false, &cu).is_ok_and(|s| s.entry_type == EntryType::Directory)))
          } else {
            std::fs::canonicalize(&path).ok().filter(|c| permits_dir(pol, c) && std::fs::metadata(c).is_ok_and(|m| m.is_dir()))
          };
          if let Some(canon) = canon {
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
    let conf_root = watcher.policy().and_then(|p| p.confinement_root(watcher.url(), FsPermissionSet::WATCH)).and_then(|u| u.to_file_path().ok());
    let resolved = if let Some(ref rp) = conf_root {
      resolve_realpath_confined(rp, &filename, false, watcher.url(), false)?.to_file_path().map_err(|()| FsError::invalid_path(Some(watcher.url().clone()), "invalid path"))?
    } else {
      filename
    };
    let st = stat_sync(&resolved, conf_root.as_deref(), true, false, watcher.url())?;
    let is_file = st.entry_type == EntryType::File;
    if !is_file && st.entry_type != EntryType::Directory {
      return Err(FsError::not_supported(Some(watcher.url().clone()), "cannot watch non-regular path"));
    }
    let (root, target_file) = if is_file {
      let par = resolved.parent().ok_or_else(|| FsError::invalid_path(Some(watcher.url().clone()), "no parent"))?;
      let root = if conf_root.is_some() { par.to_path_buf() } else { std::fs::canonicalize(par).map_err(map_io)? };
      (root, resolved.file_name().map(OsStr::to_os_string))
    } else {
      let root = if conf_root.is_some() { resolved } else { std::fs::canonicalize(&resolved).map_err(map_io)? };
      (root, None)
    };
    let filter = watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?;
    let debounce = Duration::from_millis(watcher.options().debounce_ms.unwrap_or(50));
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
    let mut known_dirs = BTreeSet::new();
    if !is_file {
      aliases.scan_root(&root, watcher.policy().map(Arc::as_ref), conf_root.as_deref(), Some(&mut nw), &mut known_dirs);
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
              evict_dir_subtree(&mut known_dirs, &p);
            }
            let classified = classify_event_kind(&ev.kind, m.is_some(), is_dir, was_dir);
            let is_removed_dir = classified == Some(WatchEventKind::RemoveDir);
            let is_remove_prefix = is_removed_dir || matches!(ev.kind, EventKind::Remove(RemoveKind::Folder | RemoveKind::Any) | EventKind::Modify(ModifyKind::Name(RenameMode::From)));
            let cp = if let Some(ref rp) = conf_root {
              Url::from_file_path(&p).ok().and_then(|u| resolve_realpath_confined(rp, &p, false, &u, true).ok()).and_then(|u| u.to_file_path().ok())
            } else {
              (pol.is_some() || (!is_file && (is_symlink || !aliases.is_empty()))).then(|| canonicalize_event_path(&p))
            };
            let denied =
              (conf_root.is_some() && cp.is_none()) || pol.is_some_and(|pol| !path_url(cp.as_deref().unwrap_or(&p), is_dir || is_removed_dir).is_ok_and(|u| pol.permits(&u, FsPermissionSet::WATCH)));
            if denied {
              if !is_file && aliases.contains_link(&p) {
                aliases.remove_link(&root, &p, lock(&nw_w).as_mut());
              }
              continue;
            }
            if !is_file && !is_remove_or_rename_from && is_real_dir {
              known_dirs.insert(p.clone());
              if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(RenameMode::To | RenameMode::Any | RenameMode::Both))) {
                let links = scan_subdirs(&root, &p, pol, conf_root.as_deref(), &mut known_dirs);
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
