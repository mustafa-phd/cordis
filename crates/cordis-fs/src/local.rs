//! Pure-Rust local filesystem provider and symlink-safe confinement layer for Cordis.

#[cfg(all(target_arch = "wasm32", feature = "local"))]
#[derive(Debug, Default, Clone)]
pub struct LocalFs;
#[cfg(all(target_arch = "wasm32", feature = "local"))]
impl LocalFs {
  pub fn new() -> Self {
    Self
  }
}
#[cfg(all(target_arch = "wasm32", feature = "local"))]
impl crate::FsProvider for LocalFs {
  fn capabilities(&self) -> crate::Capabilities {
    Default::default()
  }
  fn supported_ops(&self) -> crate::SupportedOps {
    Default::default()
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod safe_open {
  //! `cap-std`-backed atomic symlink-safe file and directory open helpers.
  #[cfg(any(unix, windows))]
  use cap_std::fs::OpenOptionsExt as _;
  use cap_std::{
    ambient_authority,
    fs::{Dir as CapDir, OpenOptions as CapOpenOptions},
  };
  use std::{
    ffi::OsStr,
    fs::File,
    io,
    path::{Component, Path, PathBuf},
  };

  #[cfg(windows)]
  const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
  #[cfg(windows)]
  const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

  #[derive(Debug, Clone, Copy, Default)]
  pub struct SafeOpenOptions {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
    pub mode: Option<u32>,
  }
  impl SafeOpenOptions {
    pub const fn read_only() -> Self {
      Self { read: true, write: false, append: false, create: false, create_new: false, truncate: false, mode: None }
    }
    pub const fn append_create() -> Self {
      Self { read: false, write: false, append: true, create: true, create_new: false, truncate: false, mode: None }
    }
    pub const fn write_create_new() -> Self {
      Self { read: false, write: true, append: false, create: false, create_new: true, truncate: false, mode: None }
    }
    pub const fn with_mode(mut self, mode: u32) -> Self {
      self.mode = Some(mode);
      self
    }
    pub(super) fn to_cap_options(self, nofollow: bool) -> CapOpenOptions {
      let mut o = CapOpenOptions::new();
      o.read(self.read).write(self.write).append(self.append).create(!self.create_new && self.create).create_new(self.create_new).truncate(self.truncate);
      #[cfg(unix)]
      {
        o.custom_flags(if nofollow { libc::O_NOFOLLOW | libc::O_NONBLOCK } else { libc::O_NONBLOCK });
        if let Some(m) = self.mode {
          o.mode(m & 0o7777);
        }
      }
      #[cfg(windows)]
      if nofollow {
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
      }
      #[cfg(not(any(unix, windows)))]
      let _ = nofollow;
      o
    }
  }

  fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
  }
  fn split_comps(path: &Path) -> io::Result<(PathBuf, Vec<&OsStr>)> {
    let (mut base, mut comps) = (PathBuf::new(), Vec::new());
    for c in path.components() {
      match c {
        Component::Prefix(p) => base.push(p.as_os_str()),
        Component::RootDir => base.push(c.as_os_str()),
        Component::CurDir => {}
        Component::Normal(s) => comps.push(s),
        Component::ParentDir => return Err(invalid(format!("parent traversal ('..') disallowed: {}", path.display()))),
      }
    }
    if base.as_os_str().is_empty() {
      base.push(".");
    }
    Ok((base, comps))
  }
  fn open_dir_step(dir: &CapDir, name: &OsStr) -> io::Result<CapDir> {
    #[cfg(unix)]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
      match dir.open_with(name, &opts) {
        Ok(f) => Ok(CapDir::from_std_file(f.into_std())),
        Err(e) if e.kind() == io::ErrorKind::NotADirectory && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) => Err(io::Error::from_raw_os_error(libc::ELOOP)),
        Err(e) => Err(e),
      }
    }
    #[cfg(windows)]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
      let f = dir.open_with(name, &opts)?;
      let m = f.metadata()?;
      if m.file_type().is_symlink() {
        return Err(invalid(format!("symlink directory rejected: {}", Path::new(name).display())));
      }
      if !m.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("not a directory: {}", Path::new(name).display())));
      }
      Ok(CapDir::from_std_file(f.into_std()))
    }
    #[cfg(not(any(unix, windows)))]
    {
      let _ = (dir, name);
      Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported"))
    }
  }
  fn walk_dirs(mut cur: CapDir, comps: &[&OsStr], create: Option<Option<u32>>) -> io::Result<CapDir> {
    for &comp in comps {
      cur = match open_dir_step(&cur, comp) {
        Ok(next) => next,
        Err(e)
          if e.kind() == io::ErrorKind::NotFound
            && let Some(mode) = create =>
        {
          #[cfg(unix)]
          let res = {
            use cap_std::fs::DirBuilderExt as _;
            let mut b = cap_std::fs::DirBuilder::new();
            if let Some(m) = mode {
              b.mode(m & 0o7777);
            }
            cur.create_dir_with(comp, &b)
          };
          #[cfg(not(unix))]
          let res = {
            let _ = mode;
            cur.create_dir(comp)
          };
          if let Err(ce) = res
            && ce.kind() != io::ErrorKind::AlreadyExists
          {
            return Err(ce);
          }
          open_dir_step(&cur, comp)?
        }
        Err(e) => return Err(e),
      };
    }
    Ok(cur)
  }
  fn open_leaf_in_dir(dir: &CapDir, name: &OsStr, opts: SafeOpenOptions) -> io::Result<File> {
    if !cfg!(any(unix, windows)) {
      return Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported"));
    }
    let file = dir.open_with(name, &opts.to_cap_options(true))?.into_std();
    let m = file.metadata()?;
    if m.file_type().is_symlink() || !m.is_file() {
      return Err(invalid(format!("path {} is not a regular file", Path::new(name).display())));
    }
    Ok(file)
  }
  pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
    let (base, comps) = split_comps(path)?;
    walk_dirs(CapDir::open_ambient_dir(&base, ambient_authority())?, &comps, None)
  }
  pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
    let (base, comps) = split_comps(path)?;
    walk_dirs(CapDir::open_ambient_dir(&base, ambient_authority())?, &comps, Some(mode))
  }
  pub fn open_file_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
    let (base, comps) = split_comps(path)?;
    let (&leaf, parents) = comps.split_last().ok_or_else(|| invalid(format!("path {} has no file name", path.display())))?;
    open_leaf_in_dir(&walk_dirs(CapDir::open_ambient_dir(&base, ambient_authority())?, parents, None)?, leaf, opts)
  }
  pub fn open_file_nofollow_in(base_dir: &Path, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
    if rel_path.is_absolute() {
      return Err(invalid(format!("relative path required, got {}", rel_path.display())));
    }
    let (_, comps) = split_comps(rel_path)?;
    let (&leaf, parents) = comps.split_last().ok_or_else(|| invalid(format!("path {} has no file name", rel_path.display())))?;
    open_leaf_in_dir(&walk_dirs(open_dir_nofollow(base_dir)?, parents, None)?, leaf, opts)
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
mod imp {
  use super::{
    safe_open::{SafeOpenOptions, open_dir_nofollow},
    watcher::watch_path,
  };
  use crate::{
    BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsProvider, FsResult, OpContext, RangeCapability, ReadOptions,
    ReadResult, RealpathResult, ResolveAndStatResult, Stats, SupportedOps, TransferOptions, WatchDisposer, Watcher, WriteResult, error::fserr, path::ensure_trailing_slash,
  };
  #[cfg(unix)]
  use cap_std::fs::MetadataExt as CapMetadataExt;
  use cap_std::{
    ambient_authority,
    fs::{Dir as CapDir, Metadata as CapMetadata, OpenOptions as CapOpenOptions, Permissions as CapPermissions},
  };
  use cordis_core::lock::{read, write};
  use futures_util::{StreamExt, stream};
  #[cfg(unix)]
  use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
  use std::{
    collections::{HashMap, VecDeque, hash_map::RandomState},
    ffi::{OsStr, OsString},
    fs::Metadata,
    hash::{BuildHasher, Hasher},
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    ops::Deref,
    path::{Component, Path, PathBuf},
    sync::{
      Arc, RwLock,
      atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
  };
  use url::Url;

  const CHUNK: usize = 256 * 1024;
  const READ_BATCH_CHUNKS: usize = 4;
  const MAX_LINKS: usize = 40;
  const ROOT_CACHE_MAX: usize = 256;
  const ATOMIC_TEMP_ATTEMPTS: usize = 16;
  const ATOMIC_RENAME_RETRIES: usize = 10;
  static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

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
    match err.raw_os_error() {
      Some(5) if matches!(op, Op::Mut | Op::DirMut) => return C::Busy,
      Some(32 | 33) => return C::Busy,
      Some(17) => return C::CrossesDevices,
      Some(145) => return C::DirectoryNotEmpty,
      Some(1921 | 206) => return C::InvalidPath,
      _ => {}
    }
    if is_eloop(err) {
      return C::InvalidPath;
    }
    match err.kind() {
      K::NotFound => C::NotFound,
      K::AlreadyExists => {
        if op == Op::DirMut {
          C::DirectoryNotEmpty
        } else {
          C::AlreadyExists
        }
      }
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
    fserr(classify_io(&err, op), url, err.to_string()).with_cause(err)
  }
  fn is_escape_err(e: &io::Error) -> bool {
    e.kind() == ErrorKind::CrossesDevices || is_eloop(e) || (e.kind() == ErrorKind::PermissionDenied && e.raw_os_error().is_none()) || (cfg!(windows) && e.kind() == ErrorKind::InvalidInput)
  }
  fn map_conf_err(e: io::Error, u: &Url, op: Op) -> FsError {
    if is_escape_err(&e) { fserr(FsErrorCode::InterceptDenied, u, "confinement blocked").with_cause(e) } else { io_err(e, u, op) }
  }
  fn map_open_err(e: io::Error, u: &Url, op: Op, im: Option<&str>, conf: bool) -> FsError {
    if conf && is_escape_err(&e) {
      return fserr(FsErrorCode::InterceptDenied, u, "confinement blocked").with_cause(e);
    }
    match (im, e.kind()) {
      (Some(exp), ErrorKind::NotFound) => mismatch(u, exp, "no entry").with_cause(e),
      (Some(exp), ErrorKind::IsADirectory) => mismatch(u, exp, "a directory").with_cause(e),
      _ => io_err(e, u, op),
    }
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
  fn assert_file(trail: bool, u: &Url) -> FsResult<()> {
    if trail { Err(fserr(FsErrorCode::IsADirectory, u, "is a directory")) } else { Ok(()) }
  }
  fn decode_os(s: &OsStr, u: &Url) -> FsResult<String> {
    s.to_str().map(str::to_owned).ok_or_else(|| fserr(FsErrorCode::InvalidPath, u, "non-UTF-8 path"))
  }
  fn path_to_url(p: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
    let mut u = (if dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }).map_err(|()| fserr(FsErrorCode::InvalidPath, orig, "invalid path"))?;
    if dir {
      ensure_trailing_slash(&mut u);
    }
    Ok(u)
  }
  fn entry_type_of(f: bool, d: bool, s: bool) -> EntryType {
    if f {
      EntryType::File
    } else if d {
      EntryType::Directory
    } else if s {
      EntryType::Symlink
    } else {
      EntryType::Other
    }
  }
  fn version_str(len: u64, modified: Option<SystemTime>, dev_ino: Option<(u64, u64)>) -> String {
    let mt = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    match dev_ino {
      Some((d, i)) => format!("{d:x}:{i:x}:{len:x}:{mt:x}"),
      None => format!("{len:x}:{mt:x}"),
    }
  }
  fn to_version(m: &Metadata) -> String {
    #[cfg(unix)]
    let di = Some((m.dev(), m.ino()));
    #[cfg(not(unix))]
    let di = None;
    version_str(m.len(), m.modified().ok(), di)
  }
  fn build_stats(et: EntryType, len: u64, modified: Option<SystemTime>, mode: u32, di: Option<(u64, u64)>) -> Stats {
    let mtime_ms = modified.map_or(0, |t| match t.duration_since(UNIX_EPOCH) {
      Ok(d) => d.as_millis() as i64,
      Err(e) => -(e.duration().as_millis() as i64),
    });
    Stats {
      entry_type: et,
      size: if et == EntryType::File { len } else { 0 },
      mtime_ms,
      mode: Some(mode),
      version: (et == EntryType::File).then(|| version_str(len, modified, di)),
      dev: di.map(|(d, _)| d),
      ino: di.map(|(_, i)| i),
    }
  }
  fn std_to_stats(m: &Metadata) -> Stats {
    let ft = m.file_type();
    #[cfg(unix)]
    let (mode, di) = (m.mode() & 0o7777, Some((m.dev(), m.ino())));
    #[cfg(not(unix))]
    let (mode, di) = (if m.permissions().readonly() { 0o444 } else { 0o666 }, None);
    build_stats(entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink()), m.len(), m.modified().ok(), mode, di)
  }
  fn cap_to_stats(m: &CapMetadata) -> Stats {
    let ft = m.file_type();
    #[cfg(unix)]
    let (mode, di) = (m.mode() & 0o7777, Some((m.dev(), m.ino())));
    #[cfg(not(unix))]
    let (mode, di) = (if m.permissions().readonly() { 0o444 } else { 0o666 }, None);
    build_stats(entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink()), m.len(), m.modified().ok().map(cap_std::time::SystemTime::into_std), mode, di)
  }
  fn mismatch(u: &Url, exp: &str, found: &str) -> FsError {
    fserr(FsErrorCode::VersionMismatch, u, format!("version mismatch: expected {exp:?}, found {found}"))
  }
  async fn spawn_fs<T: Send + 'static>(u: &Url, f: impl FnOnce() -> FsResult<T> + Send + 'static) -> FsResult<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| fserr(FsErrorCode::Unknown, u, format!("task failed: {e}")))?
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

  // Canonical confinement layer backed by `safe_open::open_dir_nofollow`.

  #[derive(Debug)]
  pub(super) struct ConfinedDir {
    pub(super) root: PathBuf,
    pub(super) canon_root: PathBuf,
    pub(super) dir: CapDir,
    #[cfg(unix)]
    dev_ino: (u64, u64),
  }
  impl ConfinedDir {
    fn open(root: &Path, url: &Url, op: Op) -> FsResult<Self> {
      let dir = open_dir_nofollow(root).map_err(|e| map_conf_err(e, url, op))?;
      let canon_root = std::fs::canonicalize(root).map_err(|e| map_conf_err(e, url, op))?;
      #[cfg(unix)]
      let dev_ino = {
        let (dm, cm) = (dir.dir_metadata().map_err(|e| map_conf_err(e, url, op))?, std::fs::symlink_metadata(&canon_root).map_err(|e| map_conf_err(e, url, op))?);
        if (dm.dev(), dm.ino()) != (cm.dev(), cm.ino()) {
          return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root changed"));
        }
        (dm.dev(), dm.ino())
      };
      Ok(Self {
        root: root.to_path_buf(),
        canon_root,
        dir,
        #[cfg(unix)]
        dev_ino,
      })
    }
    fn is_still_valid(&self) -> bool {
      for anc in self.root.ancestors().filter(|a| !a.as_os_str().is_empty()) {
        let Ok(m) = std::fs::symlink_metadata(anc) else {
          return false;
        };
        if m.file_type().is_symlink() || !m.is_dir() {
          return false;
        }
        #[cfg(unix)]
        if anc == self.root && (m.dev(), m.ino()) != self.dev_ino {
          return false;
        }
      }
      #[cfg(not(unix))]
      if std::fs::canonicalize(&self.root).ok().as_deref() != Some(self.canon_root.as_path()) {
        return false;
      }
      true
    }
  }

  #[derive(Debug, Default)]
  pub(super) struct RootCache(RwLock<HashMap<PathBuf, Arc<ConfinedDir>>>);
  impl RootCache {
    fn get_or_open(&self, root: &Path, url: &Url, op: Op) -> FsResult<Arc<ConfinedDir>> {
      if let Some(vd) = read(&self.0).get(root).cloned()
        && vd.is_still_valid()
      {
        return Ok(vd);
      }
      match ConfinedDir::open(root, url, op) {
        Ok(vd) => {
          let (arc, mut map) = (Arc::new(vd), write(&self.0));
          if map.len() >= ROOT_CACHE_MAX && !map.contains_key(root) {
            map.clear();
          }
          map.insert(root.to_path_buf(), Arc::clone(&arc));
          Ok(arc)
        }
        Err(e) => {
          write(&self.0).remove(root);
          Err(e)
        }
      }
    }
  }

  fn open_parent_nofollow(root: &Path, url: &Url, op: Op) -> FsResult<(CapDir, OsString)> {
    let (par, name) = (root.parent().ok_or_else(|| fserr(FsErrorCode::InterceptDenied, url, "no parent"))?, root.file_name().ok_or_else(|| fserr(FsErrorCode::InterceptDenied, url, "no filename"))?);
    let dir = open_dir_nofollow(par).map_err(|e| map_conf_err(e, url, op))?;
    if dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(fserr(FsErrorCode::InterceptDenied, url, "confinement root is symlink"));
    }
    Ok((dir, name.to_os_string()))
  }

  pub(super) enum ConfinedRoot {
    Dir(Arc<ConfinedDir>),
    File { root: PathBuf, dir: CapDir, name: OsString, canon_path: PathBuf },
  }
  impl ConfinedRoot {
    pub(super) fn open(root: &Path, cache: Option<&RootCache>, url: &Url, op: Op, allow_missing: bool) -> FsResult<Self> {
      let res = match cache {
        Some(c) => c.get_or_open(root, url, op),
        None => ConfinedDir::open(root, url, op).map(Arc::new),
      };
      match res {
        Ok(vd) => Ok(Self::Dir(vd)),
        Err(e) if (e.code == FsErrorCode::NotADirectory || (allow_missing && e.code == FsErrorCode::NotFound)) && root.parent().is_some() && root.file_name().is_some() => {
          let (dir, name) = open_parent_nofollow(root, url, op)?;
          let mut canon_path = std::fs::canonicalize(root.parent().unwrap()).map_err(|e| map_conf_err(e, url, op))?;
          canon_path.push(decode_os(&name, url)?);
          Ok(Self::File { root: root.to_path_buf(), dir, name, canon_path })
        }
        Err(e) => Err(e),
      }
    }
    pub(super) fn refresh_dir(&mut self, url: &Url) -> FsResult<Option<Arc<ConfinedDir>>> {
      let Self::Dir(vd) = self else {
        return Ok(None);
      };
      if !vd.is_still_valid() {
        *vd = Arc::new(ConfinedDir::open(&vd.root, url, Op::Other)?);
      }
      Ok(Some(Arc::clone(vd)))
    }
    pub(super) fn resolve_path(&mut self, p: &Path, url: &Url, deep_missing: bool) -> FsResult<Url> {
      match self {
        Self::Dir(_) => {
          let vd = self.refresh_dir(url)?.unwrap();
          let entry = to_entry(p);
          let rel = clean_rel(&vd.canon_root, &entry, url).or_else(|_| clean_rel(&vd.root, &entry, url))?;
          let (cur_rel, trail_u, _) = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, &rel, false, url, deep_missing)?;
          path_to_url(&vd.canon_root.join(&cur_rel), trail_u, url)
        }
        Self::File { root, .. } => resolve_realpath_confined(root, None, p, false, url, deep_missing),
      }
    }
  }

  enum CapHandle {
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
  impl CapHandle {
    fn canon_root(&self) -> Option<&Path> {
      if let Self::Cached(vd) = self { Some(&vd.canon_root) } else { None }
    }
  }

  enum LocalTarget<'a> {
    Confined { handle: CapHandle, rel: PathBuf, is_root: bool },
    Ambient(&'a Path),
  }
  impl<'a> LocalTarget<'a> {
    fn open(path: &'a Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Self> {
      let Some(rp) = root else {
        return Ok(Self::Ambient(path));
      };
      let rel = clean_rel(rp, path, url)?;
      if rel.as_os_str().is_empty() {
        if parent_for_root && rp.parent().is_some() && rp.file_name().is_some() {
          let (dir, name) = open_parent_nofollow(rp, url, op)?;
          return Ok(Self::Confined { handle: CapHandle::Owned(dir), rel: PathBuf::from(name), is_root: false });
        }
        return match ConfinedRoot::open(rp, cache, url, op, allow_missing_root)? {
          ConfinedRoot::Dir(vd) => Ok(Self::Confined { handle: CapHandle::Cached(vd), rel: PathBuf::from("."), is_root: true }),
          ConfinedRoot::File { dir, name, .. } => Ok(Self::Confined { handle: CapHandle::Owned(dir), rel: PathBuf::from(name), is_root: false }),
        };
      }
      Ok(Self::Confined { handle: open_root_handle(rp, cache, url, op)?, rel, is_root: false })
    }
    fn open_ambient_entry(path: &'a Path, url: &Url, op: Op) -> FsResult<Self> {
      let (par, name) =
        (path.parent().ok_or_else(|| fserr(FsErrorCode::PermissionDenied, url, "no parent"))?, path.file_name().ok_or_else(|| fserr(FsErrorCode::PermissionDenied, url, "no filename"))?);
      Ok(Self::Confined { handle: CapHandle::Owned(CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| io_err(e, url, op))?), rel: PathBuf::from(name), is_root: false })
    }
    fn is_confined(&self) -> bool {
      matches!(self, Self::Confined { .. })
    }
    fn map_err(&self, err: io::Error, url: &Url, op: Op) -> FsError {
      if self.is_confined() { map_conf_err(err, url, op) } else { io_err(err, url, op) }
    }
    fn resolve_on_escape(&mut self, follow: bool, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<bool> {
      let Self::Confined { handle: CapHandle::Cached(vd), rel, is_root } = self else {
        return Ok(false);
      };
      if *is_root {
        return Ok(false);
      }
      let resolved = if !follow {
        let leaf = rel.file_name().ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?;
        let mut rp = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, rel.parent().unwrap_or_else(|| Path::new("")), false, url, true)?.0;
        rp.push(leaf);
        rp
      } else {
        resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, rel, trailing, url, deep_missing)?.0
      };
      if resolved == *rel {
        return Ok(false);
      }
      if resolved.as_os_str().is_empty() {
        (*rel, *is_root) = (PathBuf::from("."), true);
      } else {
        *rel = resolved;
      }
      Ok(true)
    }
    fn retry_io<T>(&mut self, follow: bool, trail: bool, url: &Url, deep_missing: bool, mut f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<io::Result<T>> {
      match f(self) {
        Err(e) if self.is_confined() && is_escape_err(&e) && self.resolve_on_escape(follow, trail, url, deep_missing)? => Ok(f(self)),
        other => Ok(other),
      }
    }
    fn stat_raw(&self, follow: bool) -> io::Result<Stats> {
      match self {
        Self::Confined { handle, rel, is_root } => Ok(cap_to_stats(&if *is_root {
          handle.dir_metadata()
        } else if follow {
          handle.metadata(rel)
        } else {
          handle.symlink_metadata(rel)
        }?)),
        Self::Ambient(p) => Ok(std_to_stats(&if follow { std::fs::metadata(p) } else { std::fs::symlink_metadata(p) }?)),
      }
    }
    fn require_dir_if(&self, trail: bool, url: &Url, op: Op) -> FsResult<()> {
      if trail && self.stat_raw(true).map_err(|e| self.map_err(e, url, op))?.entry_type != EntryType::Directory {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
      Ok(())
    }
  }

  fn open_root_handle(root: &Path, cache: Option<&RootCache>, url: &Url, op: Op) -> FsResult<CapHandle> {
    match cache {
      Some(c) => c.get_or_open(root, url, op).map(CapHandle::Cached),
      None => open_dir_nofollow(root).map(CapHandle::Owned).map_err(|e| map_conf_err(e, url, op)),
    }
  }
  fn check_preopen_type(is_file: bool, is_dir: bool, url: &Url, im: Option<&str>) -> FsResult<()> {
    match (im, is_file, is_dir) {
      (Some(exp), false, _) => Err(mismatch(url, exp, if is_dir { "a directory" } else { "other type" })),
      (None, _, true) => Err(fserr(FsErrorCode::IsADirectory, url, "is a directory")),
      (None, false, false) => Err(fserr(FsErrorCode::NotSupported, url, "non-regular file")),
      _ => Ok(()),
    }
  }
  fn open_local(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, s: SafeOpenOptions, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
    let mut target = LocalTarget::open(path, root, cache, url, op, false, s.create || s.create_new).map_err(|e| match im {
      Some(exp) if e.code == FsErrorCode::NotFound => mismatch(url, exp, "no entry"),
      _ => e,
    })?;
    #[cfg(not(unix))]
    match target.retry_io(true, false, url, s.create || s.create_new, |t| t.stat_raw(true))? {
      Ok(st) => check_preopen_type(st.entry_type == EntryType::File, st.entry_type == EntryType::Directory, url, im)?,
      Err(e) if e.kind() == ErrorKind::NotFound => {
        if let Some(exp) = im {
          return Err(mismatch(url, exp, "no entry").with_cause(e));
        }
      }
      Err(e) if target.is_confined() && is_escape_err(&e) => return Err(map_conf_err(e, url, op)),
      Err(_) => {}
    }
    let is_conf = target.is_confined();
    let cap_o = s.to_cap_options(false);
    let open_res = target.retry_io(true, false, url, s.create || s.create_new, |t| match t {
      LocalTarget::Confined { handle, rel, .. } => handle.open_with(rel, &cap_o).map(cap_std::fs::File::into_std),
      LocalTarget::Ambient(p) => {
        let mut o = std::fs::OpenOptions::new();
        o.read(s.read).write(s.write).append(s.append).create_new(s.create_new).create(!s.create_new && s.create).truncate(s.truncate);
        #[cfg(unix)]
        {
          o.custom_flags(libc::O_NONBLOCK);
          if let Some(m) = s.mode {
            o.mode(m & 0o7777);
          }
        }
        o.open(p)
      }
    })?;
    let file = match open_res {
      Ok(f) => f,
      Err(e) => {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ENXIO)
          && let Ok(st) = target.stat_raw(true)
        {
          check_preopen_type(st.entry_type == EntryType::File, st.entry_type == EntryType::Directory, url, im)?;
        }
        #[cfg(unix)]
        if is_conf
          && s.create_new
          && e.kind() == ErrorKind::AlreadyExists
          && let Err(se) = target.stat_raw(true)
          && is_escape_err(&se)
          && !target.resolve_on_escape(true, false, url, true)?
        {
          return Err(map_conf_err(se, url, op));
        }
        return Err(map_open_err(e, url, op, im, is_conf));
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
  fn stat_sync_cached(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
    let (mut target, fl) = (LocalTarget::open(path, root, cache, url, Op::Other, false, false)?, follow || trail);
    let st = target.retry_io(fl, trail, url, false, |t| t.stat_raw(fl))?.map_err(|e| target.map_err(e, url, Op::Other))?;
    if trail && st.entry_type != EntryType::Directory {
      return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
    }
    Ok(st)
  }
  pub(super) fn stat_sync(path: &Path, root: Option<&Path>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
    stat_sync_cached(path, root, None, follow, trail, url)
  }
  fn set_perms_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, mode: u32, trail: bool, url: &Url) -> FsResult<()> {
    let mut target = LocalTarget::open(path, root, cache, url, Op::Mut, false, false)?;
    if trail {
      let st = target.retry_io(true, true, url, false, |t| t.stat_raw(true))?.map_err(|e| target.map_err(e, url, Op::Mut))?;
      if st.entry_type != EntryType::Directory {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
    }
    target
      .retry_io(true, trail, url, false, |t| match t {
        LocalTarget::Confined { handle, rel, .. } => {
          #[cfg(unix)]
          let perms = CapPermissions::from_std(std::fs::Permissions::from_mode(mode & 0o7777));
          #[cfg(not(unix))]
          let perms = {
            let mut p = handle.metadata(rel)?.permissions();
            p.set_readonly((mode & 0o222) == 0);
            p
          };
          handle.set_permissions(rel, perms)
        }
        LocalTarget::Ambient(p) => {
          #[cfg(unix)]
          let perms = std::fs::Permissions::from_mode(mode & 0o7777);
          #[cfg(not(unix))]
          let perms = {
            let mut pm = std::fs::metadata(p)?.permissions();
            pm.set_readonly((mode & 0o222) == 0);
            pm
          };
          std::fs::set_permissions(p, perms)
        }
      })?
      .map_err(|e| target.map_err(e, url, Op::Mut))
  }
  fn ms_to_system_time(ms: i64, url: &Url) -> FsResult<SystemTime> {
    let dur = std::time::Duration::from_millis(ms.unsigned_abs());
    let t = if ms >= 0 { UNIX_EPOCH.checked_add(dur) } else { UNIX_EPOCH.checked_sub(dur) };
    t.ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, format!("timestamp out of range: {ms}")))
  }
  fn truncate_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, len: u64, url: &Url) -> FsResult<()> {
    let (file, _) = open_local(path, root, cache, url, Op::Mut, SafeOpenOptions { write: true, ..Default::default() }, None)?;
    file.set_len(len).map_err(|e| io_err(e, url, Op::Mut))
  }
  fn set_times_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, times: FileTimes, trail: bool, url: &Url) -> FsResult<()> {
    let mut std_times = std::fs::FileTimes::new();
    if let Some(a) = times.accessed_ms {
      std_times = std_times.set_accessed(ms_to_system_time(a, url)?);
    }
    if let Some(m) = times.modified_ms {
      std_times = std_times.set_modified(ms_to_system_time(m, url)?);
    }
    let mut target = LocalTarget::open(path, root, cache, url, Op::Mut, false, false)?;
    if trail {
      let st = target.retry_io(true, true, url, false, |t| t.stat_raw(true))?.map_err(|e| target.map_err(e, url, Op::Mut))?;
      if st.entry_type != EntryType::Directory {
        return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
      }
    }
    let spec = if cfg!(windows) { SafeOpenOptions { write: true, ..Default::default() } } else { SafeOpenOptions::read_only() };
    let cap_o = spec.to_cap_options(false);
    let file = target
      .retry_io(true, trail, url, false, |t| match t {
        LocalTarget::Confined { handle, rel, .. } => handle.open_with(rel, &cap_o).map(cap_std::fs::File::into_std),
        LocalTarget::Ambient(p) => {
          let mut o = std::fs::OpenOptions::new();
          o.read(spec.read).write(spec.write);
          #[cfg(unix)]
          o.custom_flags(libc::O_NONBLOCK);
          o.open(p)
        }
      })?
      .map_err(|e| target.map_err(e, url, Op::Mut))?;
    file.set_times(std_times).map_err(|e| target.map_err(e, url, Op::Mut))
  }
  fn unlink_if_inode(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, dev_ino: (u64, u64), url: &Url) {
    let Ok(target) = LocalTarget::open(path, root, cache, url, Op::DirMut, true, false) else {
      return;
    };
    #[cfg(unix)]
    if !target.stat_raw(false).is_ok_and(|s| s.dev == Some(dev_ino.0) && s.ino == Some(dev_ino.1)) {
      return;
    }
    #[cfg(not(unix))]
    let _ = dev_ino;
    let _ = match target {
      LocalTarget::Confined { handle, rel, .. } => handle.remove_file(&rel),
      LocalTarget::Ambient(p) => std::fs::remove_file(p),
    };
  }
  fn walk_missing_ancestors<'a>(start: &'a Path, url: &Url) -> FsResult<(&'a Path, Vec<&'a OsStr>)> {
    let (mut cur, mut missing) = (start, Vec::new());
    while let Err(err) = std::fs::symlink_metadata(cur) {
      if err.kind() != ErrorKind::NotFound {
        return Err(map_conf_err(err, url, Op::Other));
      }
      missing.push(cur.file_name().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?);
      cur = cur.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?;
    }
    Ok((cur, missing))
  }
  fn mkdir_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, recursive: bool, url: &Url) -> FsResult<()> {
    let Some(rp) = root else {
      return (if recursive { std::fs::create_dir_all(path) } else { std::fs::create_dir(path) }).map_err(|e| io_err(e, url, Op::Other));
    };
    let rel = clean_rel(rp, path, url)?;
    let create_root = || -> FsResult<CapHandle> {
      let (cur, missing) = walk_missing_ancestors(rp, url)?;
      if !recursive && missing.len() > 1 {
        return Err(fserr(FsErrorCode::NotFound, url, "parent not found"));
      }
      if !missing.is_empty() {
        let base_dir = open_dir_nofollow(cur).map_err(|e| map_conf_err(e, url, Op::Other))?;
        let sub: PathBuf = missing.into_iter().rev().collect();
        if let Err(e) = if recursive { base_dir.create_dir_all(&sub) } else { base_dir.create_dir(&sub) }
          && !(recursive && e.kind() == ErrorKind::AlreadyExists)
        {
          return Err(map_conf_err(e, url, Op::Other));
        }
      }
      open_root_handle(rp, cache, url, Op::Other)
    };
    if rel.as_os_str().is_empty() {
      return match open_root_handle(rp, cache, url, Op::Other) {
        Ok(_) if recursive => Ok(()),
        Ok(_) => Err(fserr(FsErrorCode::AlreadyExists, url, "already exists")),
        Err(e) if e.code == FsErrorCode::NotFound => create_root().map(|_| ()),
        Err(e) => Err(e),
      };
    }
    let dir = match open_root_handle(rp, cache, url, Op::Other) {
      Ok(d) => d,
      Err(e) if recursive && e.code == FsErrorCode::NotFound => create_root()?,
      Err(e) => return Err(e),
    };
    (if recursive { dir.create_dir_all(&rel) } else { dir.create_dir(&rel) }).map_err(|e| map_conf_err(e, url, Op::Other))
  }
  fn remove_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, recursive: bool, trail: bool, url: &Url) -> FsResult<()> {
    let target = LocalTarget::open(path, root, cache, url, Op::DirMut, true, false)?;
    let is_dir = target.stat_raw(false).map_err(|e| target.map_err(e, url, Op::DirMut))?.entry_type == EntryType::Directory;
    target.require_dir_if(trail, url, Op::DirMut)?;
    match &target {
      LocalTarget::Confined { handle, rel, .. } if !is_dir => handle.remove_file(rel),
      LocalTarget::Confined { handle, rel, .. } if recursive => handle.remove_dir_all(rel),
      LocalTarget::Confined { handle, rel, .. } => handle.remove_dir(rel),
      LocalTarget::Ambient(p) if !is_dir => std::fs::remove_file(p),
      LocalTarget::Ambient(p) if recursive => std::fs::remove_dir_all(p),
      LocalTarget::Ambient(p) => std::fs::remove_dir(p),
    }
    .map_err(|e| target.map_err(e, url, Op::DirMut))
  }
  fn rename_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, require_dir: bool) -> FsResult<()> {
    let pair = (src.1.is_some() || dst.1.is_some())
      .then(|| -> FsResult<_> {
        let sc = if src.1.is_some() { LocalTarget::open(src.0, src.1, cache, src.2, Op::DirMut, true, false)? } else { LocalTarget::open_ambient_entry(src.0, src.2, Op::DirMut)? };
        let dc = if dst.1.is_some() { LocalTarget::open(dst.0, dst.1, cache, dst.2, Op::DirMut, true, true)? } else { LocalTarget::open_ambient_entry(dst.0, dst.2, Op::DirMut)? };
        Ok((sc, dc))
      })
      .transpose()?;
    if require_dir {
      let is_dir = match &pair {
        Some((LocalTarget::Confined { handle, rel, .. }, _)) if src.1.is_some() => handle.metadata(rel).map_err(|e| map_conf_err(e, src.2, Op::DirMut))?.is_dir(),
        _ => std::fs::metadata(src.0).map_err(|e| io_err(e, src.2, Op::DirMut))?.is_dir(),
      };
      if !is_dir {
        return Err(fserr(FsErrorCode::NotADirectory, src.2, "expected dir"));
      }
    }
    match pair {
      Some((LocalTarget::Confined { handle: sh, rel: sr, .. }, LocalTarget::Confined { handle: dh, rel: dr, .. })) => sh.rename(&sr, &dh, &dr).map_err(|e| map_conf_err(e, src.2, Op::DirMut)),
      _ => std::fs::rename(src.0, dst.0).map_err(|e| io_err(e, src.2, Op::DirMut)),
    }
  }
  fn copy_sync(src: &Path, dst: &Path, s_root: Option<&Path>, d_root: Option<&Path>, cache: Option<&RootCache>, su: &Url, du: &Url) -> FsResult<u64> {
    let (s_t, d_t) = (LocalTarget::open(src, s_root, cache, su, Op::Read, false, false)?, LocalTarget::open(dst, d_root, cache, du, Op::Mut, false, true)?);
    let st = s_t.stat_raw(true).map_err(|e| s_t.map_err(e, su, Op::Read))?;
    check_preopen_type(st.entry_type == EntryType::File, st.entry_type == EntryType::Directory, su, None)?;
    match (&s_t, &d_t) {
      (LocalTarget::Confined { handle: sh, rel: sr, .. }, LocalTarget::Confined { handle: dh, rel: dr, .. }) => sh.copy(sr, dh, dr).map_err(|e| map_conf_err(e, su, Op::Mut)),
      (LocalTarget::Ambient(sp), LocalTarget::Ambient(dp)) => std::fs::copy(sp, dp).map_err(|e| io_err(e, su, Op::Mut)),
      _ => {
        let mut r = match &s_t {
          LocalTarget::Confined { handle, rel, .. } => handle.open(rel).map_err(|e| map_conf_err(e, su, Op::Read))?.into_std(),
          LocalTarget::Ambient(sp) => std::fs::File::open(sp).map_err(|e| io_err(e, su, Op::Read))?,
        };
        let sm = r.metadata().map_err(|e| s_t.map_err(e, su, Op::Read))?;
        check_preopen_type(sm.is_file(), sm.is_dir(), su, None)?;
        let mut w = match &d_t {
          LocalTarget::Confined { handle, rel, .. } => handle.open_with(rel, CapOpenOptions::new().write(true).create(true).truncate(true)).map_err(|e| map_conf_err(e, du, Op::Mut))?.into_std(),
          LocalTarget::Ambient(dp) => std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(dp).map_err(|e| io_err(e, du, Op::Mut))?,
        };
        let n = io::copy(&mut r, &mut w).map_err(|e| d_t.map_err(e, du, Op::Mut))?;
        w.set_permissions(sm.permissions()).map_err(|e| d_t.map_err(e, du, Op::Mut))?;
        Ok(n)
      }
    }
  }
  fn validate_symlink_target_confined(root: &Path, canon_root: Option<&Path>, link_rel: &Path, target: &str, url: &Url) -> FsResult<()> {
    let (deny, t) = (|| fserr(FsErrorCode::InterceptDenied, url, "symlink escapes confinement"), Path::new(target));
    let (mut depth, comps_path): (usize, PathBuf) = if t.is_absolute() {
      let cr = canon_root.map(Path::to_path_buf).unwrap_or_else(|| std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));
      (0, t.strip_prefix(&cr).or_else(|_| t.strip_prefix(root)).map_err(|_| deny())?.to_path_buf())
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
  fn resolve_confined_symlink_parent(handle: CapHandle, root: &Path, rel: &Path, is_root: bool, url: &Url, op: Op) -> FsResult<(CapHandle, OsString, PathBuf, PathBuf)> {
    if is_root {
      return Err(fserr(FsErrorCode::InvalidPath, url, "cannot operate on confinement root"));
    }
    let leaf = rel.file_name().filter(|n| !n.is_empty()).ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?.to_os_string();
    let canon_root = match handle.canon_root() {
      Some(cr) => cr.to_path_buf(),
      None => std::fs::canonicalize(root).map_err(|e| map_conf_err(e, url, op))?,
    };
    let par = rel.parent().unwrap_or_else(|| Path::new(""));
    let par_rel = if par.as_os_str().is_empty() { PathBuf::new() } else { resolve_rel_in_dir(&handle, root, &canon_root, par, true, url, false)?.0 };
    let mut canon_rel = par_rel.clone();
    canon_rel.push(&leaf);
    let par_handle = if par_rel.as_os_str().is_empty() { handle } else { CapHandle::Owned(handle.open_dir(&par_rel).map_err(|e| map_conf_err(e, url, op))?) };
    Ok((par_handle, leaf, canon_rel, canon_root))
  }
  fn symlink_sync(target: &str, link: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
    match LocalTarget::open(link, root, cache, url, Op::Mut, false, false)? {
      LocalTarget::Confined { handle, rel, is_root } => {
        let rp = root.unwrap();
        let (par_handle, leaf, canon_rel, canon_root) = resolve_confined_symlink_parent(handle, rp, &rel, is_root, url, Op::Mut)?;
        validate_symlink_target_confined(rp, Some(&canon_root), &canon_rel, target, url)?;
        #[cfg(not(windows))]
        let res = par_handle.symlink_contents(target, &leaf);
        #[cfg(windows)]
        let res = if par_handle.metadata(target).is_ok_and(|m| m.is_dir()) { par_handle.symlink_dir(target, &leaf) } else { par_handle.symlink_file(target, &leaf) };
        res.map_err(|e| map_conf_err(e, url, Op::Mut))
      }
      LocalTarget::Ambient(p) => {
        #[cfg(unix)]
        let res = std::os::unix::fs::symlink(target, p);
        #[cfg(windows)]
        let res = {
          let t = Path::new(target);
          let abs = if t.is_absolute() { t.to_path_buf() } else { p.parent().map_or_else(|| t.to_path_buf(), |par| par.join(t)) };
          if std::fs::metadata(abs).is_ok_and(|m| m.is_dir()) { std::os::windows::fs::symlink_dir(target, p) } else { std::os::windows::fs::symlink_file(target, p) }
        };
        #[cfg(not(any(unix, windows)))]
        let res: io::Result<()> = Err(io::Error::new(ErrorKind::Unsupported, "symlink unsupported"));
        res.map_err(|e| io_err(e, url, Op::Mut))
      }
    }
  }
  fn read_link_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<String> {
    match LocalTarget::open(path, root, cache, url, Op::Read, false, false)? {
      LocalTarget::Confined { handle, rel, is_root } => {
        let rp = root.unwrap();
        let (par_handle, leaf, canon_rel, canon_root) = resolve_confined_symlink_parent(handle, rp, &rel, is_root, url, Op::Read)?;
        let s = decode_os(par_handle.read_link_contents(&leaf).map_err(|e| map_conf_err(e, url, Op::Read))?.as_os_str(), url)?;
        validate_symlink_target_confined(rp, Some(&canon_root), &canon_rel, &s, url)?;
        Ok(s)
      }
      LocalTarget::Ambient(p) => decode_os(std::fs::read_link(p).map_err(|e| io_err(e, url, Op::Read))?.as_os_str(), url),
    }
  }
  const READDIR_BATCH: usize = 256;
  enum DirIter {
    Confined(cap_std::fs::ReadDir),
    Ambient(std::fs::ReadDir),
  }
  fn read_dir_batch(iter: &mut DirIter, url: &Url, limit: usize) -> (VecDeque<FsResult<DirEntry>>, bool) {
    let mut out = VecDeque::new();
    let mut done = false;
    for _ in 0..limit {
      let next = match iter {
        DirIter::Confined(rd) => rd.next().map(|ent| {
          ent
            .and_then(|e| {
              let ft = e.file_type()?;
              Ok((e.file_name(), entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink())))
            })
            .map_err(|e| map_conf_err(e, url, Op::Other))
        }),
        DirIter::Ambient(rd) => rd.next().map(|ent| {
          ent
            .and_then(|e| {
              let ft = e.file_type()?;
              Ok((e.file_name(), entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink())))
            })
            .map_err(|e| io_err(e, url, Op::Other))
        }),
      };
      let Some(res) = next else {
        done = true;
        break;
      };
      let item = res.and_then(|(n, entry_type)| Ok(DirEntry { name: decode_os(&n, url)?, entry_type }));
      let stop = item.is_err();
      out.push_back(item);
      if stop {
        done = true;
        break;
      }
    }
    (out, done)
  }
  fn open_readdir_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<(VecDeque<FsResult<DirEntry>>, Option<DirIter>)> {
    let mut target = LocalTarget::open(path, root, cache, url, Op::Other, false, false)?;
    let is_conf = target.is_confined();
    let me = |e| if is_conf { map_conf_err(e, url, Op::Other) } else { io_err(e, url, Op::Other) };
    let mut iter = if is_conf {
      let rd = target
        .retry_io(true, true, url, false, |t| match t {
          LocalTarget::Confined { handle, rel, is_root } => {
            if *is_root {
              handle.entries()
            } else {
              handle.read_dir(rel)
            }
          }
          _ => unreachable!(),
        })?
        .map_err(me)?;
      DirIter::Confined(rd)
    } else {
      let LocalTarget::Ambient(p) = target else { unreachable!() };
      DirIter::Ambient(std::fs::read_dir(p).map_err(me)?)
    };
    let (batch, done) = read_dir_batch(&mut iter, url, READDIR_BATCH);
    Ok((batch, (!done).then_some(iter)))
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
  pub(super) fn resolve_rel_in_dir(root_dir: &CapDir, root: &Path, canon_root: &Path, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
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
            return Ok((cur_rel, false, Some(m)));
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
          return Ok((cur_rel, dir_flag, None));
        }
        Err(e) => return Err(map_conf_err(e, url, Op::Other)),
      }
    }
    Ok((cur_rel, false, None))
  }
  fn resolve_realpath_confined(root: &Path, cache: Option<&RootCache>, path: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<Url> {
    let rel = clean_rel(root, &to_entry(path), url)?;
    match ConfinedRoot::open(root, cache, url, Op::Other, false) {
      Ok(ConfinedRoot::Dir(vd)) => {
        let (cur_rel, trail_u, _) = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, &rel, trailing, url, deep_missing)?;
        path_to_url(&vd.canon_root.join(&cur_rel), trail_u, url)
      }
      Ok(ConfinedRoot::File { canon_path, .. }) => {
        if !rel.as_os_str().is_empty() || trailing {
          return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
        }
        path_to_url(&canon_path, false, url)
      }
      Err(e) if e.code == FsErrorCode::NotFound => {
        let (cur, root_missing) = walk_missing_ancestors(root, url)?;
        if root_missing.is_empty() {
          return Err(e);
        }
        if !deep_missing && root_missing.len() + rel.components().count() > 1 {
          return Err(fserr(FsErrorCode::NotFound, url, "not found"));
        }
        let _ = open_dir_nofollow(cur).map_err(|err| map_conf_err(err, url, Op::Other))?;
        let mut c = std::fs::canonicalize(cur).map_err(|err| map_conf_err(err, url, Op::Other))?;
        for seg in root_missing.into_iter().rev() {
          c.push(decode_os(seg, url)?);
        }
        for seg in rel.components() {
          if let Component::Normal(s) = seg {
            c.push(decode_os(s, url)?);
          }
        }
        path_to_url(&c, trailing, url)
      }
      Err(e) => Err(e),
    }
  }
  fn resolve_realpath_sync(path: &Path, trailing: bool, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, deep_missing: bool) -> FsResult<Url> {
    if let Some(rp) = root {
      return resolve_realpath_confined(rp, cache, path, trailing, url, deep_missing);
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
          let tp = Path::new(&t);
          let joined = if tp.is_absolute() { tp.to_path_buf() } else { entry.parent().map_or_else(|| tp.to_path_buf(), |p| p.join(tp)) };
          entry = to_entry(&joined);
          suffix.drain(..).rev().for_each(|s| entry.push(s));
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
          suffix.push(entry.file_name().ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?.to_os_string());
          entry = entry.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no parent"))?.to_path_buf();
        }
        Err(e) => return Err(me(e)),
      }
    }
  }
  fn next_temp_name(avoid_leaf: &OsStr) -> String {
    let avoid = avoid_leaf.to_string_lossy().trim_end_matches(['.', ' ']).to_ascii_lowercase();
    let mut h = RandomState::new().build_hasher();
    h.write_u64(ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
    let mut id = h.finish() & ((1u64 << 48) - 1);
    loop {
      let name = format!(".cordis-{id:012x}.tmp");
      if name != avoid {
        return name;
      }
      id = (id + 1) & ((1u64 << 48) - 1);
    }
  }
  fn dev_ino_of(meta: &Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
      (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
      let _ = meta;
      (0, 0)
    }
  }
  fn write_atomic_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, data: &[u8], opts: &TransferOptions) -> FsResult<()> {
    let map_miss = |e: FsError| {
      if e.code == FsErrorCode::NotFound
        && let Some(ref exp) = opts.if_match
      {
        mismatch(url, exp, "no entry")
      } else {
        e
      }
    };
    let (parent_handle, leaf, is_conf) = if let Some(rp) = root {
      let rel = clean_rel(rp, path, url)?;
      match ConfinedRoot::open(rp, cache, url, Op::Mut, rel.as_os_str().is_empty()).map_err(&map_miss)? {
        ConfinedRoot::File { dir, name, .. } => {
          if !rel.as_os_str().is_empty() {
            return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
          }
          (CapHandle::Owned(dir), name, true)
        }
        ConfinedRoot::Dir(vd) => {
          if rel.as_os_str().is_empty() {
            return Err(fserr(FsErrorCode::IsADirectory, url, "is a directory"));
          }
          let (par_rel, leaf) = if opts.exclusive {
            let leaf = rel.file_name().ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?.to_os_string();
            let par = rel.parent().unwrap_or_else(|| Path::new(""));
            (if par.as_os_str().is_empty() { PathBuf::new() } else { resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, par, true, url, false).map_err(&map_miss)?.0 }, leaf)
          } else {
            let rr = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, &rel, false, url, false).map_err(&map_miss)?.0;
            if rr.as_os_str().is_empty() {
              return Err(fserr(FsErrorCode::IsADirectory, url, "is a directory"));
            }
            let leaf = rr.file_name().ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?.to_os_string();
            (rr.parent().unwrap_or_else(|| Path::new("")).to_path_buf(), leaf)
          };
          let h = if par_rel.as_os_str().is_empty() { CapHandle::Cached(Arc::clone(&vd)) } else { CapHandle::Owned(vd.dir.open_dir(par_rel).map_err(|e| map_miss(map_conf_err(e, url, Op::Mut)))?) };
          (h, leaf, true)
        }
      }
    } else {
      let dp = if !opts.exclusive && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        to_path(&resolve_realpath_sync(path, false, None, None, url, false).map_err(&map_miss)?)?.0
      } else {
        path.to_path_buf()
      };
      let par = dp.parent().ok_or_else(|| fserr(FsErrorCode::IsADirectory, url, "is a directory"))?;
      let leaf = dp.file_name().ok_or_else(|| fserr(FsErrorCode::IsADirectory, url, "is a directory"))?.to_os_string();
      (CapHandle::Owned(CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| map_miss(io_err(e, url, Op::Mut)))?), leaf, false)
    };
    let (pdir, me) = (&*parent_handle, |e: io::Error, op: Op| if is_conf { map_conf_err(e, url, op) } else { io_err(e, url, op) });
    let stat_dest = || match pdir.symlink_metadata(&leaf) {
      Ok(m) => Ok(Some(cap_to_stats(&m))),
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
      Err(e) => Err(me(e, Op::Mut)),
    };
    let existing = stat_dest()?;
    if let Some(ref exp) = opts.if_match {
      crate::match_version(url, existing.as_ref(), exp, "local")?;
    }
    if let Some(ref st) = existing {
      if st.entry_type == EntryType::Directory {
        return Err(fserr(FsErrorCode::IsADirectory, url, "is a directory"));
      }
      if opts.exclusive {
        return Err(fserr(FsErrorCode::AlreadyExists, url, "file exists"));
      }
      if st.entry_type != EntryType::File {
        return Err(fserr(FsErrorCode::NotSupported, url, format!("cannot replace {:?}", st.entry_type)));
      }
      if st.mode.is_some_and(|m| (m & 0o222) == 0) {
        return Err(fserr(FsErrorCode::PermissionDenied, url, "permission denied"));
      }
    }
    let target_mode = opts.mode.or_else(|| existing.as_ref().and_then(|s| s.mode));
    let cap_o = SafeOpenOptions { mode: target_mode, ..SafeOpenOptions::write_create_new() }.to_cap_options(false);
    let (temp_name, mut f) = (0..ATOMIC_TEMP_ATTEMPTS)
      .find_map(|a| {
        let name = next_temp_name(&leaf);
        match pdir.open_with(&name, &cap_o) {
          Ok(f) => Some(Ok((name, f.into_std()))),
          Err(e) if e.kind() == ErrorKind::AlreadyExists && a + 1 < ATOMIC_TEMP_ATTEMPTS => None,
          Err(e) => Some(Err(me(e, Op::Mut))),
        }
      })
      .unwrap()?;
    let commit = (|| -> FsResult<()> {
      #[cfg(unix)]
      if let Some(m) = target_mode {
        f.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).map_err(|e| me(e, Op::Mut))?;
      }
      if !data.is_empty() {
        f.write_all(data).map_err(|e| me(e, Op::Mut))?;
      }
      f.flush().map_err(|e| me(e, Op::Mut))?;
      if opts.sync {
        f.sync_all().map_err(|e| me(e, Op::Mut))?;
      }
      drop(f);
      if let Some(ref exp) = opts.if_match {
        crate::match_version(url, stat_dest()?.as_ref(), exp, "local")?;
      }
      if opts.exclusive {
        pdir.hard_link(&temp_name, pdir, &leaf).map_err(|e| me(e, Op::Mut))?;
        let _ = pdir.remove_file(&temp_name);
        return Ok(());
      }
      for r in 0..=ATOMIC_RENAME_RETRIES {
        match pdir.rename(&temp_name, pdir, &leaf) {
          Ok(()) => return Ok(()),
          Err(e) if r < ATOMIC_RENAME_RETRIES && classify_io(&e, Op::DirMut) == FsErrorCode::Busy => std::thread::sleep(std::time::Duration::from_millis(20 * (r as u64 + 1))),
          Err(e) => return Err(me(e, Op::DirMut)),
        }
      }
      unreachable!()
    })();
    if commit.is_err() {
      let _ = pdir.remove_file(&temp_name);
    }
    commit
  }
  fn read_chunk_std(sf: &mut std::fs::File, to_read: usize, url: &Url) -> FsResult<Vec<u8>> {
    let mut buf = Vec::with_capacity(to_read);
    Read::by_ref(sf).take(to_read as u64).read_to_end(&mut buf).map_err(|e| io_err(e, url, Op::Read))?;
    Ok(buf)
  }
  fn open_for_write(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &TransferOptions) -> FsResult<(std::fs::File, Option<(u64, u64)>)> {
    let spec = SafeOpenOptions {
      read: false,
      write: !opts.append,
      append: opts.append,
      create: opts.if_match.is_none() && !opts.exclusive,
      create_new: opts.if_match.is_none() && opts.exclusive,
      truncate: opts.if_match.is_none() && !opts.append && !opts.exclusive,
      mode: opts.if_match.is_none().then_some(opts.mode).flatten(),
    };
    let (sf, meta) = open_local(path, root, cache, url, Op::Mut, spec, opts.if_match.as_deref())?;
    let (created, me) = (opts.exclusive.then(|| dev_ino_of(&meta)), |e| io_err(e, url, Op::Mut));
    let prep = (|| -> FsResult<()> {
      #[cfg(unix)]
      if let Some(m) = opts.mode {
        sf.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).map_err(me)?;
      }
      if opts.if_match.is_some() && !opts.append {
        sf.set_len(0).map_err(me)?;
      }
      Ok(())
    })();
    if let Err(err) = prep {
      drop(sf);
      if let Some(di) = created {
        unlink_if_inode(path, root, cache, di, url);
      }
      return Err(err);
    }
    Ok((sf, created))
  }
  fn write_direct_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, data: &[u8], opts: &TransferOptions) -> FsResult<()> {
    let ((mut sf, created), me) = (open_for_write(path, root, cache, url, opts)?, |e| io_err(e, url, Op::Mut));
    let res = (|| -> FsResult<()> {
      if !data.is_empty() {
        sf.write_all(data).map_err(me)?;
      }
      sf.flush().map_err(me)?;
      if opts.sync {
        sf.sync_all().map_err(me)?;
      }
      Ok(())
    })();
    drop(sf);
    if let Err(err) = res {
      if let Some(di) = created {
        unlink_if_inode(path, root, cache, di, url);
      }
      return Err(err);
    }
    Ok(())
  }

  #[derive(Debug, Default, Clone)]
  pub struct LocalFs {
    roots: Arc<RootCache>,
  }
  impl LocalFs {
    pub fn new() -> Self {
      Self::default()
    }
  }

  impl FsProvider for LocalFs {
    fn capabilities(&self) -> Capabilities {
      Capabilities {
        range: Some(RangeCapability::Unsigned),
        atomic: true,
        exclusive: true,
        conditional: ConditionalCapabilities { stat: true, read: true, write: true },
        append: true,
        local_confinement: true,
      }
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps::ALL
    }
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
      let path = to_entry(&to_path(watcher.url())?.0);
      watch_path(watcher, path)
    }
    fn resolve_watch_url_with_policy(&self, url: &Url, policy: Option<&crate::FsPolicy>) -> Option<FsResult<Url>> {
      let (p, t) = match to_path(url) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
      };
      let root = match policy {
        Some(pol) => {
          if !pol.permits(url, crate::FsPermissionSet::WATCH) {
            return Some(Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied watch() for {url}"))));
          }
          match pol.confinement_root(url, crate::FsPermissionSet::WATCH) {
            Some(ru) => match ru.to_file_path() {
              Ok(rp) => Some(rp),
              Err(()) => return Some(Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied watch() for {url}")))),
            },
            None => None,
          }
        }
        None => None,
      };
      Some(resolve_realpath_sync(&p, t, root.as_deref(), Some(&self.roots), url, true))
    }
    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      self.resolve_watch_url_with_policy(url, None)
    }
    fn resolve_policy_url(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, Option<FsResult<Url>>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (p, t) = match to_path(&url) {
          Ok(v) => v,
          Err(e) => return Some(Err(e)),
        };
        let u = url.clone();
        Some(spawn_fs(&url, move || resolve_realpath_sync(&p, t, ctx.primary_root(), Some(&roots), &u, true)).await)
      })
    }
    fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (p, t) = to_path(&url)?;
        assert_file(t, &url)?;
        let (start, end, u, im) = (opts.start.unwrap_or(0).max(0) as u64, opts.end.map(|e| e.max(0) as u64), url.clone(), opts.if_match);
        let (ver, first, cont) = spawn_fs(&url, move || {
          let (mut sf, meta) = open_local(&p, ctx.primary_root(), Some(&roots), &u, Op::Read, SafeOpenOptions::read_only(), im.as_deref())?;
          let (ver, rem) = (Some(to_version(&meta)), end.map_or(meta.len(), |e| e.min(meta.len())).saturating_sub(start));
          if rem == 0 {
            return Ok((ver, Vec::new(), None));
          }
          if start > 0 {
            sf.seek(SeekFrom::Start(start)).map_err(|e| io_err(e, &u, Op::Read))?;
          }
          let to_read = rem.min(CHUNK as u64) as usize;
          let buf = read_chunk_std(&mut sf, to_read, &u)?;
          let rem_after = rem.saturating_sub(buf.len() as u64);
          let cont = (rem_after > 0 && buf.len() == to_read).then_some((sf, rem_after));
          Ok((ver, buf, cont))
        })
        .await?;
        let Some((sf, rem)) = cont else {
          return Ok(ReadResult { stream: crate::bytes_stream(first), version: ver });
        };
        let rest = stream::unfold((Some(sf), rem, VecDeque::<Vec<u8>>::new(), url), |(sf_opt, mut rem, mut q, u)| async move {
          if let Some(buf) = q.pop_front() {
            return Some((Ok(buf), (sf_opt, rem, q, u)));
          }
          let (mut sf, u_t) = (sf_opt?, u.clone());
          if rem == 0 {
            return None;
          }
          match spawn_fs(&u, move || {
            let (mut batch, mut eof) = (VecDeque::with_capacity(READ_BATCH_CHUNKS), false);
            for _ in 0..READ_BATCH_CHUNKS {
              if rem == 0 {
                break;
              }
              let to_read = rem.min(CHUNK as u64) as usize;
              let buf = read_chunk_std(&mut sf, to_read, &u_t)?;
              let n = buf.len();
              if n == 0 {
                eof = true;
                break;
              }
              rem = rem.saturating_sub(n as u64);
              batch.push_back(buf);
              if n < to_read {
                eof = true;
                break;
              }
            }
            Ok(((!eof && rem > 0).then_some(sf), rem, batch))
          })
          .await
          {
            Ok((next_sf, rem_n, mut batch)) => Some((Ok(batch.pop_front()?), (next_sf, rem_n, batch, u))),
            Err(e) => Some((Err(e), (None, 0, VecDeque::new(), u))),
          }
        });
        Ok(ReadResult { stream: Box::pin(stream::once(async move { Ok(first) }).chain(rest)), version: ver })
      })
    }
    fn write(&self, url: Url, mut body: ByteStream, opts: TransferOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (p, t) = to_path(&url)?;
        assert_file(t, &url)?;
        if opts.atomic {
          if opts.append {
            return Err(fserr(FsErrorCode::InvalidPath, &url, "cannot combine atomic and append"));
          }
          if opts.exclusive && opts.if_match.is_some() {
            return Err(fserr(FsErrorCode::InvalidPath, &url, "cannot combine exclusive and ifMatch"));
          }
          let (data, u) = (crate::collect_stream(body).await?, url.clone());
          spawn_fs(&url, move || write_atomic_sync(&p, ctx.primary_root(), Some(&roots), &u, &data, &opts)).await?;
          return Ok(WriteResult::default());
        }
        if matches!(body.size_hint(), (0, Some(0)) | (1, Some(1))) {
          let data = if body.size_hint().0 == 0 { Vec::new() } else { body.next().await.transpose()?.unwrap_or_default() };
          let u = url.clone();
          spawn_fs(&url, move || write_direct_sync(&p, ctx.primary_root(), Some(&roots), &u, &data, &opts)).await?;
          return Ok(WriteResult::default());
        }
        let (op_p, op_u, o_ctx, o_rs, o_opts) = (p.clone(), url.clone(), ctx.clone(), Arc::clone(&roots), opts.clone());
        let (sf, created) = spawn_fs(&url, move || open_for_write(&op_p, o_ctx.primary_root(), Some(&o_rs), &op_u, &o_opts)).await?;
        let mut sf_opt = Some(sf);
        let res: FsResult<()> = async {
          let (mut pending, mut wrote_first) = (Vec::new(), false);
          while let Some(c) = body.next().await {
            let chunk = c?;
            if chunk.is_empty() {
              continue;
            }
            if pending.is_empty() && (chunk.len() >= CHUNK || (opts.exclusive && !wrote_first)) {
              wrote_first = true;
              let (mut f, u) = (sf_opt.take().unwrap(), url.clone());
              sf_opt = Some(
                spawn_fs(&url, move || {
                  f.write_all(&chunk).map_err(|e| io_err(e, &u, Op::Mut))?;
                  Ok(f)
                })
                .await?,
              );
              continue;
            }
            if pending.is_empty() {
              pending.reserve(CHUNK.min(chunk.len().max(8192)));
            }
            pending.extend_from_slice(&chunk);
            if pending.len() >= CHUNK {
              let (batch, mut f, u) = (std::mem::take(&mut pending), sf_opt.take().unwrap(), url.clone());
              let (f, mut buf) = spawn_fs(&url, move || {
                f.write_all(&batch).map_err(|e| io_err(e, &u, Op::Mut))?;
                Ok((f, batch))
              })
              .await?;
              buf.clear();
              (pending, sf_opt) = (buf, Some(f));
            }
          }
          let (mut f, u, sync) = (sf_opt.take().unwrap(), url.clone(), opts.sync);
          spawn_fs(&url, move || {
            if !pending.is_empty() {
              f.write_all(&pending).map_err(|e| io_err(e, &u, Op::Mut))?;
            }
            f.flush().map_err(|e| io_err(e, &u, Op::Mut))?;
            if sync {
              f.sync_all().map_err(|e| io_err(e, &u, Op::Mut))?;
            }
            Ok(())
          })
          .await
        }
        .await;
        drop(sf_opt);
        if let Err(err) = res {
          if let Some(di) = created {
            let u = url.clone();
            let _ = spawn_fs(&url, move || {
              unlink_if_inode(&p, ctx.primary_root(), Some(&roots), di, &u);
              Ok(())
            })
            .await;
          }
          return Err(err);
        }
        Ok(WriteResult::default())
      })
    }
    fn set_permissions(&self, url: Url, mode: u32, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let r = Arc::clone(&self.roots);
      run_entry(url, ctx, false, move |e, t, ctx, u| set_perms_sync(&e, ctx.primary_root(), Some(&r), mode, t, &u))
    }
    fn truncate(&self, url: Url, len: u64, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let r = Arc::clone(&self.roots);
      run_entry(url, ctx, true, move |e, _, ctx, u| truncate_sync(&e, ctx.primary_root(), Some(&r), len, &u))
    }
    fn set_times(&self, url: Url, times: FileTimes, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let r = Arc::clone(&self.roots);
      run_entry(url, ctx, false, move |e, t, ctx, u| set_times_sync(&e, ctx.primary_root(), Some(&r), times, t, &u))
    }
    fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
        assert_file(ft, &src)?;
        assert_file(tt, &dest)?;
        let (su, du) = (src.clone(), dest.clone());
        spawn_fs(&src, move || copy_sync(&fp, &tp, ctx.primary_root(), ctx.secondary_root(), Some(&roots), &su, &du)).await
      })
    }
    fn symlink(&self, target: String, link: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let r = Arc::clone(&self.roots);
      run_entry(link, ctx, true, move |e, _, ctx, u| symlink_sync(&target, &e, ctx.primary_root(), Some(&r), &u))
    }
    fn read_link(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      let r = Arc::clone(&self.roots);
      run_entry(url, ctx, true, move |e, _, ctx, u| read_link_sync(&e, ctx.primary_root(), Some(&r), &u))
    }
    fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
        let (s, d, su, du) = (to_entry(&fp), to_entry(&tp), src.clone(), dest.clone());
        spawn_fs(&src, move || rename_sync((&s, ctx.primary_root(), &su), (&d, ctx.secondary_root(), &du), Some(&roots), ft || tt)).await
      })
    }
    fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let r = Arc::clone(&self.roots);
      run_entry(url, ctx, false, move |e, t, ctx, u| remove_sync(&e, ctx.primary_root(), Some(&r), recursive, t, &u))
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      let r = Arc::clone(&self.roots);
      run_entry(url, ctx, false, move |e, t, ctx, u| stat_sync_cached(&e, ctx.primary_root(), Some(&r), follow, t, &u))
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      let (r, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (first, cont) = run_entry(url.clone(), &ctx, false, move |e, _, ctx, u| open_readdir_sync(&e, ctx.primary_root(), Some(&r), &u)).await?;
        let Some(iter) = cont else {
          return Ok(Box::pin(stream::iter(first)) as DirEntryStream);
        };
        let st = stream::unfold((Some(iter), first, url), |(iter_opt, mut q, u)| async move {
          if let Some(item) = q.pop_front() {
            return Some((item, (iter_opt, q, u)));
          }
          let (mut iter, u_t) = (iter_opt?, u.clone());
          match spawn_fs(&u, move || {
            let (batch, done) = read_dir_batch(&mut iter, &u_t, READDIR_BATCH);
            Ok((batch, (!done).then_some(iter)))
          })
          .await
          {
            Ok((mut batch, next_iter)) => Some((batch.pop_front()?, (next_iter, batch, u))),
            Err(e) => Some((Err(e), (None, VecDeque::new(), u))),
          }
        });
        Ok(Box::pin(st) as DirEntryStream)
      })
    }
    fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      let r = Arc::clone(&self.roots);
      run_entry(url, ctx, false, move |e, _, ctx, u| mkdir_sync(&e, ctx.primary_root(), Some(&r), recursive, &u))
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let ((p, t), u) = (to_path(&url)?, url.clone());
        Ok(RealpathResult { url: spawn_fs(&url, move || resolve_realpath_sync(&p, t, ctx.primary_root(), Some(&roots), &u, false)).await? })
      })
    }
    fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let u = url.clone();
        spawn_fs(&url, move || {
          let opened = ctx.primary_root().map(|rp| (rp, ConfinedRoot::open(rp, Some(&roots), &u, Op::Other, false)));
          resolve_and_stat_with_root(&u, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow)
        })
        .await
      })
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: crate::StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
      let (urls, roots, ctx) = (urls.to_vec(), Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let Some(first) = urls.first().cloned() else {
          return Vec::new();
        };
        let (len, follow, f_open) = (urls.len(), opts.follow, first.clone());
        spawn_fs(&first, move || {
          let opened = ctx.primary_root().map(|rp| (rp, ConfinedRoot::open(rp, Some(&roots), &f_open, Op::Other, false)));
          Ok(urls.iter().map(|u| resolve_and_stat_with_root(u, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow)).collect())
        })
        .await
        .unwrap_or_else(|e| vec![Err(e); len])
      })
    }
  }

  fn run_entry<T: Send + 'static>(url: Url, ctx: &OpContext, file_only: bool, f: impl FnOnce(PathBuf, bool, OpContext, Url) -> FsResult<T> + Send + 'static) -> BoxFuture<'static, FsResult<T>> {
    let ctx = ctx.clone();
    Box::pin(async move {
      let ((p, t), u) = (to_path(&url)?, url.clone());
      if file_only {
        assert_file(t, &url)?;
      }
      spawn_fs(&url, move || f(to_entry(&p), t, ctx, u)).await
    })
  }
  fn resolve_and_stat_with_root(url: &Url, opened: Option<(&Path, Result<&ConfinedRoot, &FsError>)>, follow: bool) -> FsResult<ResolveAndStatResult> {
    let ((p, t), e) = (to_path(url)?, to_entry(&to_path(url)?.0));
    let fl = follow || t;
    let Some((rp, res)) = opened else {
      let canonical = if !fl && let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
        let mut c = to_path(&resolve_realpath_sync(par, false, None, None, url, true)?)?.0;
        c.push(decode_os(leaf, url)?);
        path_to_url(&c, false, url)?
      } else {
        resolve_realpath_sync(&p, fl && t, None, None, url, false)?
      };
      return Ok(ResolveAndStatResult { stats: stat_sync(&to_entry(&to_path(&canonical)?.0), None, fl, t, &canonical)?, url: canonical });
    };
    let rel = clean_rel(rp, &e, url)?;
    match res {
      Err(err) => Err(fserr(err.code, url, err.message.clone())),
      Ok(ConfinedRoot::File { dir, name, canon_path, .. }) => {
        if !rel.as_os_str().is_empty() || t {
          return Err(fserr(FsErrorCode::NotADirectory, url, "expected dir"));
        }
        let canonical = path_to_url(canon_path, false, url)?;
        let m = (if fl { dir.metadata(name) } else { dir.symlink_metadata(name) }).map_err(|err| map_conf_err(err, &canonical, Op::Other))?;
        Ok(ResolveAndStatResult { stats: cap_to_stats(&m), url: canonical })
      }
      Ok(ConfinedRoot::Dir(vd)) => {
        let (target_rel, canonical, leaf_meta) = if !fl && !rel.as_os_str().is_empty() {
          let leaf = rel.file_name().ok_or_else(|| fserr(FsErrorCode::InvalidPath, url, "no filename"))?;
          let mut rpar = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, rel.parent().unwrap_or_else(|| Path::new("")), false, url, true)?.0;
          rpar.push(decode_os(leaf, url)?);
          let c = path_to_url(&vd.canon_root.join(&rpar), false, url)?;
          (rpar, c, None)
        } else {
          let (rr, tu, lm) = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, &rel, fl && t, url, false)?;
          let c = path_to_url(&vd.canon_root.join(&rr), tu, url)?;
          (rr, c, lm)
        };
        let m = match leaf_meta {
          Some(m) if fl && !target_rel.as_os_str().is_empty() => m,
          _ => (if target_rel.as_os_str().is_empty() {
            vd.dir.dir_metadata()
          } else if fl {
            vd.dir.metadata(&target_rel)
          } else {
            vd.dir.symlink_metadata(&target_rel)
          })
          .map_err(|err| map_conf_err(err, &canonical, Op::Other))?,
        };
        let stats = cap_to_stats(&m);
        if t && stats.entry_type != EntryType::Directory {
          return Err(fserr(FsErrorCode::NotADirectory, &canonical, "expected dir"));
        }
        Ok(ResolveAndStatResult { stats, url: canonical })
      }
    }
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub mod watcher {
  use super::imp::{ConfinedDir, ConfinedRoot, Op, classify_io, clean_rel, io_err, resolve_rel_in_dir, stat_sync};
  use crate::{CompiledWatchFilter, EntryType, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file};
  use cordis_core::lock::lock;
  use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    event::{ModifyKind, RemoveKind, RenameMode},
  };
  use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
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

  pub struct DebounceQueue {
    debounce: Duration,
    max_pending: usize,
    seq: u64,
    last_due: Option<Instant>,
    pending: HashMap<PathBuf, (WatchEventKind, u64)>,
    deadlines: VecDeque<(Instant, u64, PathBuf)>,
  }
  impl DebounceQueue {
    pub fn new(debounce: Duration, max_pending: usize) -> Self {
      Self { debounce, max_pending, seq: 0, last_due: None, pending: HashMap::new(), deadlines: VecDeque::new() }
    }
    pub fn len(&self) -> usize {
      self.pending.len()
    }
    pub fn is_empty(&self) -> bool {
      self.pending.is_empty()
    }
    pub fn push(&mut self, path: PathBuf, kind: WatchEventKind, now: Instant) -> Option<(PathBuf, WatchEventKind)> {
      if self.debounce.is_zero() || (self.pending.len() >= self.max_pending && !self.pending.contains_key(&path)) {
        return Some((path, kind));
      }
      let due = self.last_due.map_or(now + self.debounce, |prev| prev.max(now + self.debounce));
      self.last_due = Some(due);
      self.seq = self.seq.wrapping_add(1);
      let s = self.seq;
      self.pending.entry(path.clone()).and_modify(|(pk, ps)| (*pk, *ps) = (merge_event_kind(*pk, kind), s)).or_insert((kind, s));
      self.deadlines.push_back((due, s, path));
      if self.deadlines.len() > self.pending.len().saturating_mul(2).saturating_add(64) {
        self.deadlines.retain(|(_, s, p)| self.pending.get(p).is_some_and(|&(_, cur)| cur == *s));
      }
      None
    }
    pub fn next_due(&mut self) -> Option<Instant> {
      while let Some((_, s, p)) = self.deadlines.front() {
        if self.pending.get(p).is_some_and(|&(_, cur)| cur == *s) {
          break;
        }
        self.deadlines.pop_front();
      }
      self.deadlines.front().map(|&(due, _, _)| due)
    }
    pub fn drain_due(&mut self, now: Instant, out: &mut Vec<(PathBuf, WatchEventKind)>) {
      while let Some(&(due, _, _)) = self.deadlines.front() {
        if due > now {
          break;
        }
        let (_, s, path) = self.deadlines.pop_front().unwrap();
        if self.pending.get(&path).is_some_and(|&(_, cur)| cur == s)
          && let Some((kind, _)) = self.pending.remove(&path)
        {
          out.push((path, kind));
        }
      }
      if self.pending.is_empty() {
        self.deadlines.clear();
        self.last_due = None;
      }
    }
  }

  #[derive(Default)]
  struct SymlinkAliases {
    by_target: BTreeMap<PathBuf, HashSet<PathBuf>>,
    by_link: BTreeMap<PathBuf, PathBuf>,
    watched: BTreeSet<PathBuf>,
  }
  impl SymlinkAliases {
    fn is_covered(&self, target: &Path) -> bool {
      target.ancestors().any(|a| self.watched.contains(a))
    }
    fn watch_if_needed(&mut self, root: &Path, target: &Path, nw: Option<&mut RecommendedWatcher>) -> bool {
      if target.starts_with(root) || self.is_covered(target) {
        return true;
      }
      nw.is_some_and(|w| {
        w.watch(target, RecursiveMode::Recursive).is_ok() && {
          self.watched.insert(target.to_path_buf());
          true
        }
      })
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
      let Some(old) = self.by_link.remove(link) else {
        return;
      };
      if !self.by_target.get_mut(&old).is_some_and(|ls| {
        ls.remove(link);
        ls.is_empty()
      }) {
        return;
      }
      self.by_target.remove(&old);
      if !self.watched.remove(&old) || old.ancestors().any(|a| self.by_target.contains_key(a)) {
        return;
      }
      let Some(nw) = nw else {
        return;
      };
      let _ = nw.unwatch(&old);
      evict_dir_subtree(&mut self.watched, &old);
      let mut desc: Vec<PathBuf> = self
        .by_target
        .range::<Path, _>((Bound::Included(old.as_path()), Bound::Unbounded))
        .take_while(|(r, _)| r.starts_with(&old))
        .filter(|(r, _)| !r.starts_with(root))
        .map(|(r, _)| r.clone())
        .collect();
      desc.sort_by_key(|p| p.components().count());
      for d in desc {
        if !self.is_covered(&d) && nw.watch(&d, RecursiveMode::Recursive).is_ok() {
          self.watched.insert(d);
        }
      }
    }
    fn remove_prefix(&mut self, root: &Path, dir: &Path, mut nw: Option<&mut RecommendedWatcher>) {
      let rem: Vec<PathBuf> = self.by_link.range::<Path, _>((Bound::Included(dir), Bound::Unbounded)).take_while(|(l, _)| l.starts_with(dir)).map(|(l, _)| l.clone()).collect();
      for link in rem {
        self.remove_link(root, &link, nw.as_deref_mut());
      }
    }
    fn prune_watched_target(&mut self, p: &Path, cp: Option<&Path>, mut nw: Option<&mut RecommendedWatcher>) {
      if self.watched.is_empty() {
        return;
      }
      let mut stale: Vec<PathBuf> = self.watched.range::<Path, _>((Bound::Included(p), Bound::Unbounded)).take_while(|w| w.starts_with(p)).cloned().collect();
      if let Some(c) = cp
        && c != p
      {
        stale.extend(self.watched.range::<Path, _>((Bound::Included(c), Bound::Unbounded)).take_while(|w| w.starts_with(c)).cloned());
      }
      for w in stale {
        if self.watched.remove(&w)
          && let Some(nw) = nw.as_deref_mut()
        {
          let _ = nw.unwatch(&w);
        }
      }
    }
    fn fanout(&self, cp: &Path, original: &Path, out: &mut Vec<PathBuf>) {
      let Some(parent) = cp.parent() else {
        return;
      };
      let mut seen: Option<HashSet<PathBuf>> = None;
      for anc in parent.ancestors() {
        let (Some(links), Ok(rel)) = (self.by_target.get(anc), cp.strip_prefix(anc)) else {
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
  fn path_url(p: &Path, is_dir: bool) -> Result<Url, ()> {
    if is_dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }
  }
  fn permits_dir(pol: Option<&FsPolicy>, dir: &Path) -> bool {
    pol.is_none_or(|p| Url::from_directory_path(dir).is_ok_and(|u| p.permits(&u, FsPermissionSet::WATCH)))
  }
  fn evict_dir_subtree(set: &mut BTreeSet<PathBuf>, dir: &Path) {
    let rem: Vec<PathBuf> = set.range::<Path, _>((Bound::Included(dir), Bound::Unbounded)).take_while(|d| d.starts_with(dir)).cloned().collect();
    for d in rem {
      set.remove(&d);
    }
  }
  fn scan_subdirs(root: &Path, start: &Path, pol: Option<&FsPolicy>, conf_dir: Option<&ConfinedDir>, known_dirs: &mut BTreeSet<PathBuf>) -> Vec<(PathBuf, PathBuf)> {
    let mut links = Vec::new();
    let cap = match conf_dir {
      Some(vd) => {
        let Ok(u) = Url::from_directory_path(&vd.root) else {
          return links;
        };
        let Ok(sr) = clean_rel(&vd.canon_root, start, &u).or_else(|_| clean_rel(&vd.root, start, &u)) else {
          return links;
        };
        Some((vd, sr))
      }
      None => None,
    };
    let mut stack = vec![(start.to_path_buf(), cap.as_ref().map(|(_, r)| r.clone()).unwrap_or_default())];
    while let Some((dir, rel)) = stack.pop() {
      let items: Vec<_> = if let Some((vd, _)) = cap {
        let Ok(rd) = (if rel.as_os_str().is_empty() { vd.dir.entries() } else { vd.dir.read_dir(&rel) }) else {
          continue;
        };
        rd.flatten().filter_map(|e| e.file_type().ok().map(|ft| (e.file_name(), ft.is_dir(), ft.is_symlink()))).collect()
      } else {
        let Ok(rd) = std::fs::read_dir(&dir) else {
          continue;
        };
        rd.flatten().filter_map(|e| e.file_type().ok().map(|ft| (e.file_name(), ft.is_dir(), ft.is_symlink()))).collect()
      };
      for (name, is_dir, is_sym) in items {
        let path = dir.join(&name);
        if is_dir && permits_dir(pol, &path) {
          known_dirs.insert(path.clone());
          stack.push((path, if cap.is_some() { rel.join(&name) } else { PathBuf::new() }));
        } else if is_sym && path.starts_with(root) {
          let canon = if let Some((vd, _)) = cap {
            Url::from_file_path(&path).ok().and_then(|u| {
              let rr = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, &rel.join(&name), false, &u, false).ok()?.0;
              let ok = if rr.as_os_str().is_empty() { vd.dir.dir_metadata() } else { vd.dir.metadata(&rr) }.is_ok_and(|m| m.is_dir());
              let c = vd.canon_root.join(&rr);
              (ok && permits_dir(pol, &c)).then_some(c)
            })
          } else {
            std::fs::canonicalize(&path).ok().filter(|c| permits_dir(pol, c) && std::fs::metadata(c).is_ok_and(|m| m.is_dir()))
          };
          if let Some(c) = canon {
            links.push((path, c));
          }
        }
      }
    }
    links
  }
  fn canonicalize_event_path(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.parent().and_then(|par| std::fs::canonicalize(par).ok()).zip(p.file_name()).map_or_else(|| p.to_path_buf(), |(par, n)| par.join(n)))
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
    let is_rem = matches!(kind, EventKind::Remove(RemoveKind::Folder | RemoveKind::Any) | EventKind::Modify(ModifyKind::Name(RenameMode::From)))
      || (matches!(kind, EventKind::Modify(ModifyKind::Name(RenameMode::Any | RenameMode::Both))) && !exists);
    if is_rem && (matches!(kind, EventKind::Remove(RemoveKind::Folder)) || was_dir) {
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
      (K::RemoveDir, K::Modify | K::Any) => K::RemoveDir,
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
    fserr(classify_notify_error(&err.kind), url, err.to_string()).with_cause(err)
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
    let mut conf_state = conf_root.as_ref().map(|rp| ConfinedRoot::open(rp, None, watcher.url(), Op::Other, false)).transpose()?;
    let resolved = match conf_state {
      Some(ref mut cs) => cs.resolve_path(&filename, watcher.url(), false)?.to_file_path().map_err(|()| FsError::invalid_path(Some(watcher.url().clone()), "invalid path"))?,
      None => filename,
    };
    let st = stat_sync(&resolved, conf_root.as_deref(), true, false, watcher.url())?;
    let is_file = st.entry_type == EntryType::File;
    if !is_file && st.entry_type != EntryType::Directory {
      return Err(FsError::not_supported(Some(watcher.url().clone()), "cannot watch non-regular path"));
    }
    let (root, target_file) = if is_file {
      let par = resolved.parent().ok_or_else(|| FsError::invalid_path(Some(watcher.url().clone()), "no parent"))?;
      (if conf_state.is_some() { par.to_path_buf() } else { std::fs::canonicalize(par).map_err(map_io)? }, resolved.file_name().map(OsStr::to_os_string))
    } else {
      (if conf_state.is_some() { resolved } else { std::fs::canonicalize(&resolved).map_err(map_io)? }, None)
    };
    let (filter, debounce) = (watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?, Duration::from_millis(watcher.options().debounce_ms.unwrap_or(50)));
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
    let (mut aliases, mut known_dirs) = (SymlinkAliases::default(), BTreeSet::new());
    if !is_file {
      let conf_dir = conf_state.as_mut().and_then(|cs| cs.refresh_dir(watcher.url()).ok().flatten());
      for (path, canon) in scan_subdirs(&root, &root, watcher.policy().map(Arc::as_ref), conf_dir.as_deref(), &mut known_dirs) {
        aliases.register(&root, path, canon, Some(&mut nw));
      }
    }
    let nw_slot = Arc::new(Mutex::new(Some(nw)));
    let (nw_w, weak, st_w) = (Arc::clone(&nw_slot), Arc::downgrade(&watcher), Arc::clone(&stop));
    std::thread::Builder::new()
      .name("cordis-fs-watcher".into())
      .spawn(move || {
        let (mut debouncer, mut candidates, mut ready) = (DebounceQueue::new(debounce, 16_384), Vec::new(), Vec::new());
        let mut handle_ev = |res: notify::Result<Event>, debouncer: &mut DebounceQueue| -> bool {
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
          let both_dst_is_dir =
            !is_file && matches!(ev.kind, EventKind::Modify(ModifyKind::Name(RenameMode::Both))) && ev.paths.get(1).is_some_and(|dst| std::fs::symlink_metadata(dst).is_ok_and(|dm| dm.is_dir()));
          for (idx, p) in ev.paths.into_iter().enumerate() {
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
            let (is_sym, is_rdir) = (m.as_ref().is_some_and(|m| m.file_type().is_symlink()), m.as_ref().is_some_and(|m| m.is_dir()));
            let is_dir = is_rdir || (is_sym && std::fs::metadata(&p).is_ok_and(|t| t.is_dir()));
            let is_both_src = idx == 0 && matches!(ev.kind, EventKind::Modify(ModifyKind::Name(RenameMode::Both)));
            let is_rem = matches!(ev.kind, EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(RenameMode::From)))
              || is_both_src
              || (matches!(ev.kind, EventKind::Modify(ModifyKind::Name(RenameMode::Any))) && m.is_none());
            let was_dir = !is_file && is_rem && (known_dirs.remove(&p) || (is_both_src && both_dst_is_dir));
            if !is_file && ((is_rem && (was_dir || matches!(ev.kind, EventKind::Remove(RemoveKind::Folder)))) || (!is_rem && m.is_some() && !is_rdir && known_dirs.remove(&p))) {
              evict_dir_subtree(&mut known_dirs, &p);
            }
            let ev_kind = if is_both_src { EventKind::Modify(ModifyKind::Name(RenameMode::From)) } else { ev.kind };
            let classified = classify_event_kind(&ev_kind, m.is_some(), is_dir, was_dir);
            let is_rem_dir = classified == Some(WatchEventKind::RemoveDir);
            let (cp, conf_dir_scan) = if let Some(ref mut cs) = conf_state {
              let cp = Url::from_file_path(&p).ok().and_then(|u| cs.resolve_path(&p, &u, true).ok()).and_then(|u| u.to_file_path().ok());
              (cp.clone(), (!is_file && cp.is_some()).then(|| cs.refresh_dir(w.url()).ok().flatten()).flatten())
            } else {
              ((pol.is_some() || (!is_file && (is_sym || !aliases.by_target.is_empty()))).then(|| canonicalize_event_path(&p)), None)
            };
            if (conf_state.is_some() && cp.is_none()) || pol.is_some_and(|pol| !path_url(cp.as_deref().unwrap_or(&p), is_dir || is_rem_dir).is_ok_and(|u| pol.permits(&u, FsPermissionSet::WATCH))) {
              if !is_file && aliases.by_link.contains_key(&p) {
                aliases.remove_link(&root, &p, lock(&nw_w).as_mut());
              }
              continue;
            }
            if !is_file && !is_rem && is_rdir {
              known_dirs.insert(p.clone());
              if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(RenameMode::To | RenameMode::Any | RenameMode::Both))) {
                let links = scan_subdirs(&root, &p, pol, conf_dir_scan.as_deref(), &mut known_dirs);
                if !links.is_empty() {
                  let mut g = lock(&nw_w);
                  for (l, c) in links {
                    aliases.register(&root, l, c, g.as_mut());
                  }
                }
              }
            }
            if !is_file {
              if is_rem && !p.starts_with(&root) {
                aliases.prune_watched_target(&p, cp.as_deref(), lock(&nw_w).as_mut());
              }
              let is_rem_pfx = is_rem_dir || is_both_src || matches!(ev.kind, EventKind::Remove(RemoveKind::Folder | RemoveKind::Any) | EventKind::Modify(ModifyKind::Name(RenameMode::From)));
              if is_rem_pfx && p.starts_with(&root) && !aliases.by_target.is_empty() {
                aliases.remove_prefix(&root, &p, lock(&nw_w).as_mut());
              } else if !is_rem && p.starts_with(&root) && is_sym && is_dir {
                let t = cp.clone().unwrap_or_else(|| canonicalize_event_path(&p));
                let need_nw = !t.starts_with(&root) || aliases.by_link.contains_key(&p);
                let mut g = need_nw.then(|| lock(&nw_w));
                aliases.register(&root, p.clone(), t, g.as_deref_mut().and_then(Option::as_mut));
              } else if aliases.by_link.contains_key(&p) {
                aliases.remove_link(&root, &p, lock(&nw_w).as_mut());
              }
            }
            let Some(k) = classified else {
              continue;
            };
            candidates.clear();
            if is_file || p.starts_with(&root) {
              candidates.push(p.clone());
            }
            if !is_file && !aliases.by_target.is_empty() {
              aliases.fanout(cp.as_deref().unwrap_or(&p), &p, &mut candidates);
            }
            for cand in candidates.drain(..) {
              if !is_file && let Some(ref f) = filter {
                let rel = cand.strip_prefix(&root).ok().and_then(|r| r.components().map(|c| c.as_os_str().to_str()).collect::<Option<Vec<_>>>()).filter(|v| !v.is_empty()).map(|v| v.join("/"));
                if !rel.is_some_and(|r| f.matches(&r, is_dir || k.is_dir())) {
                  continue;
                }
              }
              if let Some((ep, ek)) = debouncer.push(cand, k, now) {
                emit_one(&w, &ep, ek);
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
          let timeout = debouncer.next_due().map_or(Duration::from_millis(50), |t| t.saturating_duration_since(Instant::now()).min(Duration::from_millis(50)));
          match rx.recv_timeout(timeout) {
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Msg::Ev(res)) => {
              if !handle_ev(res, &mut debouncer) {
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
                    if !handle_ev(res, &mut debouncer) {
                      break 'outer;
                    }
                  }
                }
              }
            }
            Err(RecvTimeoutError::Timeout) => {}
          }
          if let Some(d) = debouncer.next_due()
            && Instant::now() >= d
          {
            let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
              break;
            };
            ready.clear();
            debouncer.drain_due(Instant::now(), &mut ready);
            for (p, k) in ready.drain(..) {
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

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub use imp::LocalFs;
