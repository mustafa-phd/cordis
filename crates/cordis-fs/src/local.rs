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
  use super::confine::parent_dir_or_dot;
  pub use cap_std::fs::Dir as CapDir;
  #[cfg(unix)]
  pub use cap_std::fs::MetadataExt as CapMetadataExt;
  #[cfg(any(unix, windows))]
  use cap_std::fs::OpenOptionsExt as _;
  use cap_std::{ambient_authority, fs::OpenOptions as CapOpenOptions};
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
    const EMPTY: Self = Self { read: false, write: false, append: false, create: false, create_new: false, truncate: false, mode: None };
    pub const fn read_only() -> Self {
      Self { read: true, ..Self::EMPTY }
    }
    pub const fn append_create() -> Self {
      Self { append: true, create: true, ..Self::EMPTY }
    }
    pub const fn write_create_new() -> Self {
      Self { write: true, create_new: true, ..Self::EMPTY }
    }
    pub const fn with_mode(mut self, mode: u32) -> Self {
      self.mode = Some(mode);
      self
    }
    #[cfg(feature = "local")]
    pub(super) fn to_std_options(self) -> std::fs::OpenOptions {
      #[cfg(unix)]
      use std::os::unix::fs::OpenOptionsExt as _;
      let mut o = std::fs::OpenOptions::new();
      o.read(self.read).write(self.write).append(self.append).create(!self.create_new && self.create).create_new(self.create_new).truncate(self.truncate);
      #[cfg(unix)]
      {
        o.custom_flags(libc::O_NONBLOCK);
        self.mode.into_iter().for_each(|m| _ = o.mode(m & 0o7777));
      }
      o
    }
    pub(super) fn to_cap_options(self, nofollow: bool) -> CapOpenOptions {
      let mut o = CapOpenOptions::new();
      o.read(self.read).write(self.write).append(self.append).create(!self.create_new && self.create).create_new(self.create_new).truncate(self.truncate);
      #[cfg(unix)]
      {
        o.custom_flags(if nofollow { libc::O_NOFOLLOW | libc::O_NONBLOCK } else { libc::O_NONBLOCK });
        self.mode.into_iter().for_each(|m| _ = o.mode(m & 0o7777));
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

  fn inv(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
  }
  fn require_non_empty_dir(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() { Err(inv("directory path cannot be empty")) } else { Ok(()) }
  }
  fn open_ambient_dir(path: &Path) -> io::Result<CapDir> {
    CapDir::open_ambient_dir(path, ambient_authority())
  }
  fn require_file_path(path: &Path, rel_only: bool) -> io::Result<()> {
    if rel_only && path.is_absolute() {
      return Err(inv(format!("relative path required, got {}", path.display())));
    }
    let b = path.as_os_str().as_encoded_bytes();
    let bad = b.is_empty()
      || b == b"."
      || b == b".."
      || b.ends_with(b"/")
      || b.ends_with(b"/.")
      || b.ends_with(b"/..")
      || (cfg!(windows) && (b.ends_with(b"\\") || b.ends_with(b"\\.") || b.ends_with(b"\\..")));
    if bad { Err(inv(format!("path {} has no file name", path.display()))) } else { Ok(()) }
  }
  fn split_comps(path: &Path) -> io::Result<(PathBuf, Vec<&OsStr>)> {
    let (mut base, mut comps) = (PathBuf::new(), Vec::new());
    for c in path.components() {
      match c {
        Component::Prefix(p) => base.push(p.as_os_str()),
        Component::RootDir => base.push(c.as_os_str()),
        Component::CurDir => {}
        Component::Normal(s) => comps.push(s),
        Component::ParentDir => return Err(inv(format!("parent traversal ('..') disallowed: {}", path.display()))),
      }
    }
    if base.as_os_str().is_empty() {
      base.push(".");
    }
    Ok((base, comps))
  }
  #[cfg(feature = "local")]
  pub(super) fn open_dir_hop(dir: &CapDir, name: &OsStr) -> io::Result<CapDir> {
    #[cfg(target_os = "linux")]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY);
      dir.open_with(name, &opts).map(|f| CapDir::from_std_file(f.into_std()))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
      dir.open_with(name, &opts).map(|f| CapDir::from_std_file(f.into_std()))
    }
    #[cfg(windows)]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
      let f = dir.open_with(name, &opts)?;
      let m = f.metadata()?;
      if m.file_type().is_symlink() {
        return Err(inv(format!("symlink directory rejected: {}", Path::new(name).display())));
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
  fn open_dir_step(dir: &CapDir, name: &OsStr) -> io::Result<CapDir> {
    #[cfg(unix)]
    {
      let mut opts = CapOpenOptions::new();
      opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
      match dir.open_with(name, &opts) {
        Ok(f) => Ok(CapDir::from_std_file(f.into_std())),
        Err(e) if e.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) => Err(io::Error::from_raw_os_error(libc::ELOOP)),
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
        return Err(inv(format!("symlink directory rejected: {}", Path::new(name).display())));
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
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
          let Some(mode_opt) = create else { return Err(e) };
          #[cfg(unix)]
          let res = {
            use cap_std::fs::DirBuilderExt as _;
            let mut b = cap_std::fs::DirBuilder::new();
            mode_opt.into_iter().for_each(|m| _ = b.mode(m & 0o7777));
            cur.create_dir_with(comp, &b)
          };
          #[cfg(not(unix))]
          let res = {
            let _ = mode_opt;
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
    if m.file_type().is_symlink() || !m.is_file() { Err(inv(format!("path {} is not a regular file", Path::new(name).display()))) } else { Ok(file) }
  }
  fn open_leaf_from(anchor: &CapDir, comps: &[&OsStr], path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
    let (&leaf, parents) = comps.split_last().ok_or_else(|| inv(format!("path {} has no file name", path.display())))?;
    match parents.split_first() {
      None => open_leaf_in_dir(anchor, leaf, opts),
      Some((&first, rest)) => open_leaf_in_dir(&walk_dirs(open_dir_step(anchor, first)?, rest, None)?, leaf, opts),
    }
  }
  fn open_ambient(path: &Path, create: Option<Option<u32>>) -> io::Result<CapDir> {
    require_non_empty_dir(path)?;
    let (base, comps) = split_comps(path)?;
    walk_dirs(open_ambient_dir(&base)?, &comps, create)
  }
  fn map_symlink_err(e: io::Error, path: &Path) -> io::Error {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ELOOP) {
      return inv(format!("symlink directory rejected: {}", path.display()));
    }
    let _ = path;
    e
  }
  pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
    open_ambient(path, None)
  }
  pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
    open_ambient(path, Some(mode))
  }
  pub fn open_file_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
    require_file_path(path, false)?;
    let (base, comps) = split_comps(path)?;
    open_leaf_from(&open_ambient_dir(&base)?, &comps, path, opts)
  }
  pub fn open_file_nofollow_in(base_dir: &Path, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
    open_file_nofollow_in_dir(&open_dir_nofollow(base_dir)?, rel_path, opts)
  }
  pub fn open_file_nofollow_in_dir(anchor: &CapDir, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
    require_file_path(rel_path, true)?;
    open_leaf_from(anchor, &split_comps(rel_path)?.1, rel_path, opts)
  }
  pub fn open_file_leaf_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
    require_file_path(path, false)?;
    let leaf = path.file_name().ok_or_else(|| inv(format!("path {} has no file name", path.display())))?;
    open_leaf_in_dir(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, opts)
  }
  pub fn open_dir_leaf_nofollow(path: &Path) -> io::Result<CapDir> {
    require_non_empty_dir(path)?;
    let Some(leaf) = path.file_name() else { return open_dir_nofollow(path) };
    open_dir_step(&open_ambient_dir(parent_dir_or_dot(path))?, leaf)
  }
  pub fn is_symlink_io_error(err: &io::Error, anchor: &CapDir, rel: &Path) -> bool {
    if err.kind() == io::ErrorKind::InvalidInput && err.to_string().contains("symlink") {
      return true;
    }
    let mut prefix = PathBuf::new();
    rel.components().any(|c| matches!(c, Component::Normal(s) if { prefix.push(s); anchor.symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink()) }))
  }
  pub fn create_dir_all_leaf_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
    require_non_empty_dir(path)?;
    let norm: PathBuf = path.components().collect();
    if !matches!(norm.components().next_back(), Some(Component::Normal(_))) {
      return open_ambient_dir(&norm);
    }
    let (mut cur, mut missing) = (norm.as_path(), Vec::new());
    let dir = loop {
      match cur.components().next_back() {
        Some(Component::Normal(name)) => (missing.push(name), cur = cur.parent().unwrap_or_else(|| Path::new(""))).0,
        Some(Component::CurDir) => cur = cur.parent().unwrap_or_else(|| Path::new("")),
        Some(Component::ParentDir) => return Err(inv(format!("parent traversal ('..') disallowed: {}", path.display()))),
        None | Some(Component::RootDir | Component::Prefix(_)) => break open_ambient_dir(if cur.as_os_str().is_empty() { Path::new(".") } else { cur })?,
      }
      match open_ambient_dir(if cur.as_os_str().is_empty() { Path::new(".") } else { cur }) {
        Ok(d) => break d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
        Err(e) => return Err(e),
      }
    };
    missing.reverse();
    walk_dirs(dir, &missing, Some(mode)).map_err(|e| map_symlink_err(e, path))
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
mod imp {
  use super::{
    safe_open::{SafeOpenOptions, open_dir_hop, open_dir_nofollow},
    watcher::watch_path,
  };
  use crate::{
    ATOMIC_RENAME_RETRIES, ATOMIC_TEMP_ATTEMPTS, BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode,
    FsProvider, FsResult, MAX_LINKS, OpContext, RangeCapability, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, Stats, SupportedOps, WatchDisposer, Watcher, WriteOptions, WriteResult,
    ensure, ensure_trailing_slash, fserr, next_temp_name, rename_retry_delay_ms, validate_atomic_target, validate_write_opts,
  };
  #[cfg(unix)]
  use cap_std::fs::MetadataExt as CapMetadataExt;
  use cap_std::{
    ambient_authority,
    fs::{Dir as CapDir, Metadata as CapMetadata, Permissions as CapPermissions},
  };
  use cordis_core::lock::{read, write};
  use futures_util::{StreamExt, stream};
  #[cfg(unix)]
  use std::os::unix::fs::{MetadataExt, PermissionsExt};
  use std::{
    collections::{HashMap, VecDeque},
    ffi::{OsStr, OsString},
    fs::Metadata,
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    ops::Deref,
    path::{Component, Path, PathBuf},
    sync::{
      Arc, RwLock,
      atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
  };
  use url::Url;

  const CHUNK: usize = 256 * 1024;
  const READ_BATCH_CHUNKS: usize = 4;
  const ROOT_CACHE_MAX: usize = 256;
  const READDIR_BATCH: usize = 256;

  pub(super) type RootCache = RwLock<HashMap<PathBuf, Arc<ConfinedDir>>>;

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
  fn denied(u: &Url, msg: &str) -> FsError {
    fserr(FsErrorCode::InterceptDenied, u, msg)
  }
  fn not_dir(u: &Url) -> FsError {
    fserr(FsErrorCode::NotADirectory, u, "expected dir")
  }
  fn is_dir_err(u: &Url) -> FsError {
    fserr(FsErrorCode::IsADirectory, u, "is a directory")
  }
  fn inv(u: &Url, msg: &str) -> FsError {
    fserr(FsErrorCode::InvalidPath, u, msg)
  }
  fn mismatch(u: &Url, exp: &str, found: &str) -> FsError {
    fserr(FsErrorCode::VersionMismatch, u, format!("version mismatch: expected {exp:?}, found {found}"))
  }
  fn err_for(conf: bool, e: io::Error, u: &Url, op: Op) -> FsError {
    if conf && is_escape_err(&e) { denied(u, "confinement blocked").with_cause(e) } else { io_err(e, u, op) }
  }
  fn map_open_err(e: io::Error, u: &Url, op: Op, im: Option<&str>, conf: bool) -> FsError {
    match (im, e.kind()) {
      _ if conf && is_escape_err(&e) => denied(u, "confinement blocked").with_cause(e),
      (Some(exp), ErrorKind::NotFound) => mismatch(u, exp, "no entry").with_cause(e),
      (Some(exp), ErrorKind::IsADirectory) => mismatch(u, exp, "a directory").with_cause(e),
      _ => io_err(e, u, op),
    }
  }
  fn has_trailing_sep(s: &str) -> bool {
    s.ends_with('/') || (cfg!(windows) && s.ends_with('\\'))
  }
  fn to_path(url: &Url) -> FsResult<(PathBuf, bool)> {
    ensure(url.scheme() == "file", || inv(url, "expected file URL"))?;
    let p = url.to_file_path().map_err(|()| inv(url, "invalid file URL"))?;
    let b = p.as_os_str().as_encoded_bytes();
    let trail = (b.ends_with(b"/") || (cfg!(windows) && b.ends_with(b"\\"))) && p.parent().is_some();
    Ok((p, trail))
  }
  fn to_entry(p: &Path) -> std::borrow::Cow<'_, Path> {
    let b = p.as_os_str().as_encoded_bytes();
    if !(b.ends_with(b"/") || (cfg!(windows) && b.ends_with(b"\\"))) {
      return std::borrow::Cow::Borrowed(p);
    }
    let s = p.as_os_str().to_string_lossy();
    let t = if cfg!(windows) { s.trim_end_matches(['/', '\\']) } else { s.trim_end_matches('/') };
    if t.is_empty() || t.len() == s.len() || (cfg!(windows) && t.ends_with(':')) { std::borrow::Cow::Borrowed(p) } else { std::borrow::Cow::Owned(PathBuf::from(t)) }
  }
  fn to_entry_owned(p: PathBuf) -> PathBuf {
    match to_entry(&p) {
      std::borrow::Cow::Borrowed(_) => p,
      std::borrow::Cow::Owned(owned) => owned,
    }
  }
  fn assert_file(trail: bool, u: &Url) -> FsResult<()> {
    if trail { Err(is_dir_err(u)) } else { Ok(()) }
  }
  fn decode_os(s: &OsStr, u: &Url) -> FsResult<String> {
    s.to_str().map(str::to_owned).ok_or_else(|| inv(u, "non-UTF-8 path"))
  }
  fn path_to_url(p: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
    let mut u = (if dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }).map_err(|()| inv(orig, "invalid path"))?;
    if dir {
      ensure_trailing_slash(&mut u);
    }
    Ok(u)
  }
  fn entry_type_of(f: bool, d: bool, s: bool) -> EntryType {
    match (f, d, s) {
      (true, _, _) => EntryType::File,
      (_, true, _) => EntryType::Directory,
      (_, _, true) => EntryType::Symlink,
      _ => EntryType::Other,
    }
  }
  fn version_str(len: u64, modified: Option<SystemTime>, di: Option<(u64, u64)>) -> String {
    let mt = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    match di {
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
  macro_rules! meta_to_stats {
    ($m:expr, $mod:expr) => {{
      let (m, ft) = ($m, $m.file_type());
      #[cfg(unix)]
      let (mode, di) = (m.mode() & 0o7777, Some((m.dev(), m.ino())));
      #[cfg(not(unix))]
      let (mode, di) = (if m.permissions().readonly() { 0o444 } else { 0o666 }, None);
      build_stats(entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink()), m.len(), $mod, mode, di)
    }};
  }
  fn std_to_stats(m: &Metadata) -> Stats {
    meta_to_stats!(m, m.modified().ok())
  }
  fn cap_to_stats(m: &CapMetadata) -> Stats {
    meta_to_stats!(m, m.modified().ok().map(cap_std::time::SystemTime::into_std))
  }
  fn cap_meta(dir: &CapDir, rel: &Path, follow: bool) -> io::Result<CapMetadata> {
    if rel.as_os_str().is_empty() {
      dir.dir_metadata()
    } else if follow {
      dir.metadata(rel)
    } else {
      dir.symlink_metadata(rel)
    }
  }
  async fn spawn_fs<T: Send + 'static>(f: impl FnOnce() -> FsResult<T> + Send + 'static) -> FsResult<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| FsError::new(FsErrorCode::Unknown, None, format!("task failed: {e}")))?
  }
  pub(super) fn clean_rel(root: &Path, path: &Path, url: &Url) -> FsResult<PathBuf> {
    path.strip_prefix(root).ok().and_then(super::confine::normalize_confined_rel_path).ok_or_else(|| denied(url, "escapes confinement"))
  }

  // Canonical confinement layer backed by `safe_open::open_dir_nofollow`.

  #[cfg(unix)]
  fn verify_dir_identity(dir: &CapDir, canon: &Path, url: &Url, op: Op, msg: &str) -> FsResult<(u64, u64)> {
    let (dm, cm) = (dir.dir_metadata().map_err(|e| err_for(true, e, url, op))?, std::fs::symlink_metadata(canon).map_err(|e| err_for(true, e, url, op))?);
    ensure((dm.dev(), dm.ino()) == (cm.dev(), cm.ino()), || denied(url, msg))?;
    Ok((dm.dev(), dm.ino()))
  }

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
      let dir = open_dir_nofollow(root).map_err(|e| err_for(true, e, url, op))?;
      let canon_root = std::fs::canonicalize(root).map_err(|e| err_for(true, e, url, op))?;
      #[cfg(unix)]
      let dev_ino = verify_dir_identity(&dir, &canon_root, url, op, "confinement root changed")?;
      Ok(Self {
        root: root.to_path_buf(),
        canon_root,
        dir,
        #[cfg(unix)]
        dev_ino,
      })
    }
    pub(super) fn rel_for(&self, p: &Path, url: &Url) -> FsResult<PathBuf> {
      let entry = to_entry(p);
      clean_rel(&self.canon_root, &entry, url).or_else(|_| clean_rel(&self.root, &entry, url))
    }
    fn is_still_valid(&self) -> bool {
      std::fs::symlink_metadata(&self.root).is_ok_and(|m| {
        #[cfg(unix)]
        let ok = (m.dev(), m.ino()) == self.dev_ino;
        #[cfg(not(unix))]
        let ok = std::fs::canonicalize(&self.root).ok().as_deref() == Some(self.canon_root.as_path());
        !m.file_type().is_symlink() && m.is_dir() && ok
      })
    }
    fn resolve_rel(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
      resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)
    }
    fn resolve_parent_leaf(&self, rel: &Path, url: &Url, deep_missing: bool, decode: bool) -> FsResult<PathBuf> {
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
  fn get_or_open_root(cache: Option<&RootCache>, root: &Path, url: &Url, op: Op) -> FsResult<Arc<ConfinedDir>> {
    if let Some(c) = cache
      && let Some(vd) = read(c).get(root).cloned()
    {
      return Ok(vd);
    }
    match ConfinedDir::open(root, url, op) {
      Ok(vd) => {
        let arc = Arc::new(vd);
        if let Some(c) = cache {
          let mut map = write(c);
          if map.len() >= ROOT_CACHE_MAX
            && !map.contains_key(root)
            && let Some(evict) = map.keys().next().cloned()
          {
            map.remove(&evict);
          }
          map.insert(root.to_path_buf(), Arc::clone(&arc));
        }
        Ok(arc)
      }
      Err(e) => {
        if let Some(c) = cache
          && read(c).contains_key(root)
        {
          write(c).remove(root);
        }
        Err(e)
      }
    }
  }
  fn open_parent_nofollow<'a>(root: &'a Path, url: &Url, op: Op) -> FsResult<(CapDir, OsString, &'a Path)> {
    let (par, name) = (root.parent().ok_or_else(|| denied(url, "no parent"))?, root.file_name().ok_or_else(|| denied(url, "no filename"))?);
    let dir = open_dir_nofollow(par).map_err(|e| err_for(true, e, url, op))?;
    ensure(!dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "confinement root is symlink"))?;
    Ok((dir, name.to_os_string(), par))
  }

  pub(super) enum ConfinedRoot {
    Dir(Arc<ConfinedDir>),
    File { root: PathBuf, dir: CapDir, name: OsString, canon_path: PathBuf },
  }
  impl ConfinedRoot {
    pub(super) fn open(root: &Path, cache: Option<&RootCache>, url: &Url, op: Op, allow_missing: bool) -> FsResult<Self> {
      match get_or_open_root(cache, root, url, op) {
        Ok(vd) => Ok(Self::Dir(vd)),
        Err(e) if (e.code == FsErrorCode::NotADirectory || (allow_missing && e.code == FsErrorCode::NotFound)) && root.parent().is_some() && root.file_name().is_some() => {
          let (dir, name, par) = open_parent_nofollow(root, url, op)?;
          let mut canon_path = std::fs::canonicalize(par).map_err(|e| err_for(true, e, url, op))?;
          #[cfg(unix)]
          verify_dir_identity(&dir, &canon_path, url, op, "confinement parent changed")?;
          canon_path.push(decode_os(&name, url)?);
          Ok(Self::File { root: root.to_path_buf(), dir, name, canon_path })
        }
        Err(e) => Err(e),
      }
    }
    pub(super) fn refresh_dir(&mut self, url: &Url) -> FsResult<Option<Arc<ConfinedDir>>> {
      let Self::Dir(vd) = self else { return Ok(None) };
      if !vd.is_still_valid() {
        *vd = Arc::new(ConfinedDir::open(&vd.root, url, Op::Other)?);
      }
      Ok(Some(Arc::clone(vd)))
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
        Self::File { root, dir, name, canon_path } => (p == root || p == canon_path).then(|| dir.symlink_metadata(name).ok()).flatten()?,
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
        Self::File { root, dir, name, canon_path } => (p == root || p == canon_path) && dir.metadata(name).is_ok_and(|m| m.is_dir()),
      }
    }
    pub(super) fn resolve_path_buf(&self, p: &Path, url: &Url, deep_missing: bool) -> FsResult<PathBuf> {
      match self {
        Self::Dir(vd) => Ok(vd.canon_root.join(vd.resolve_rel(&vd.rel_for(p, url)?, false, url, deep_missing)?.0)),
        Self::File { root, .. } => resolve_realpath_sync(p, false, Some(root), None, url, deep_missing).and_then(|u| u.to_file_path().map_err(|()| inv(url, "invalid path"))),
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

  enum Target<'a> {
    Confined { handle: CapHandle, rel: PathBuf, is_root: bool },
    Ambient(&'a Path),
  }
  impl<'a> Target<'a> {
    fn open(path: &'a Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Self> {
      let Some(rp) = root else { return Ok(Self::Ambient(path)) };
      let rel = clean_rel(rp, path, url)?;
      if rel.as_os_str().is_empty() {
        if parent_for_root && rp.parent().is_some() && rp.file_name().is_some() {
          let (dir, name, _) = open_parent_nofollow(rp, url, op)?;
          return Ok(Self::Confined { handle: CapHandle::Owned(dir), rel: PathBuf::from(name), is_root: false });
        }
        return match ConfinedRoot::open(rp, cache, url, op, allow_missing_root)? {
          ConfinedRoot::Dir(vd) => Ok(Self::Confined { handle: CapHandle::Cached(vd), rel: PathBuf::from("."), is_root: true }),
          ConfinedRoot::File { dir, name, .. } => Ok(Self::Confined { handle: CapHandle::Owned(dir), rel: PathBuf::from(name), is_root: false }),
        };
      }
      let handle = match cache {
        Some(_) => CapHandle::Cached(get_or_open_root(cache, rp, url, op)?),
        None => CapHandle::Owned(open_dir_nofollow(rp).map_err(|e| err_for(true, e, url, op))?),
      };
      Ok(Self::Confined { handle, rel, is_root: false })
    }
    fn open_ambient_entry(path: &'a Path, url: &Url, op: Op) -> FsResult<Self> {
      let (par, name) =
        (path.parent().ok_or_else(|| fserr(FsErrorCode::PermissionDenied, url, "no parent"))?, path.file_name().ok_or_else(|| fserr(FsErrorCode::PermissionDenied, url, "no filename"))?);
      Ok(Self::Confined { handle: CapHandle::Owned(CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| io_err(e, url, op))?), rel: PathBuf::from(name), is_root: false })
    }
    fn open_entry(path: &'a Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, allow_missing: bool) -> FsResult<Self> {
      if root.is_some() { Self::open(path, root, cache, url, op, true, allow_missing) } else { Self::open_ambient_entry(path, url, op) }
    }
    fn open_confined_pair(src: (&'a Path, Option<&Path>, &Url), dst: (&'a Path, Option<&Path>, &Url), cache: Option<&RootCache>, op: Op, allow_missing_dst: bool) -> FsResult<(Self, Self)> {
      Ok((Self::open_entry(src.0, src.1, cache, src.2, op, false)?, Self::open_entry(dst.0, dst.1, cache, dst.2, op, allow_missing_dst)?))
    }
    fn run_pair<T>(src: &mut Self, dst: &mut Self, su: &Url, du: &Url, mut f: impl FnMut(&CapDir, &Path, &CapDir, &Path) -> io::Result<T>) -> FsResult<io::Result<T>> {
      Self::retry_pair_io(src, dst, su, du, |s, d| match (s, d) {
        (Self::Confined { handle: sh, rel: sr, .. }, Self::Confined { handle: dh, rel: dr, .. }) => f(sh, sr, dh, dr),
        _ => unreachable!(),
      })
    }
    fn is_confined(&self) -> bool {
      matches!(self, Self::Confined { .. })
    }
    fn map_err(&self, err: io::Error, url: &Url, op: Op) -> FsError {
      err_for(self.is_confined(), err, url, op)
    }
    fn resolve_on_escape(&mut self, follow: bool, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<bool> {
      let Self::Confined { handle: CapHandle::Cached(vd), rel, is_root: is_root @ false } = self else { return Ok(false) };
      let resolved = if !follow { vd.resolve_parent_leaf(rel, url, true, false)? } else { vd.resolve_rel(rel, trailing, url, deep_missing)?.0 };
      if resolved == *rel {
        return Ok(false);
      }
      if resolved.as_os_str().is_empty() {
        (*rel, *is_root) = (PathBuf::from("."), true)
      } else {
        *rel = resolved
      }
      Ok(true)
    }
    fn retry_io<T>(&mut self, follow: bool, trail: bool, url: &Url, deep_missing: bool, mut f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<io::Result<T>> {
      match f(self) {
        Err(e) if self.is_confined() && is_escape_err(&e) && self.resolve_on_escape(follow, trail, url, deep_missing)? => Ok(f(self)),
        other => Ok(other),
      }
    }
    fn retry_pair_io<T>(src: &mut Self, dst: &mut Self, su: &Url, du: &Url, mut f: impl FnMut(&Self, &Self) -> io::Result<T>) -> FsResult<io::Result<T>> {
      match f(src, dst) {
        Err(e) if (src.is_confined() || dst.is_confined()) && is_escape_err(&e) => {
          let (sc, dc) = (src.resolve_on_escape(false, false, su, false)?, dst.resolve_on_escape(false, false, du, false)?);
          if sc || dc { Ok(f(src, dst)) } else { Ok(Err(e)) }
        }
        other => Ok(other),
      }
    }
    fn stat_raw(&self, follow: bool) -> io::Result<Stats> {
      match self {
        Self::Confined { handle, rel, is_root } => Ok(cap_to_stats(&cap_meta(handle, if *is_root { Path::new("") } else { rel }, follow)?)),
        Self::Ambient(p) => Ok(std_to_stats(&if follow { std::fs::metadata(p) } else { std::fs::symlink_metadata(p) }?)),
      }
    }
    fn open_file(&self, s: SafeOpenOptions) -> io::Result<std::fs::File> {
      match self {
        Self::Confined { handle, rel, .. } => handle.open_with(rel, &s.to_cap_options(false)).map(cap_std::fs::File::into_std),
        Self::Ambient(p) => s.to_std_options().open(p),
      }
    }
    fn set_permissions(&self, mode: u32) -> io::Result<()> {
      #[cfg(unix)]
      let std_p = std::fs::Permissions::from_mode(mode & 0o7777);
      match self {
        Self::Confined { handle, rel, .. } => {
          #[cfg(unix)]
          let perms = CapPermissions::from_std(std_p);
          #[cfg(not(unix))]
          let perms = {
            let mut p = handle.metadata(rel)?.permissions();
            p.set_readonly((mode & 0o222) == 0);
            p
          };
          handle.set_permissions(rel, perms)
        }
        Self::Ambient(p) => {
          #[cfg(unix)]
          let perms = std_p;
          #[cfg(not(unix))]
          let perms = {
            let mut perms = std::fs::metadata(p)?.permissions();
            perms.set_readonly((mode & 0o222) == 0);
            perms
          };
          std::fs::set_permissions(p, perms)
        }
      }
    }
    fn create_dir(&self, recursive: bool) -> io::Result<()> {
      match (self, recursive) {
        (Self::Confined { handle, rel, .. }, true) => handle.create_dir_all(rel),
        (Self::Confined { handle, rel, .. }, false) => handle.create_dir(rel),
        (Self::Ambient(p), true) => std::fs::create_dir_all(p),
        (Self::Ambient(p), false) => std::fs::create_dir(p),
      }
    }
    fn remove(&self, is_dir: bool, recursive: bool) -> io::Result<()> {
      match (self, is_dir, recursive) {
        (Self::Confined { handle, rel, .. }, false, _) => handle.remove_file(rel),
        (Self::Confined { handle, rel, .. }, true, true) => handle.remove_dir_all(rel),
        (Self::Confined { handle, rel, .. }, true, false) => handle.remove_dir(rel),
        (Self::Ambient(p), false, _) => std::fs::remove_file(p),
        (Self::Ambient(p), true, true) => std::fs::remove_dir_all(p),
        (Self::Ambient(p), true, false) => std::fs::remove_dir(p),
      }
    }
    fn read_dir(&self) -> io::Result<DirIter> {
      match self {
        Self::Confined { handle, rel, is_root } => (if *is_root { handle.entries() } else { handle.read_dir(rel) }).map(DirIter::Confined),
        Self::Ambient(p) => std::fs::read_dir(p).map(DirIter::Ambient),
      }
    }
    fn require_dir_if(&self, trail: bool, retry: bool, url: &Url, op: Op) -> FsResult<()> {
      if !trail {
        return Ok(());
      }
      let st = match self.stat_raw(true) {
        Ok(st) => st,
        Err(e) if retry && is_escape_err(&e) => {
          let Self::Confined { handle: CapHandle::Cached(vd), rel, is_root: false } = self else { return Err(self.map_err(e, url, op)) };
          let resolved = vd.resolve_rel(rel, true, url, false)?.0;
          cap_to_stats(&cap_meta(&vd.dir, &resolved, true).map_err(|err| self.map_err(err, url, op))?)
        }
        Err(e) => return Err(self.map_err(e, url, op)),
      };
      ensure_dir_stats(&st, true, url)
    }
  }
  fn ensure_dir_stats(st: &Stats, trail: bool, url: &Url) -> FsResult<()> {
    if trail && st.entry_type != EntryType::Directory { Err(not_dir(url)) } else { Ok(()) }
  }
  fn check_preopen_type(is_file: bool, is_dir: bool, url: &Url, im: Option<&str>) -> FsResult<()> {
    match (im, is_file, is_dir) {
      (Some(exp), false, _) => Err(mismatch(url, exp, if is_dir { "a directory" } else { "other type" })),
      (None, _, true) => Err(is_dir_err(url)),
      (None, false, false) => Err(fserr(FsErrorCode::NotSupported, url, "non-regular file")),
      _ => Ok(()),
    }
  }
  fn open_local(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, s: SafeOpenOptions, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
    let mut target = Target::open(path, root, cache, url, op, false, s.create || s.create_new).map_err(|e| match im {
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
      Err(e) if target.is_confined() && is_escape_err(&e) => return Err(err_for(true, e, url, op)),
      Err(_) => {}
    }
    let is_conf = target.is_confined();
    let file = match target.retry_io(true, false, url, s.create || s.create_new, |t| t.open_file(s))? {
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
          return Err(err_for(true, se, url, op));
        }
        return Err(map_open_err(e, url, op, im, is_conf));
      }
    };
    let meta = file.metadata().map_err(|e| io_err(e, url, op))?;
    check_preopen_type(meta.is_file(), meta.is_dir(), url, im)?;
    if let Some(exp) = im {
      let ver = to_version(&meta);
      ensure(ver == exp, || mismatch(url, exp, &format!("version {ver:?}")))?;
    }
    Ok((file, meta))
  }
  pub(super) fn stat_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
    let (mut target, fl) = (Target::open(path, root, cache, url, Op::Other, false, false)?, follow || trail);
    let st = target.retry_io(fl, trail, url, false, |t| t.stat_raw(fl))?.map_err(|e| target.map_err(e, url, Op::Other))?;
    ensure_dir_stats(&st, trail, url).map(|()| st)
  }
  fn ms_to_system_time(ms: i64, url: &Url) -> FsResult<SystemTime> {
    let dur = std::time::Duration::from_millis(ms.unsigned_abs());
    (if ms >= 0 { UNIX_EPOCH.checked_add(dur) } else { UNIX_EPOCH.checked_sub(dur) }).ok_or_else(|| inv(url, &format!("timestamp out of range: {ms}")))
  }
  fn unlink_if_inode(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, dev_ino: (u64, u64), url: &Url) {
    let Ok(mut target) = Target::open(path, root, cache, url, Op::DirMut, true, false) else { return };
    #[cfg(unix)]
    if !target.retry_io(false, false, url, false, |t| t.stat_raw(false)).ok().and_then(Result::ok).is_some_and(|s| s.dev == Some(dev_ino.0) && s.ino == Some(dev_ino.1)) {
      return;
    }
    #[cfg(not(unix))]
    let _ = dev_ino;
    let _ = target.retry_io(false, false, url, false, |t| t.remove(false, false));
  }
  fn walk_missing_ancestors<'a>(start: &'a Path, url: &Url) -> FsResult<(&'a Path, Vec<&'a OsStr>)> {
    let (mut cur, mut missing) = (start, Vec::new());
    while let Err(err) = std::fs::symlink_metadata(cur) {
      ensure(err.kind() == ErrorKind::NotFound, || err_for(true, err, url, Op::Other))?;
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
    let dir = match get_or_open_root(cache, rp, url, Op::Other) {
      Ok(_) if rel.as_os_str().is_empty() => return ensure(recursive, || fserr(FsErrorCode::AlreadyExists, url, "already exists")),
      Ok(d) => CapHandle::Cached(d),
      Err(e) if e.code == FsErrorCode::NotFound && (recursive || rel.as_os_str().is_empty()) => {
        let (cur, missing) = walk_missing_ancestors(rp, url)?;
        ensure(recursive || missing.len() <= 1, || fserr(FsErrorCode::NotFound, url, "parent not found"))?;
        if !missing.is_empty() {
          let (base_dir, sub) = (open_dir_nofollow(cur).map_err(|e| err_for(true, e, url, Op::Other))?, missing.into_iter().rev().collect::<PathBuf>());
          match if recursive { base_dir.create_dir_all(&sub) } else { base_dir.create_dir(&sub) } {
            Ok(()) => {}
            Err(e) if recursive && e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(err_for(true, e, url, Op::Other)),
          }
        }
        let d = CapHandle::Cached(get_or_open_root(cache, rp, url, Op::Other)?);
        if rel.as_os_str().is_empty() {
          return Ok(());
        }
        d
      }
      Err(e) => return Err(e),
    };
    let mut target = Target::Confined { handle: dir, rel, is_root: false };
    target.retry_io(true, false, url, recursive, |t| t.create_dir(recursive))?.map_err(|e| target.map_err(e, url, Op::Other))
  }
  fn rename_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, require_dir: bool) -> FsResult<()> {
    let mut pair = (src.1.is_some() || dst.1.is_some()).then(|| Target::open_confined_pair(src, dst, cache, Op::DirMut, true)).transpose()?;
    if let Some((ref sc, _)) = pair
      && src.1.is_some()
    {
      sc.require_dir_if(require_dir, true, src.2, Op::DirMut)?;
    } else {
      Target::Ambient(src.0).require_dir_if(require_dir, false, src.2, Op::DirMut)?;
    }
    match pair {
      Some((ref mut sc, ref mut dc)) => {
        Target::run_pair(sc, dc, src.2, dst.2, |sh, sr, dh, dr| sh.rename(sr, dh, dr))?.map_err(|e| err_for(true, e, src.2, Op::DirMut))?;
        if let Some(c) = cache
          && let Some(rp) = src.1
          && src.0 == rp
          && read(c).contains_key(rp)
        {
          write(c).remove(rp);
        }
        Ok(())
      }
      None => std::fs::rename(src.0, dst.0).map_err(|e| io_err(e, src.2, Op::DirMut)),
    }
  }
  fn copy_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, opts: CopyOptions) -> FsResult<u64> {
    let (mut r, sm) = open_local(src.0, src.1, cache, src.2, Op::Read, SafeOpenOptions::read_only(), None)?;
    let spec = SafeOpenOptions { write: true, create: opts.force, create_new: !opts.force, ..Default::default() };
    let (mut w, dm) = match open_local(dst.0, dst.1, cache, dst.2, Op::Mut, spec, None) {
      Ok(pair) => pair,
      Err(e) if !opts.force && e.code == FsErrorCode::AlreadyExists => {
        match stat_sync(dst.0, dst.1, cache, false, false, dst.2) {
          Ok(st) if st.entry_type == EntryType::Directory => return Err(is_dir_err(dst.2)),
          Err(se) if se.code == FsErrorCode::InterceptDenied => return Err(se),
          _ => {}
        }
        return if opts.error_on_exist { Err(e) } else { Ok(0) };
      }
      Err(e) => return Err(e),
    };
    #[cfg(unix)]
    if sm.dev() == dm.dev() && sm.ino() == dm.ino() {
      return Ok(sm.len());
    }
    #[cfg(not(unix))]
    {
      let _ = dm;
      if let (Ok(sc), Ok(dc)) = (std::fs::canonicalize(src.0), std::fs::canonicalize(dst.0))
        && sc == dc
      {
        return Ok(sm.len());
      }
    }
    let created = (!opts.force).then(|| dev_ino_of(&dm));
    let res = (|| -> FsResult<u64> {
      let map = |e| err_for(dst.1.is_some(), e, dst.2, Op::Mut);
      if opts.force {
        w.set_len(0).map_err(map)?;
      }
      let n = io::copy(&mut r, &mut w).map_err(map)?;
      w.set_permissions(sm.permissions()).map_err(map)?;
      Ok(n)
    })();
    drop(w);
    if res.is_err()
      && let Some(di) = created
    {
      unlink_if_inode(dst.0, dst.1, cache, di, dst.2);
    }
    res
  }
  fn hard_link_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>) -> FsResult<()> {
    let confined = src.1.is_some() || dst.1.is_some();
    let map_hl = |e: io::Error, is_dir: bool| {
      if is_dir && e.kind() == ErrorKind::PermissionDenied {
        return is_dir_err(src.2);
      }
      let u = if e.kind() == ErrorKind::AlreadyExists { dst.2 } else { src.2 };
      err_for(confined, e, u, Op::Mut)
    };
    if confined {
      let (mut sc, mut dc) = Target::open_confined_pair(src, dst, cache, Op::Mut, false)?;
      return Target::run_pair(&mut sc, &mut dc, src.2, dst.2, |sh, sr, dh, dr| sh.hard_link(sr, dh, dr))?
        .map_err(|e| map_hl(e, sc.stat_raw(false).is_ok_and(|s| s.entry_type == EntryType::Directory)));
    }
    std::fs::hard_link(src.0, dst.0).map_err(|e| map_hl(e, std::fs::symlink_metadata(src.0).is_ok_and(|m| m.is_dir())))
  }
  fn validate_symlink_target_confined(root: &Path, canon_root: &Path, link_rel: &Path, target: &str, url: &Url) -> FsResult<()> {
    let (deny, t) = (|| denied(url, "symlink escapes confinement"), Path::new(target));
    let (mut depth, comps_path): (usize, PathBuf) = if t.is_absolute() {
      (0, t.strip_prefix(canon_root).or_else(|_| t.strip_prefix(root)).map_err(|_| deny())?.to_path_buf())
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
  fn resolve_symlink_parent(handle: CapHandle, root: &Path, rel: &Path, is_root: bool, url: &Url, op: Op) -> FsResult<(CapHandle, OsString, PathBuf, PathBuf)> {
    ensure(!is_root, || inv(url, "cannot operate on confinement root"))?;
    let leaf = rel.file_name().filter(|n| !n.is_empty()).ok_or_else(|| inv(url, "no filename"))?.to_os_string();
    let canon_root = match &handle {
      CapHandle::Cached(vd) => vd.canon_root.clone(),
      CapHandle::Owned(_) => std::fs::canonicalize(root).map_err(|e| err_for(true, e, url, op))?,
    };
    let par = rel.parent().unwrap_or_else(|| Path::new(""));
    let par_rel = if par.as_os_str().is_empty() { PathBuf::new() } else { resolve_rel_in_dir(&handle, root, &canon_root, par, true, url, false)?.0 };
    let canon_rel = par_rel.join(&leaf);
    let par_handle = if par_rel.as_os_str().is_empty() { handle } else { CapHandle::Owned(handle.open_dir(&par_rel).map_err(|e| err_for(true, e, url, op))?) };
    Ok((par_handle, leaf, canon_rel, canon_root))
  }
  fn symlink_sync(target: &str, link: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
    match Target::open(link, root, cache, url, Op::Mut, false, false)? {
      Target::Confined { handle, rel, is_root } => {
        let rp = root.ok_or_else(|| denied(url, "missing confinement root"))?;
        let (ph, leaf, crel, croot) = resolve_symlink_parent(handle, rp, &rel, is_root, url, Op::Mut)?;
        validate_symlink_target_confined(rp, &croot, &crel, target, url)?;
        #[cfg(not(windows))]
        let res = ph.symlink_contents(target, &leaf);
        #[cfg(windows)]
        let res = if ph.metadata(target).is_ok_and(|m| m.is_dir()) { ph.symlink_dir(target, &leaf) } else { ph.symlink_file(target, &leaf) };
        res.map_err(|e| err_for(true, e, url, Op::Mut))
      }
      Target::Ambient(p) => {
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
    match Target::open(path, root, cache, url, Op::Read, false, false)? {
      Target::Confined { handle, rel, is_root } => {
        let rp = root.ok_or_else(|| denied(url, "missing confinement root"))?;
        let (ph, leaf, crel, croot) = resolve_symlink_parent(handle, rp, &rel, is_root, url, Op::Read)?;
        let s = decode_os(ph.read_link_contents(&leaf).map_err(|e| err_for(true, e, url, Op::Read))?.as_os_str(), url)?;
        validate_symlink_target_confined(rp, &croot, &crel, &s, url)?;
        Ok(s)
      }
      Target::Ambient(p) => decode_os(std::fs::read_link(p).map_err(|e| io_err(e, url, Op::Read))?.as_os_str(), url),
    }
  }
  pub(super) enum DirIter {
    Confined(cap_std::fs::ReadDir),
    Ambient(std::fs::ReadDir),
  }
  impl DirIter {
    pub(super) fn next_raw(&mut self) -> Option<io::Result<(OsString, bool, bool, bool)>> {
      macro_rules! step {
        ($rd:expr) => {
          $rd.next()?.and_then(|e| {
            let ft = e.file_type()?;
            Ok((e.file_name(), ft.is_file(), ft.is_dir(), ft.is_symlink()))
          })
        };
      }
      Some(match self {
        Self::Confined(rd) => step!(rd),
        Self::Ambient(rd) => step!(rd),
      })
    }
    pub(super) fn next_ok(&mut self) -> Option<(OsString, bool, bool, bool)> {
      loop {
        if let Ok(item) = self.next_raw()? {
          return Some(item);
        }
      }
    }
  }
  fn read_dir_batch(iter: &mut DirIter, url: &Url, limit: usize) -> (VecDeque<FsResult<DirEntry>>, bool) {
    let (mut out, is_conf) = (VecDeque::new(), matches!(iter, DirIter::Confined(_)));
    for _ in 0..limit {
      let Some(raw) = iter.next_raw() else { return (out, true) };
      let item = raw.map_err(|e| err_for(is_conf, e, url, Op::Other)).and_then(|(n, f, d, s)| Ok(DirEntry { name: decode_os(&n, url)?, entry_type: entry_type_of(f, d, s) }));
      let err = item.is_err();
      out.push_back(item);
      if err {
        return (out, true);
      }
    }
    (out, false)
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
    let mut cur = open_dir_hop(root_dir, first)?;
    for seg in comps {
      cur = open_dir_hop(&cur, seg)?;
    }
    Ok(cur)
  }
  pub(super) fn resolve_rel_in_dir(root_dir: &CapDir, root: &Path, canon_root: &Path, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
    let mut comps = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).peekable();
    let (mut cur_rel, mut cur_dir, mut dir_flag, mut links, mut queue) = (PathBuf::new(), None::<CapDir>, trailing, 0usize, None::<VecDeque<OsString>>);
    let drain_missing = |cur_rel: &mut PathBuf, queue: Option<VecDeque<OsString>>, comps: &mut dyn Iterator<Item = &OsStr>| -> FsResult<()> {
      match queue {
        Some(q) => {
          for rem in q {
            if rem == OsStr::new("..") { ensure(cur_rel.pop(), || denied(url, "escapes confinement"))? } else { cur_rel.push(decode_os(&rem, url)?) }
          }
        }
        None => {
          for rem in comps {
            cur_rel.push(decode_os(rem, url)?);
          }
        }
      }
      Ok(())
    };
    while let Some(seg) = match &mut queue {
      Some(q) => q.pop_front().map(std::borrow::Cow::Owned),
      None => comps.next().map(std::borrow::Cow::Borrowed),
    } {
      if &*seg == OsStr::new("..") {
        ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
        if let Some(q) = &mut queue {
          while q.front().is_some_and(|s| s == OsStr::new("..")) {
            q.pop_front();
            ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
          }
        }
        cur_dir =
          if cur_rel.as_os_str().is_empty() || queue.as_ref().is_none_or(VecDeque::is_empty) { None } else { Some(reopen_rel_dir(root_dir, &cur_rel).map_err(|e| err_for(true, e, url, Op::Other))?) };
        continue;
      }
      let is_last = queue.as_ref().map_or_else(|| comps.peek().is_none(), VecDeque::is_empty);
      let base = cur_dir.as_ref().unwrap_or(root_dir);
      let seg_path = Path::new(&*seg);
      let meta = if !is_last {
        match open_dir_hop(base, &seg) {
          Ok(next_dir) => {
            cur_rel.push(&*seg);
            cur_dir = Some(next_dir);
            continue;
          }
          Err(e) if e.kind() == ErrorKind::NotFound => {
            ensure(deep_missing, || err_for(true, e, url, Op::Other))?;
            cur_rel.push(&*seg);
            drain_missing(&mut cur_rel, queue, &mut comps)?;
            return Ok((cur_rel, dir_flag, None));
          }
          Err(hop_err) => match base.symlink_metadata(seg_path) {
            Ok(m) if m.file_type().is_symlink() => m,
            Ok(m) if !m.is_dir() => return Err(not_dir(url)),
            Ok(_) => return Err(err_for(true, hop_err, url, Op::Other)),
            Err(e) if e.kind() == ErrorKind::NotFound => {
              ensure(deep_missing, || err_for(true, e, url, Op::Other))?;
              cur_rel.push(&*seg);
              drain_missing(&mut cur_rel, queue, &mut comps)?;
              return Ok((cur_rel, dir_flag, None));
            }
            Err(e) => return Err(err_for(true, e, url, Op::Other)),
          },
        }
      } else {
        match base.symlink_metadata(seg_path) {
          Ok(m) => m,
          Err(e) if e.kind() == ErrorKind::NotFound => {
            cur_rel.push(&*seg);
            return Ok((cur_rel, dir_flag, None));
          }
          Err(e) => return Err(err_for(true, e, url, Op::Other)),
        }
      };
      if meta.file_type().is_symlink() {
        ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
        links += 1;
        let target = base.read_link_contents(seg_path).map_err(|e| err_for(true, e, url, Op::Other))?;
        dir_flag |= is_last && has_trailing_sep(&decode_os(target.as_os_str(), url)?);
        let q = queue.get_or_insert_with(|| comps.by_ref().map(OsStr::to_os_string).collect());
        if target.is_absolute() {
          let stripped = target.strip_prefix(canon_root).or_else(|_| target.strip_prefix(root)).map_err(|_| denied(url, "escapes confinement"))?;
          cur_rel.clear();
          cur_dir = None;
          push_target_front(q, stripped, url)?;
        } else {
          push_target_front(q, &target, url)?;
        }
      } else {
        ensure(meta.is_dir() || (is_last && !dir_flag), || not_dir(url))?;
        cur_rel.push(&*seg);
        if is_last {
          return Ok((cur_rel, false, Some(meta)));
        }
      }
    }
    Ok((cur_rel, false, None))
  }
  fn resolve_realpath_sync(path: &Path, trailing: bool, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, deep_missing: bool) -> FsResult<Url> {
    if let Some(rp) = root {
      let rel = clean_rel(rp, &to_entry(path), url)?;
      return match ConfinedRoot::open(rp, cache, url, Op::Other, false) {
        Ok(ConfinedRoot::Dir(vd)) => {
          let (cur_rel, trail_u, _) = vd.resolve_rel(&rel, trailing, url, deep_missing)?;
          path_to_url(&vd.canon_root.join(&cur_rel), trail_u, url)
        }
        Ok(ConfinedRoot::File { canon_path, .. }) => {
          ensure(rel.as_os_str().is_empty() && !trailing, || not_dir(url))?;
          path_to_url(&canon_path, false, url)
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
  fn flush_file(f: &mut std::fs::File, data: &[u8], sync: bool) -> io::Result<()> {
    if !data.is_empty() {
      f.write_all(data)?;
    }
    f.flush()?;
    if sync {
      f.sync_all()?;
    }
    Ok(())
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
  struct GuardedFile {
    file: std::fs::File,
    _guard: Arc<TempFileGuard>,
  }
  struct AtomicTempTarget {
    guard: Arc<TempFileGuard>,
    leaf: OsString,
    is_conf: bool,
  }
  fn stat_leaf_opt(dir: &CapDir, leaf: &OsStr, is_conf: bool, url: &Url) -> FsResult<Option<Stats>> {
    match dir.symlink_metadata(leaf) {
      Ok(m) => Ok(Some(cap_to_stats(&m))),
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
      Err(e) => Err(err_for(is_conf, e, url, Op::Mut)),
    }
  }
  fn open_atomic_temp(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &WriteOptions) -> FsResult<(GuardedFile, AtomicTempTarget)> {
    let map_miss = |e: FsError| match &opts.if_match {
      Some(exp) if e.code == FsErrorCode::NotFound => mismatch(url, exp, "no entry"),
      _ => e,
    };
    let (parent_handle, leaf, is_conf) = if let Some(rp) = root {
      let rel = clean_rel(rp, path, url)?;
      match ConfinedRoot::open(rp, cache, url, Op::Mut, rel.as_os_str().is_empty()).map_err(&map_miss)? {
        ConfinedRoot::File { dir, name, .. } => {
          ensure(rel.as_os_str().is_empty(), || not_dir(url))?;
          (CapHandle::Owned(dir), name, true)
        }
        ConfinedRoot::Dir(vd) => {
          ensure(!rel.as_os_str().is_empty(), || is_dir_err(url))?;
          let (h, leaf) = if opts.exclusive {
            let (h, leaf, _, _) = resolve_symlink_parent(CapHandle::Cached(Arc::clone(&vd)), &vd.root, &rel, false, url, Op::Mut).map_err(&map_miss)?;
            (h, leaf)
          } else {
            let rr = vd.resolve_rel(&rel, false, url, false).map_err(&map_miss)?.0;
            let leaf = rr.file_name().ok_or_else(|| is_dir_err(url))?.to_os_string();
            let pr = rr.parent().unwrap_or_else(|| Path::new(""));
            let h = if pr.as_os_str().is_empty() { CapHandle::Cached(Arc::clone(&vd)) } else { CapHandle::Owned(vd.dir.open_dir(pr).map_err(|e| map_miss(err_for(true, e, url, Op::Mut)))?) };
            (h, leaf)
          };
          (h, leaf, true)
        }
      }
    } else {
      let dp = if !opts.exclusive && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        to_path(&resolve_realpath_sync(path, false, None, None, url, false).map_err(&map_miss)?)?.0
      } else {
        path.to_path_buf()
      };
      let (par, leaf) = (dp.parent().ok_or_else(|| is_dir_err(url))?, dp.file_name().ok_or_else(|| is_dir_err(url))?.to_os_string());
      (CapHandle::Owned(CapDir::open_ambient_dir(par, ambient_authority()).map_err(|e| map_miss(io_err(e, url, Op::Mut)))?), leaf, false)
    };
    let existing = stat_leaf_opt(&parent_handle, &leaf, is_conf, url)?;
    if let Some(ref exp) = opts.if_match {
      crate::match_version(url, existing.as_ref(), exp, "local")?;
    }
    validate_atomic_target(existing.as_ref(), url, url, opts.exclusive)?;
    let target_mode = opts.mode.or_else(|| existing.as_ref().and_then(|s| s.mode));
    let cap_o = SafeOpenOptions { mode: target_mode, ..SafeOpenOptions::write_create_new() }.to_cap_options(false);
    let (temp_name, f) = (0..ATOMIC_TEMP_ATTEMPTS)
      .find_map(|a| {
        let name = next_temp_name(&leaf.to_string_lossy());
        match parent_handle.open_with(&name, &cap_o) {
          Ok(f) => Some(Ok((name, f.into_std()))),
          Err(e) if e.kind() == ErrorKind::AlreadyExists && a + 1 < ATOMIC_TEMP_ATTEMPTS => None,
          Err(e) => Some(Err(err_for(is_conf, e, url, Op::Mut))),
        }
      })
      .ok_or_else(|| fserr(FsErrorCode::AlreadyExists, url, "failed to allocate temporary file"))??;
    let guard = Arc::new(TempFileGuard { parent: parent_handle, temp_name, committed: AtomicBool::new(false) });
    let gf = GuardedFile { file: f, _guard: Arc::clone(&guard) };
    #[cfg(unix)]
    if let Some(m) = target_mode {
      gf.file.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).map_err(|e| err_for(is_conf, e, url, Op::Mut))?;
    }
    Ok((gf, AtomicTempTarget { guard, leaf, is_conf }))
  }
  fn commit_atomic_temp(mut gf: GuardedFile, tail: &[u8], target: AtomicTempTarget, url: &Url, opts: &WriteOptions) -> FsResult<()> {
    flush_file(&mut gf.file, tail, opts.sync).map_err(|e| err_for(target.is_conf, e, url, Op::Mut))?;
    drop(gf);
    let pdir = &*target.guard.parent;
    if let Some(ref exp) = opts.if_match {
      crate::match_version(url, stat_leaf_opt(pdir, &target.leaf, target.is_conf, url)?.as_ref(), exp, "local")?;
    }
    if opts.exclusive {
      pdir.hard_link(&target.guard.temp_name, pdir, &target.leaf).map_err(|e| err_for(target.is_conf, e, url, Op::Mut))?;
      let _ = pdir.remove_file(&target.guard.temp_name);
      target.guard.committed.store(true, Ordering::Release);
      return Ok(());
    }
    for r in 0..=ATOMIC_RENAME_RETRIES {
      match pdir.rename(&target.guard.temp_name, pdir, &target.leaf) {
        Ok(()) => {
          target.guard.committed.store(true, Ordering::Release);
          return Ok(());
        }
        Err(e) if r < ATOMIC_RENAME_RETRIES && classify_io(&e, Op::DirMut) == FsErrorCode::Busy => std::thread::sleep(std::time::Duration::from_millis(rename_retry_delay_ms(r))),
        Err(e) => return Err(err_for(target.is_conf, e, url, Op::DirMut)),
      }
    }
    unreachable!()
  }
  fn read_chunk_std(sf: &mut std::fs::File, to_read: usize, url: &Url) -> FsResult<Vec<u8>> {
    let mut buf = Vec::with_capacity(to_read);
    Read::by_ref(sf).take(to_read as u64).read_to_end(&mut buf).map_err(|e| io_err(e, url, Op::Read))?;
    Ok(buf)
  }
  type BatchFn<S, T> = fn(S, &Url) -> FsResult<(VecDeque<FsResult<T>>, Option<S>)>;
  fn batched_stream<S: Send + 'static, T: Send + 'static>(
    state: S, initial: VecDeque<FsResult<T>>, url: Url, next_batch: BatchFn<S, T>,
  ) -> std::pin::Pin<Box<dyn futures_util::Stream<Item = FsResult<T>> + Send>> {
    Box::pin(stream::unfold((Some(state), initial, Arc::new(url)), move |(st_opt, mut q, u)| async move {
      if let Some(item) = q.pop_front() {
        return Some((item, (st_opt, q, u)));
      }
      let (st, u_t) = (st_opt?, Arc::clone(&u));
      match spawn_fs(move || next_batch(st, &u_t)).await {
        Ok((mut batch, next_st)) => Some((batch.pop_front()?, (next_st, batch, u))),
        Err(e) => Some((Err(e), (None, VecDeque::new(), u))),
      }
    }))
  }
  async fn stream_write_chunks<F: Send + 'static>(
    mut file: F, mut body: ByteStream, url: &Arc<Url>, is_conf: bool, flush_first: bool, write_fn: fn(&mut F, &[u8]) -> io::Result<()>,
  ) -> FsResult<(F, Vec<u8>)> {
    let (mut pending, mut wrote_first) = (Vec::new(), false);
    while let Some(c) = body.next().await {
      let chunk = c?;
      if chunk.is_empty() {
        continue;
      }
      let direct = pending.is_empty() && (chunk.len() >= CHUNK || (flush_first && !wrote_first));
      if !direct {
        if pending.is_empty() {
          pending.reserve(CHUNK.min(chunk.len().max(8192)));
        }
        pending.extend_from_slice(&chunk);
        if pending.len() < CHUNK {
          continue;
        }
      }
      wrote_first |= direct;
      let (batch, u) = (if direct { chunk } else { std::mem::take(&mut pending) }, Arc::clone(url));
      let (next_f, mut buf) = spawn_fs(move || write_fn(&mut file, &batch).map_err(|e| err_for(is_conf, e, &u, Op::Mut)).map(|()| (file, batch))).await?;
      file = next_f;
      if !direct {
        buf.clear();
        pending = buf;
      }
    }
    Ok((file, pending))
  }
  fn open_for_write(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &WriteOptions) -> FsResult<(std::fs::File, Option<(u64, u64)>)> {
    let no_im = opts.if_match.is_none();
    let spec = SafeOpenOptions {
      read: false,
      write: !opts.append,
      append: opts.append,
      create: no_im && !opts.exclusive,
      create_new: no_im && opts.exclusive,
      truncate: no_im && !opts.append && !opts.exclusive,
      mode: no_im.then_some(opts.mode).flatten(),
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
      created.into_iter().for_each(|di| unlink_if_inode(path, root, cache, di, url));
      return Err(err);
    }
    Ok((sf, created))
  }

  #[derive(Clone)]
  pub struct LocalFs {
    roots: Arc<RootCache>,
  }
  impl std::fmt::Debug for LocalFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.debug_struct("LocalFs").field("cached_roots", &read(&self.roots).len()).finish()
    }
  }
  impl Default for LocalFs {
    fn default() -> Self {
      Self { roots: Arc::new(RwLock::new(HashMap::new())) }
    }
  }
  impl LocalFs {
    pub fn new() -> Self {
      Self::default()
    }
    fn run<T: Send + 'static>(
      &self, url: Url, ctx: &OpContext, file_only: bool, f: impl FnOnce(PathBuf, bool, OpContext, Arc<RootCache>, Url) -> FsResult<T> + Send + 'static,
    ) -> BoxFuture<'static, FsResult<T>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (p, t) = to_path(&url)?;
        if file_only {
          assert_file(t, &url)?;
        }
        spawn_fs(move || f(to_entry_owned(p), t, ctx, roots, url)).await
      })
    }
    fn run_pair<T: Send + 'static>(
      &self, src: Url, dest: Url, ctx: &OpContext, file_only: bool, f: impl FnOnce(PathBuf, PathBuf, bool, OpContext, Arc<RootCache>, Url, Url) -> FsResult<T> + Send + 'static,
    ) -> BoxFuture<'static, FsResult<T>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
        if file_only {
          assert_file(ft, &src)?;
          assert_file(tt, &dest)?;
        }
        spawn_fs(move || f(to_entry_owned(fp), to_entry_owned(tp), ft || tt, ctx, roots, src, dest)).await
      })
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
      let path = to_entry_owned(to_path(watcher.url())?.0);
      watch_path(watcher, path)
    }
    fn resolve_watch_url_with_policy(&self, url: &Url, policy: Option<&crate::FsPolicy>) -> Option<FsResult<Url>> {
      Some((|| {
        let (p, t) = to_path(url)?;
        let root = policy
          .map(|pol| -> FsResult<_> {
            let deny = || denied(url, &format!("policy denied watch() for {url}"));
            ensure(pol.permits(url, crate::FsPermissionSet::WATCH), deny)?;
            pol.confinement_root(url, crate::FsPermissionSet::WATCH).map(|ru| ru.to_file_path().map_err(|()| deny())).transpose()
          })
          .transpose()?
          .flatten();
        resolve_realpath_sync(&p, t, root.as_deref(), Some(&self.roots), url, true)
      })())
    }
    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      self.resolve_watch_url_with_policy(url, None)
    }
    fn resolve_policy_url(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, Option<FsResult<Url>>> {
      let fut = self.run(url, ctx, false, |p, t, ctx, r, u| resolve_realpath_sync(&p, t, ctx.primary_root(), Some(&r), &u, true));
      Box::pin(async move { Some(fut.await) })
    }
    fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (p, t) = to_path(&url)?;
        assert_file(t, &url)?;
        let (start, end, im) = (opts.start.unwrap_or(0).max(0) as u64, opts.end.map(|e| e.max(0) as u64), opts.if_match);
        let (ver, first, cont, url) = spawn_fs(move || {
          let (mut sf, meta) = open_local(&p, ctx.primary_root(), Some(&roots), &url, Op::Read, SafeOpenOptions::read_only(), im.as_deref())?;
          let (ver, rem) = (Some(to_version(&meta)), end.map_or(meta.len(), |e| e.min(meta.len())).saturating_sub(start));
          if rem == 0 {
            return Ok((ver, Vec::new(), None, url));
          }
          if start > 0 {
            sf.seek(SeekFrom::Start(start)).map_err(|e| io_err(e, &url, Op::Read))?;
          }
          let to_read = rem.min(CHUNK as u64) as usize;
          let buf = read_chunk_std(&mut sf, to_read, &url)?;
          let (n, rem_after) = (buf.len(), rem.saturating_sub(buf.len() as u64));
          Ok((ver, buf, (rem_after > 0 && n == to_read).then_some((sf, rem_after)), url))
        })
        .await?;
        let Some((sf, rem)) = cont else { return Ok(ReadResult { stream: crate::bytes_stream(first), version: ver }) };
        let rest = batched_stream((sf, rem), VecDeque::from([Ok(first)]), url, |(mut sf, mut rem), u| {
          let (mut batch, mut eof) = (VecDeque::with_capacity(READ_BATCH_CHUNKS), false);
          for _ in 0..READ_BATCH_CHUNKS {
            let to_read = rem.min(CHUNK as u64) as usize;
            if to_read == 0 {
              break;
            }
            let buf = read_chunk_std(&mut sf, to_read, u)?;
            let n = buf.len();
            if n > 0 {
              (rem, _) = (rem.saturating_sub(n as u64), batch.push_back(Ok(buf)));
            }
            if n < to_read {
              eof = true;
              break;
            }
          }
          Ok((batch, (!eof && rem > 0).then_some((sf, rem))))
        });
        Ok(ReadResult { stream: rest, version: ver })
      })
    }
    fn write(&self, url: Url, mut body: ByteStream, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (p, t) = to_path(&url)?;
        assert_file(t, &url)?;
        if opts.atomic {
          validate_write_opts(&opts, &url)?;
        }
        if matches!(body.size_hint(), (0, Some(0)) | (1, Some(1))) {
          let data = if body.size_hint().0 == 0 { Vec::new() } else { body.next().await.transpose()?.unwrap_or_default() };
          spawn_fs(move || {
            if opts.atomic {
              let (gf, target) = open_atomic_temp(&p, ctx.primary_root(), Some(&roots), &url, &opts)?;
              commit_atomic_temp(gf, &data, target, &url, &opts)
            } else {
              let (mut sf, created) = open_for_write(&p, ctx.primary_root(), Some(&roots), &url, &opts)?;
              let res = flush_file(&mut sf, &data, opts.sync).map_err(|e| io_err(e, &url, Op::Mut));
              drop(sf);
              res.inspect_err(|_| created.into_iter().for_each(|di| unlink_if_inode(&p, ctx.primary_root(), Some(&roots), di, &url)))
            }
          })
          .await?;
          return Ok(WriteResult::default());
        }
        let u_arc = Arc::new(url);
        if opts.atomic {
          let (op_u, o_opts) = (Arc::clone(&u_arc), opts.clone());
          let (gf, target) = spawn_fs(move || open_atomic_temp(&p, ctx.primary_root(), Some(&roots), &op_u, &o_opts)).await?;
          let (gf, pending) = stream_write_chunks(gf, body, &u_arc, target.is_conf, false, |f, b| f.file.write_all(b)).await?;
          spawn_fs(move || commit_atomic_temp(gf, &pending, target, &u_arc, &opts)).await?;
          return Ok(WriteResult::default());
        }
        let (op_p, op_u, o_ctx, o_rs, o_opts) = (p.clone(), Arc::clone(&u_arc), ctx.clone(), Arc::clone(&roots), opts.clone());
        let (sf, created) = spawn_fs(move || open_for_write(&op_p, o_ctx.primary_root(), Some(&o_rs), &op_u, &o_opts)).await?;
        let res = match stream_write_chunks(sf, body, &u_arc, false, opts.exclusive, |f, b| f.write_all(b)).await {
          Ok((mut f, pending)) => {
            let (u, sync) = (Arc::clone(&u_arc), opts.sync);
            spawn_fs(move || flush_file(&mut f, &pending, sync).map_err(|e| io_err(e, &u, Op::Mut))).await
          }
          Err(e) => Err(e),
        };
        if let Err(err) = res {
          if let Some(di) = created {
            let _ = tokio::task::spawn_blocking(move || unlink_if_inode(&p, ctx.primary_root(), Some(&roots), di, &u_arc)).await;
          }
          return Err(err);
        }
        Ok(WriteResult::default())
      })
    }
    fn set_permissions(&self, url: Url, mode: u32, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run(url, ctx, false, move |e, t, ctx, r, u| {
        let mut target = Target::open(&e, ctx.primary_root(), Some(&r), &u, Op::Mut, false, false)?;
        target.require_dir_if(t, true, &u, Op::Mut)?;
        target.retry_io(true, t, &u, false, |tg| tg.set_permissions(mode))?.map_err(|er| target.map_err(er, &u, Op::Mut))
      })
    }
    fn truncate(&self, url: Url, len: u64, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run(url, ctx, true, move |e, _, ctx, r, u| {
        open_local(&e, ctx.primary_root(), Some(&r), &u, Op::Mut, SafeOpenOptions { write: true, ..Default::default() }, None)?.0.set_len(len).map_err(|er| io_err(er, &u, Op::Mut))
      })
    }
    fn set_times(&self, url: Url, times: FileTimes, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run(url, ctx, false, move |e, t, ctx, r, u| {
        let mut st = std::fs::FileTimes::new();
        if let Some(a) = times.accessed_ms {
          st = st.set_accessed(ms_to_system_time(a, &u)?);
        }
        if let Some(m) = times.modified_ms {
          st = st.set_modified(ms_to_system_time(m, &u)?);
        }
        let mut target = Target::open(&e, ctx.primary_root(), Some(&r), &u, Op::Mut, false, false)?;
        let spec = if cfg!(windows) { SafeOpenOptions { write: true, ..Default::default() } } else { SafeOpenOptions::read_only() };
        let file = target.retry_io(true, t, &u, false, |tg| tg.open_file(spec))?.map_err(|er| target.map_err(er, &u, Op::Mut))?;
        let meta = file.metadata().map_err(|er| target.map_err(er, &u, Op::Mut))?;
        ensure(!(t && !meta.is_dir()), || not_dir(&u))?;
        ensure(meta.is_file() || meta.is_dir(), || fserr(FsErrorCode::NotSupported, &u, "non-regular file"))?;
        file.set_times(st).map_err(|er| target.map_err(er, &u, Op::Mut))
      })
    }
    fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      self.copy_with(src, dest, CopyOptions::default(), ctx)
    }
    fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      self.run_pair(src, dest, ctx, true, move |fp, tp, _, ctx, roots, src, dest| copy_sync((&fp, ctx.primary_root(), &src), (&tp, ctx.secondary_root(), &dest), Some(&roots), opts))
    }
    fn symlink(&self, target: String, link: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run(link, ctx, true, move |e, _, ctx, r, u| symlink_sync(&target, &e, ctx.primary_root(), Some(&r), &u))
    }
    fn read_link(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      self.run(url, ctx, true, move |e, _, ctx, r, u| read_link_sync(&e, ctx.primary_root(), Some(&r), &u))
    }
    fn hard_link(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run_pair(src, dest, ctx, true, |fp, tp, _, ctx, roots, src, dest| hard_link_sync((&fp, ctx.primary_root(), &src), (&tp, ctx.secondary_root(), &dest), Some(&roots)))
    }
    fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run_pair(src, dest, ctx, false, |s, d, req_dir, ctx, roots, src, dest| rename_sync((&s, ctx.primary_root(), &src), (&d, ctx.secondary_root(), &dest), Some(&roots), req_dir))
    }
    fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run(url, ctx, false, move |e, t, ctx, r, u| {
        let mut target = Target::open(&e, ctx.primary_root(), Some(&r), &u, Op::DirMut, true, false)?;
        let is_dir = target.retry_io(false, false, &u, false, |tg| tg.stat_raw(false))?.map_err(|er| target.map_err(er, &u, Op::DirMut))?.entry_type == EntryType::Directory;
        target.require_dir_if(t, true, &u, Op::DirMut)?;
        target.retry_io(false, false, &u, false, |tg| tg.remove(is_dir, recursive))?.map_err(|er| target.map_err(er, &u, Op::DirMut))?;
        if let Some(rp) = ctx.primary_root()
          && e == rp
          && read(&r).contains_key(rp)
        {
          write(&r).remove(rp);
        }
        Ok(())
      })
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.run(url, ctx, false, move |e, t, ctx, r, u| stat_sync(&e, ctx.primary_root(), Some(&r), follow, t, &u))
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      let (r, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        let (p, _) = to_path(&url)?;
        let (first, cont, url) = spawn_fs(move || {
          let entry = to_entry(&p);
          let mut target = Target::open(&entry, ctx.primary_root(), Some(&r), &url, Op::Other, false, false)?;
          let mut iter = target.retry_io(true, true, &url, false, Target::read_dir)?.map_err(|e| target.map_err(e, &url, Op::Other))?;
          let (batch, done) = read_dir_batch(&mut iter, &url, READDIR_BATCH);
          Ok((batch, (!done).then_some(iter), url))
        })
        .await?;
        let Some(iter) = cont else { return Ok(Box::pin(stream::iter(first)) as DirEntryStream) };
        Ok(batched_stream(iter, first, url, |mut iter, u| {
          let (batch, done) = read_dir_batch(&mut iter, u, READDIR_BATCH);
          Ok((batch, (!done).then_some(iter)))
        }))
      })
    }
    fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.run(url, ctx, false, move |e, _, ctx, r, u| mkdir_sync(&e, ctx.primary_root(), Some(&r), recursive, &u))
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.run(url, ctx, false, |p, t, ctx, r, u| resolve_realpath_sync(&p, t, ctx.primary_root(), Some(&r), &u, false).map(|url| RealpathResult { url }))
    }
    fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      let (roots, ctx) = (Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        spawn_fs(move || {
          let opened = open_confined_opt(&ctx, &roots, &url);
          resolve_and_stat_with_root(&url, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow)
        })
        .await
      })
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: crate::StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
      let (urls, roots, ctx) = (urls.to_vec(), Arc::clone(&self.roots), ctx.clone());
      Box::pin(async move {
        if urls.is_empty() {
          return Vec::new();
        }
        let (len, follow) = (urls.len(), opts.follow);
        spawn_fs(move || {
          let opened = open_confined_opt(&ctx, &roots, &urls[0]);
          Ok(urls.iter().map(|u| resolve_and_stat_with_root(u, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow)).collect())
        })
        .await
        .unwrap_or_else(|e| vec![Err(e); len])
      })
    }
  }

  fn open_confined_opt<'a>(ctx: &'a OpContext, roots: &RootCache, url: &Url) -> Option<(&'a Path, FsResult<ConfinedRoot>)> {
    ctx.primary_root().map(|rp| (rp, ConfinedRoot::open(rp, Some(roots), url, Op::Other, false)))
  }

  fn resolve_and_stat_with_root(url: &Url, opened: Option<(&Path, Result<&ConfinedRoot, &FsError>)>, follow: bool) -> FsResult<ResolveAndStatResult> {
    let (p, t) = to_path(url)?;
    let (e, fl) = (to_entry(&p), follow || t);
    let Some((rp, res)) = opened else {
      let canonical = if !fl && let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
        let mut c = to_path(&resolve_realpath_sync(par, false, None, None, url, true)?)?.0;
        c.push(decode_os(leaf, url)?);
        path_to_url(&c, false, url)?
      } else {
        resolve_realpath_sync(&p, fl && t, None, None, url, false)?
      };
      return Ok(ResolveAndStatResult { stats: stat_sync(&to_entry(&to_path(&canonical)?.0), None, None, fl, t, &canonical)?, url: canonical });
    };
    let rel = clean_rel(rp, &e, url)?;
    match res {
      Err(err) => Err(fserr(err.code, url, err.message.clone())),
      Ok(ConfinedRoot::File { dir, name, canon_path, .. }) => {
        ensure(rel.as_os_str().is_empty() && !t, || not_dir(url))?;
        let canonical = path_to_url(canon_path, false, url)?;
        let m = (if fl { dir.metadata(name) } else { dir.symlink_metadata(name) }).map_err(|err| err_for(true, err, &canonical, Op::Other))?;
        Ok(ResolveAndStatResult { stats: cap_to_stats(&m), url: canonical })
      }
      Ok(ConfinedRoot::Dir(vd)) => {
        let (target_rel, canonical, leaf_meta) = if !fl && !rel.as_os_str().is_empty() {
          let rpar = vd.resolve_parent_leaf(&rel, url, true, true)?;
          (rpar.clone(), path_to_url(&vd.canon_root.join(&rpar), false, url)?, None)
        } else {
          let (rr, tu, lm) = vd.resolve_rel(&rel, fl && t, url, false)?;
          (rr.clone(), path_to_url(&vd.canon_root.join(&rr), tu, url)?, lm)
        };
        let m = match leaf_meta {
          Some(m) if fl && !target_rel.as_os_str().is_empty() => m,
          _ => cap_meta(&vd.dir, &target_rel, fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?,
        };
        let stats = cap_to_stats(&m);
        ensure_dir_stats(&stats, t, &canonical)?;
        Ok(ResolveAndStatResult { stats, url: canonical })
      }
    }
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub mod watcher {
  use super::imp::{ConfinedDir, ConfinedRoot, DirIter, Op, classify_io, io_err, resolve_rel_in_dir, stat_sync};
  use crate::{CompiledWatchFilter, EntryType, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, WatchDisposer, WatchEvent, WatchEventKind, Watcher, fserr, is_temporary_file};
  use cordis_core::lock::lock;
  use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
    event::{ModifyKind as MK, RemoveKind as RK, RenameMode as RM},
  };
  use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    sync::{
      Arc, Mutex, Weak,
      atomic::{AtomicBool, Ordering},
      mpsc::{self, RecvTimeoutError, TryRecvError, TrySendError},
    },
    time::{Duration, Instant},
  };
  use url::Url;

  const MAX_DEBOUNCE_PENDING: usize = 16_384;
  pub const MAX_SCAN_DEPTH: usize = 64;
  pub const MAX_SCAN_ENTRIES: usize = 16_384;
  pub const MAX_KNOWN_DIRS: usize = 16_384;

  #[derive(Default)]
  struct Aliases {
    by_target: HashMap<PathBuf, HashSet<PathBuf>>,
    by_link: BTreeMap<PathBuf, PathBuf>,
    watched: HashSet<PathBuf>,
  }
  impl Aliases {
    fn register(&mut self, root: &Path, link: PathBuf, target: PathBuf, mut nw: Option<&mut RecommendedWatcher>) {
      if !link.starts_with(root) || link.starts_with(&target) {
        return;
      }
      if self.by_link.get(&link) == Some(&target) {
        return;
      }
      if self.by_link.contains_key(&link) {
        self.remove_link(&link, nw.as_deref_mut());
      }
      let covered = target.starts_with(root) || target.ancestors().any(|a| self.watched.contains(a));
      if covered || nw.is_some_and(|w| w.watch(&target, RecursiveMode::Recursive).is_ok() && self.watched.insert(target.clone())) {
        self.by_link.insert(link.clone(), target.clone());
        self.by_target.entry(target).or_default().insert(link);
      }
    }
    fn remove_link(&mut self, link: &Path, nw: Option<&mut RecommendedWatcher>) {
      let Some(old) = self.by_link.remove(link) else { return };
      if self.by_target.get_mut(&old).is_some_and(|ls| {
        ls.remove(link);
        !ls.is_empty()
      }) {
        return;
      }
      self.by_target.remove(&old);
      if self.watched.remove(&old)
        && let Some(nw) = nw
      {
        let _ = nw.unwatch(&old);
      }
    }
    fn remove_prefix(&mut self, dir: &Path, mut nw: Option<&mut RecommendedWatcher>) {
      let rem: Vec<_> = self.by_link.range(dir.to_path_buf()..).take_while(|(l, _)| l.starts_with(dir)).map(|(l, _)| l.clone()).collect();
      rem.iter().for_each(|l| self.remove_link(l, nw.as_deref_mut()));
    }
    fn fanout(&self, cp: &Path, orig: &Path, out: &mut Vec<PathBuf>) {
      let Some(parent) = cp.parent() else { return };
      for anc in parent.ancestors() {
        let (Some(links), Ok(rel)) = (self.by_target.get(anc), cp.strip_prefix(anc)) else { continue };
        for link in links {
          let logical = link.join(rel);
          if logical != orig && !out.contains(&logical) {
            out.push(logical);
          }
        }
      }
    }
  }

  fn path_url(p: &Path, is_dir: bool) -> Result<Url, ()> {
    if is_dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }
  }
  fn permits(pol: Option<&FsPolicy>, path: &Path, is_dir: bool) -> bool {
    pol.is_none_or(|p| path_url(path, is_dir).is_ok_and(|u| p.permits(&u, FsPermissionSet::WATCH)))
  }
  fn scan_subdirs(
    root: &Path, start: &Path, pol: Option<&FsPolicy>, cap: Option<&ConfinedDir>, known: &mut BTreeSet<PathBuf>, mut files: Option<&mut Vec<PathBuf>>, stop: Option<&AtomicBool>,
  ) -> (Vec<(PathBuf, PathBuf)>, bool) {
    let start_rel = match cap {
      Some(vd) => match Url::from_directory_path(&vd.root).ok().and_then(|u| vd.rel_for(start, &u).ok()) {
        Some(r) => r,
        None => return (Vec::new(), false),
      },
      None => PathBuf::new(),
    };
    let (mut q, mut links, mut visited, mut trunc) = (VecDeque::from([(start.to_path_buf(), start_rel, 0usize)]), Vec::new(), 0usize, false);
    'scan: while let Some((dir, rel, depth)) = q.pop_front() {
      if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
        break;
      }
      if depth >= MAX_SCAN_DEPTH || visited >= MAX_SCAN_ENTRIES {
        trunc = true;
        break;
      }
      let iter = match cap {
        Some(vd) => (if rel.as_os_str().is_empty() { vd.dir.entries() } else { vd.dir.read_dir(&rel) }).ok().map(DirIter::Confined),
        None => std::fs::read_dir(&dir).ok().map(DirIter::Ambient),
      };
      let Some(mut iter) = iter else { continue };
      while let Some((name, is_file, is_dir, is_sym)) = iter.next_ok() {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
          break 'scan;
        }
        if visited >= MAX_SCAN_ENTRIES {
          trunc = true;
          break 'scan;
        }
        visited += 1;
        let path = dir.join(&name);
        if is_dir && permits(pol, &path, true) {
          if known.len() < MAX_KNOWN_DIRS {
            known.insert(path.clone());
          }
          if depth + 1 < MAX_SCAN_DEPTH {
            q.push_back((path, if cap.is_some() { rel.join(&name) } else { PathBuf::new() }, depth + 1));
          } else {
            trunc = true;
          }
        } else if is_sym && path.starts_with(root) {
          let target = match cap {
            Some(vd) => Url::from_file_path(&path).ok().and_then(|u| {
              let rr = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, &rel.join(&name), false, &u, false).ok()?.0;
              let c = vd.canon_root.join(&rr);
              ((if rr.as_os_str().is_empty() { vd.dir.dir_metadata() } else { vd.dir.metadata(&rr) }).is_ok_and(|m| m.is_dir()) && permits(pol, &c, true)).then_some(c)
            }),
            None => std::fs::canonicalize(&path).ok().filter(|c| permits(pol, c, true) && std::fs::metadata(c).is_ok_and(|m| m.is_dir())),
          };
          if let Some(c) = target {
            links.push((path, c));
          }
        } else if is_file
          && let Some(out) = files.as_mut()
          && !name.to_str().is_some_and(is_temporary_file)
          && permits(pol, &cap.map_or_else(|| path.clone(), |vd| vd.canon_root.join(&rel).join(&name)), false)
        {
          if out.len() < MAX_DEBOUNCE_PENDING { out.push(path) } else { trunc = true }
        }
      }
    }
    (links, trunc)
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
    let is_rem = matches!(kind, EventKind::Remove(RK::Folder | RK::Any) | EventKind::Modify(MK::Name(RM::From))) || (matches!(kind, EventKind::Modify(MK::Name(RM::Any | RM::Both))) && !exists);
    if is_rem && (matches!(kind, EventKind::Remove(RK::Folder)) || was_dir) {
      return Some(WatchEventKind::RemoveDir);
    }
    if exists && is_dir && matches!(kind, EventKind::Modify(MK::Name(RM::To | RM::Both | RM::Any))) {
      return Some(WatchEventKind::CreateDir);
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
      (K::Remove | K::RemoveDir | K::CreateDir, K::Modify | K::Any) => prev,
      (K::Create, K::Create | K::Modify | K::Any) => K::Create,
      (K::Any, o) => o,
      (_, K::Create) => K::Create,
      (_, K::Modify | K::Any) => K::Modify,
    }
  }
  fn notify_err(err: notify::Error, url: &Url) -> FsError {
    let code = match &err.kind {
      notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
      notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
      notify::ErrorKind::Io(e) => classify_io(e, Op::Other),
      _ => FsErrorCode::Unknown,
    };
    fserr(code, url, err.to_string()).with_cause(err)
  }
  fn emit_one(w: &Watcher, p: &Path, kind: WatchEventKind) {
    if let Ok(url) = path_url(p, kind.is_dir()).or_else(|_| Url::from_file_path(p)) {
      w.emit_event(WatchEvent { url, kind });
    }
  }
  fn canon_ev(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.parent().and_then(|par| std::fs::canonicalize(par).ok()).zip(p.file_name()).map_or_else(|| p.to_path_buf(), |(par, n)| par.join(n)))
  }

  enum Msg {
    Ev(notify::Result<Event>),
    Stop,
  }
  struct Worker {
    root: PathBuf,
    is_file: bool,
    target_file: Option<OsString>,
    filter: Option<CompiledWatchFilter>,
    conf: Option<ConfinedRoot>,
    aliases: Aliases,
    known_dirs: BTreeSet<PathBuf>,
    debounce: Duration,
    seq: u64,
    pending: HashMap<PathBuf, (WatchEventKind, u64)>,
    due_queue: VecDeque<(Instant, u64, PathBuf)>,
    nw: Arc<Mutex<Option<RecommendedWatcher>>>,
    weak: Weak<Watcher>,
    stop: Arc<AtomicBool>,
  }
  impl Worker {
    fn alive(&self) -> Option<Arc<Watcher>> {
      self.weak.upgrade().filter(|w| !w.is_closed())
    }
    fn filter_ok(&self, cand: &Path, is_dir: bool) -> bool {
      self.is_file
        || self.filter.as_ref().is_none_or(|f| {
          cand.strip_prefix(&self.root).ok().and_then(|r| r.to_str()).is_some_and(|s| {
            let rel: Cow<'_, str> = if cfg!(windows) && s.contains('\\') { Cow::Owned(s.replace('\\', "/")) } else { Cow::Borrowed(s) };
            !rel.is_empty() && f.matches(&rel, is_dir)
          })
        })
    }
    fn next_due(&mut self) -> Option<Instant> {
      while let Some(&(due, seq, ref p)) = self.due_queue.front() {
        if self.pending.get(p).is_some_and(|&(_, s)| s == seq) {
          return Some(due);
        }
        self.due_queue.pop_front();
      }
      None
    }
    fn push(&mut self, w: &Watcher, path: PathBuf, kind: WatchEventKind, now: Instant) {
      if self.debounce.is_zero() || (self.pending.len() >= MAX_DEBOUNCE_PENDING && !self.pending.contains_key(&path)) {
        emit_one(w, &path, kind);
      } else {
        self.seq = self.seq.wrapping_add(1);
        let (seq, due) = (self.seq, now + self.debounce);
        if let Some((pk, ps)) = self.pending.get_mut(&path) {
          (*pk, *ps) = (merge_event_kind(*pk, kind), seq);
        } else {
          self.pending.insert(path.clone(), (kind, seq));
        }
        self.due_queue.push_back((due, seq, path));
        if self.due_queue.len() > MAX_DEBOUNCE_PENDING * 2 {
          self.due_queue.retain(|(_, s, p)| self.pending.get(p).is_some_and(|&(_, cur)| cur == *s));
        }
      }
    }
    fn queue(&mut self, w: &Watcher, ep: PathBuf, cp: Option<&Path>, k: WatchEventKind, is_dir: bool, now: Instant) {
      let dir_flag = is_dir || k.is_dir();
      if self.is_file || self.aliases.by_target.is_empty() {
        if (self.is_file || ep.starts_with(&self.root)) && self.filter_ok(&ep, dir_flag) {
          self.push(w, ep, k, now);
        }
        return;
      }
      let mut cands = Vec::new();
      if ep.starts_with(&self.root) {
        cands.push(ep.clone());
      }
      self.aliases.fanout(cp.unwrap_or(&ep), &ep, &mut cands);
      for c in cands {
        if self.filter_ok(&c, dir_flag) {
          self.push(w, c, k, now);
        }
      }
    }
    fn remove_known_prefix(&mut self, p: &Path) {
      let rem: Vec<_> = self.known_dirs.range(p.to_path_buf()..).take_while(|d| d.starts_with(p)).cloned().collect();
      for d in rem {
        self.known_dirs.remove(&d);
      }
    }
    fn symlink_meta(&self, p: &Path, u: &Url) -> Option<(bool, bool, bool)> {
      self.conf.as_ref().map_or_else(|| std::fs::symlink_metadata(p).ok().map(|m| (m.is_file(), m.is_dir(), m.file_type().is_symlink())), |cs| cs.symlink_meta(p, u))
    }
    fn follow_is_dir(&self, p: &Path, u: &Url) -> bool {
      self.conf.as_ref().map_or_else(|| std::fs::metadata(p).is_ok_and(|m| m.is_dir()), |cs| cs.follow_is_dir(p, u))
    }
    fn handle(&mut self, res: notify::Result<Event>) -> bool {
      let Some(w) = self.alive() else { return false };
      let ev = match res {
        Ok(ev) => ev,
        Err(e) => {
          w.emit_error(notify_err(e, w.url()));
          return true;
        }
      };
      if map_event_kind(&ev.kind).is_none() {
        return true;
      }
      let conf_dir = self.conf.as_mut().and_then(|cs| cs.refresh_dir(w.url()).ok().flatten());
      let (pol, now) = (w.policy().map(Arc::as_ref), Instant::now());
      let both_dst_dir = !self.is_file && matches!(ev.kind, EventKind::Modify(MK::Name(RM::Both))) && ev.paths.get(1).is_some_and(|d| self.symlink_meta(d, w.url()).is_some_and(|(_, d, _)| d));
      for (idx, p) in ev.paths.into_iter().enumerate() {
        if self.stop.load(Ordering::Acquire) {
          return false;
        }
        if (self.is_file && self.target_file.as_deref() != p.file_name()) || (!self.is_file && p.file_name().and_then(OsStr::to_str).is_some_and(is_temporary_file)) {
          continue;
        }
        let meta = self.symlink_meta(&p, w.url());
        if meta.is_some_and(|(f, d, s)| !f && !d && !s) {
          continue;
        }
        let (is_sym, is_rdir) = meta.map_or((false, false), |(_, d, s)| (s, d));
        let is_dir = is_rdir || (is_sym && self.follow_is_dir(&p, w.url()));
        let is_both_src = idx == 0 && matches!(ev.kind, EventKind::Modify(MK::Name(RM::Both)));
        let is_rem = matches!(ev.kind, EventKind::Remove(_) | EventKind::Modify(MK::Name(RM::From))) || is_both_src || (matches!(ev.kind, EventKind::Modify(MK::Name(RM::Any))) && meta.is_none());
        let was_dir = !self.is_file && is_rem && (self.known_dirs.remove(&p) || (is_both_src && both_dst_dir));
        if !self.is_file && ((is_rem && (was_dir || matches!(ev.kind, EventKind::Remove(RK::Folder)))) || (!is_rem && meta.is_some() && !is_rdir && self.known_dirs.remove(&p))) {
          self.remove_known_prefix(&p);
        }
        let classified = classify_event_kind(&if is_both_src { EventKind::Modify(MK::Name(RM::From)) } else { ev.kind }, meta.is_some(), is_dir, was_dir);
        let cp = match &self.conf {
          Some(cs) => cs.resolve_path_buf(&p, w.url(), true).ok(),
          None => (pol.is_some() || (!self.is_file && (is_sym || !self.aliases.by_target.is_empty()))).then(|| canon_ev(&p)),
        };
        if (self.conf.is_some() && cp.is_none()) || !permits(pol, cp.as_deref().unwrap_or(&p), is_dir || classified == Some(WatchEventKind::RemoveDir)) {
          if !self.is_file && self.aliases.by_link.contains_key(&p) {
            self.aliases.remove_link(&p, lock(&self.nw).as_mut());
          }
          continue;
        }
        let (mut scanned, mut trunc) = (Vec::new(), false);
        if !self.is_file {
          if !is_rem && is_rdir {
            if self.known_dirs.len() < MAX_KNOWN_DIRS {
              self.known_dirs.insert(p.clone());
            }
            if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(MK::Name(RM::To | RM::Any | RM::Both))) {
              let (links, tr) = scan_subdirs(&self.root, &p, pol, conf_dir.as_deref(), &mut self.known_dirs, Some(&mut scanned), Some(&self.stop));
              trunc = tr;
              if !links.is_empty() {
                let mut g = lock(&self.nw);
                links.into_iter().for_each(|(l, c)| self.aliases.register(&self.root, l, c, g.as_mut()));
              }
            }
          }
          let rem_pfx = classified == Some(WatchEventKind::RemoveDir) || is_both_src || matches!(ev.kind, EventKind::Remove(RK::Folder | RK::Any) | EventKind::Modify(MK::Name(RM::From)));
          if rem_pfx && p.starts_with(&self.root) && !self.aliases.by_target.is_empty() {
            self.aliases.remove_prefix(&p, lock(&self.nw).as_mut());
          } else if !is_rem && p.starts_with(&self.root) && is_sym && is_dir {
            if let Some(t) = cp.clone().or_else(|| self.conf.is_none().then(|| canon_ev(&p))) {
              self.aliases.register(&self.root, p.clone(), t, lock(&self.nw).as_mut());
            }
          } else if self.aliases.by_link.contains_key(&p) {
            self.aliases.remove_link(&p, lock(&self.nw).as_mut());
          }
        }
        if let Some(k) = classified {
          self.queue(&w, p.clone(), cp.as_deref(), k, is_dir, now);
        }
        for fp in scanned {
          let fcp = cp.as_deref().and_then(|c| fp.strip_prefix(&p).ok().map(|r| c.join(r)));
          self.queue(&w, fp, fcp.as_deref(), WatchEventKind::Create, false, now);
        }
        if trunc {
          self.push(&w, self.root.clone(), WatchEventKind::Any, now);
        }
      }
      true
    }
    fn run(mut self, rx: mpsc::Receiver<Msg>, overflow: Arc<AtomicBool>) {
      'outer: while !self.stop.load(Ordering::Acquire) {
        if let Some(w) = overflow.swap(false, Ordering::AcqRel).then(|| self.alive()).flatten() {
          w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
        }
        let timeout = self.next_due().map_or(Duration::from_millis(50), |t| t.saturating_duration_since(Instant::now()).min(Duration::from_millis(50)));
        let mut first = match rx.recv_timeout(timeout) {
          Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
          Ok(Msg::Ev(res)) => Some(res),
          Err(RecvTimeoutError::Timeout) => None,
        };
        for _ in 0..256 {
          let Some(res) = first.take().or_else(|| match rx.try_recv() {
            Ok(Msg::Ev(r)) => Some(r),
            Ok(Msg::Stop) | Err(TryRecvError::Disconnected) => (self.stop.store(true, Ordering::Release), None).1,
            Err(TryRecvError::Empty) => None,
          }) else {
            break;
          };
          if self.stop.load(Ordering::Acquire) || !self.handle(res) {
            break 'outer;
          }
        }
        let now = Instant::now();
        if !self.stop.load(Ordering::Acquire) && self.next_due().is_some_and(|d| now >= d) {
          let Some(w) = self.alive() else { break };
          while let Some(&(due, _, _)) = self.due_queue.front() {
            if due > now {
              break;
            }
            let Some((_, seq, p)) = self.due_queue.pop_front() else { break };
            if let Some(&(k, s)) = self.pending.get(&p)
              && s == seq
            {
              self.pending.remove(&p);
              emit_one(&w, &p, k);
            }
          }
        }
      }
      *lock(&self.nw) = None;
    }
  }

  pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
    let (u, map_io, map_n) = (watcher.url(), |e| io_err(e, watcher.url(), Op::Other), |e| notify_err(e, watcher.url()));
    let conf_root = watcher.policy().and_then(|p| p.confinement_root(u, FsPermissionSet::WATCH)).and_then(|u| u.to_file_path().ok());
    let mut conf = conf_root.as_ref().map(|rp| ConfinedRoot::open(rp, None, u, Op::Other, false)).transpose()?;
    let resolved = match conf {
      Some(ref cs) => cs.resolve_path_buf(&filename, u, false)?,
      None => filename,
    };
    let st = stat_sync(&resolved, conf_root.as_deref(), None, true, false, u)?;
    let is_file = st.entry_type == EntryType::File;
    crate::ensure(is_file || st.entry_type == EntryType::Directory, || FsError::not_supported(Some(u.clone()), "cannot watch non-regular path"))?;
    let (base_dir, target_file) =
      if is_file { (resolved.parent().ok_or_else(|| FsError::invalid_path(Some(u.clone()), "no parent"))?, resolved.file_name().map(OsStr::to_os_string)) } else { (resolved.as_path(), None) };
    let root = if conf.is_some() { base_dir.to_path_buf() } else { std::fs::canonicalize(base_dir).map_err(map_io)? };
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
    let (mut aliases, mut known_dirs) = (Aliases::default(), BTreeSet::new());
    if !is_file {
      let conf_dir = conf.as_mut().and_then(|cs| cs.refresh_dir(u).ok().flatten());
      let (links, _) = scan_subdirs(&root, &root, watcher.policy().map(Arc::as_ref), conf_dir.as_deref(), &mut known_dirs, None, None);
      links.into_iter().for_each(|(p, c)| aliases.register(&root, p, c, Some(&mut nw)));
    }
    let nw_slot = Arc::new(Mutex::new(Some(nw)));
    let worker = Worker {
      root,
      is_file,
      target_file,
      filter,
      conf,
      aliases,
      known_dirs,
      debounce,
      seq: 0,
      pending: HashMap::new(),
      due_queue: VecDeque::new(),
      nw: Arc::clone(&nw_slot),
      weak: Arc::downgrade(&watcher),
      stop: Arc::clone(&stop),
    };
    std::thread::Builder::new().name("cordis-fs-watcher".into()).spawn(move || worker.run(rx, overflow)).map_err(map_io)?;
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

#[cfg(not(target_arch = "wasm32"))]
pub mod confine {
  use std::io::{self, Read};
  use std::path::{Component, Path, PathBuf};

  #[derive(Debug)]
  pub enum ConfineError {
    BaseIo(io::Error),
    TargetIo(io::Error),
    Escapes,
  }

  pub fn normalize_confined_rel_path(path: &Path) -> Option<PathBuf> {
    let mut norm = PathBuf::new();
    for c in path.components() {
      match c {
        Component::Normal(s) => norm.push(s),
        Component::CurDir => {}
        Component::ParentDir => {
          norm.pop().then_some(())?;
        }
        Component::RootDir | Component::Prefix(_) => return None,
      }
    }
    Some(norm)
  }
  pub fn has_traversal_or_abs(path: &Path) -> bool {
    path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
  }
  pub fn canonicalize_under_canon_root(canon_base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
    let resolved = std::fs::canonicalize(target).map_err(ConfineError::TargetIo)?;
    if !resolved.starts_with(canon_base) || (!allow_equal && resolved == canon_base) {
      return Err(ConfineError::Escapes);
    }
    Ok(resolved)
  }
  pub fn canonicalize_confined(base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
    canonicalize_under_canon_root(&std::fs::canonicalize(base).map_err(ConfineError::BaseIo)?, target, allow_equal)
  }
  pub fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
  }
  pub fn parent_dir_or_dot(path: &Path) -> &Path {
    non_empty_parent(path).unwrap_or_else(|| Path::new("."))
  }
  pub fn resolve_relative_path(base: &Path, path: impl AsRef<Path>) -> PathBuf {
    let p = path.as_ref();
    if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
  }
  pub fn ensure_parent(p: &Path) -> Result<(), String> {
    match non_empty_parent(p) {
      Some(par) => std::fs::create_dir_all(par).map_err(|e| format!("failed to create directory {}: {e}", par.display())),
      None => Ok(()),
    }
  }
  fn read_bounded_file(file: std::fs::File, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let cap = max_bytes.saturating_add(1);
    let hint = file.metadata().ok().map_or(0, |m| (m.len().min(cap as u64)) as usize);
    let mut buf = Vec::with_capacity(hint);
    file.take(cap as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
      return Err(io::Error::new(io::ErrorKind::InvalidData, format!("file {} exceeds maximum allowed size ({max_bytes} bytes)", display_path.display())));
    }
    Ok(buf)
  }
  fn read_bounded_str(file: std::fs::File, display_path: &Path, max_bytes: usize) -> io::Result<String> {
    String::from_utf8(read_bounded_file(file, display_path, max_bytes)?).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("file {} is not valid UTF-8", display_path.display())))
  }
  pub fn read_bounded_string_in_dir(anchor: &super::safe_open::CapDir, rel_path: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
    read_bounded_str(super::safe_open::open_file_nofollow_in_dir(anchor, rel_path, super::safe_open::SafeOpenOptions::read_only())?, display_path, max_bytes)
  }
  pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    read_bounded_file(super::safe_open::open_file_leaf_nofollow(path, super::safe_open::SafeOpenOptions::read_only())?, path, max_bytes)
  }
  pub fn read_bounded_string_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
    read_bounded_str(super::safe_open::open_file_leaf_nofollow(target, super::safe_open::SafeOpenOptions::read_only())?, display_path, max_bytes)
  }
  pub fn read_bounded_string(path: &Path, max_bytes: usize) -> io::Result<String> {
    read_bounded_string_display(path, path, max_bytes)
  }
  pub fn read_bounded_string_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    read_bounded_str(super::safe_open::open_file_nofollow(path, super::safe_open::SafeOpenOptions::read_only())?, path, max_bytes)
  }
  async fn spawn_bounded<T: Send + 'static>(path: &Path, max_bytes: usize, f: fn(&Path, usize) -> io::Result<T>) -> io::Result<T> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || f(&p, max_bytes)).await.map_err(io::Error::other)?
  }
  pub async fn read_bounded_bytes_async(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    spawn_bounded(path, max_bytes, read_bounded_bytes).await
  }
  pub async fn read_bounded_string_async(path: &Path, max_bytes: usize) -> io::Result<String> {
    spawn_bounded(path, max_bytes, read_bounded_string).await
  }
}
