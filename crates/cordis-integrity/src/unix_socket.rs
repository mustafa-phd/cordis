//! Safe Unix domain socket binding, atomic dirfd-pinned staging, and `dev`/`ino`-verified cleanup.

use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, chmodat, mkdirat, openat, renameat, statat, unlinkat};
#[cfg(any(target_os = "linux", target_os = "android"))]
use rustix::fs::{RenameFlags, renameat_with};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[inline]
fn errno_to_io(e: Errno) -> io::Error {
  io::Error::from_raw_os_error(e.raw_os_error())
}

fn split_parent_leaf(path: &Path) -> io::Result<(&Path, &OsStr)> {
  let leaf = path.file_name().ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, format!("bind unix socket {}: invalid socket path", path.display())))?;
  let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
  Ok((parent, leaf))
}

fn open_dir_pinned(path: &Path) -> io::Result<OwnedFd> {
  openat(CWD, path.as_os_str().as_bytes(), OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(errno_to_io)
}

#[inline]
#[allow(clippy::unnecessary_cast)]
fn stat_dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
  (st.st_dev as u64, st.st_ino as u64)
}

fn remove_socket_in_dir(parent_fd: &OwnedFd, leaf: &OsStr, dev: u64, ino: u64) -> bool {
  let leaf_bytes = leaf.as_bytes();
  if let Ok(st) = statat(parent_fd, leaf_bytes, AtFlags::SYMLINK_NOFOLLOW)
    && FileType::from_raw_mode(st.st_mode) == FileType::Socket
    && stat_dev_ino(&st) == (dev, ino)
  {
    return unlinkat(parent_fd, leaf_bytes, AtFlags::empty()).is_ok();
  }
  false
}

/// Removes `path` only if `statat(..., SYMLINK_NOFOLLOW)` inside the pinned parent directory
/// still points to a socket with the expected `(dev, ino)` identity.
pub fn remove_unix_socket_if_owned(path: &Path, dev: u64, ino: u64) -> bool {
  let Ok((parent, leaf)) = split_parent_leaf(path) else { return false };
  let Ok(parent_fd) = open_dir_pinned(parent) else { return false };
  remove_socket_in_dir(&parent_fd, leaf, dev, ino)
}

/// RAII guard that unlinks a bound Unix domain socket on drop only if its `(dev, ino)` still matches.
///
/// When created by [`bind_unix_listener`], the guard retains a pinned parent directory file
/// descriptor so cleanup uses `statat`/`unlinkat` immune to parent-directory renames or symlink swaps.
#[derive(Debug, Default)]
pub struct UnixSocketCleanup {
  inner: Option<(PathBuf, u64, u64)>,
  pinned: Option<(OwnedFd, OsString)>,
}

impl UnixSocketCleanup {
  /// Creates an armed cleanup guard for the socket at `path` with identity `(dev, ino)`.
  pub fn new(path: PathBuf, dev: u64, ino: u64) -> Self {
    Self { inner: Some((path, dev, ino)), pinned: None }
  }

  fn with_pinned(path: PathBuf, dev: u64, ino: u64, parent_fd: OwnedFd, leaf: OsString) -> Self {
    Self { inner: Some((path, dev, ino)), pinned: Some((parent_fd, leaf)) }
  }

  /// Creates an empty (disarmed) cleanup guard.
  pub const fn empty() -> Self {
    Self { inner: None, pinned: None }
  }

  /// Returns the guarded socket path if armed.
  pub fn path(&self) -> Option<&Path> {
    self.inner.as_ref().map(|(path, _, _)| path.as_path())
  }

  /// Returns the `(dev, ino)` identity of the guarded socket if armed.
  pub fn id(&self) -> Option<(u64, u64)> {
    self.inner.as_ref().map(|(_, dev, ino)| (*dev, *ino))
  }

  /// Disarms the guard so dropping it will not unlink the socket.
  pub fn disarm(&mut self) {
    self.inner = None;
    self.pinned = None;
  }

  /// Takes ownership of the `(path, dev, ino)` tuple and disarms the guard.
  pub fn take(&mut self) -> Option<(PathBuf, u64, u64)> {
    self.pinned = None;
    self.inner.take()
  }
}

impl Drop for UnixSocketCleanup {
  fn drop(&mut self) {
    if let Some((path, dev, ino)) = self.inner.take() {
      if let Some((parent_fd, leaf)) = self.pinned.take() {
        remove_socket_in_dir(&parent_fd, &leaf, dev, ino);
      } else {
        remove_unix_socket_if_owned(&path, dev, ino);
      }
    }
  }
}

/// A bound `std::os::unix::net::UnixListener` paired with its `dev`/`ino`-verified [`UnixSocketCleanup`] guard.
///
/// Field declaration order ensures `listener` is closed before `cleanup` unlinks the socket path on drop.
#[derive(Debug)]
pub struct BoundUnixSocket {
  pub listener: UnixListener,
  pub cleanup: UnixSocketCleanup,
}

impl BoundUnixSocket {
  /// Consumes `self` and returns `(listener, cleanup)`.
  pub fn into_parts(self) -> (UnixListener, UnixSocketCleanup) {
    (self.listener, self.cleanup)
  }

  /// Returns a reference to the underlying [`UnixListener`].
  pub fn listener(&self) -> &UnixListener {
    &self.listener
  }

  /// Returns a reference to the [`UnixSocketCleanup`] guard.
  pub fn cleanup(&self) -> &UnixSocketCleanup {
    &self.cleanup
  }

  /// Returns a mutable reference to the [`UnixSocketCleanup`] guard.
  pub fn cleanup_mut(&mut self) -> &mut UnixSocketCleanup {
    &mut self.cleanup
  }

  /// Returns the bound socket path if the cleanup guard is armed.
  pub fn path(&self) -> Option<&Path> {
    self.cleanup.path()
  }

  /// Returns the `(dev, ino)` identity of the bound socket if the cleanup guard is armed.
  pub fn id(&self) -> Option<(u64, u64)> {
    self.cleanup.id()
  }

  /// Disarms the cleanup guard so dropping `self` leaves the socket on disk.
  pub fn disarm(&mut self) {
    self.cleanup.disarm();
  }
}

struct UnixSocketStageGuard<'a> {
  parent_fd: &'a OwnedFd,
  stage_name: String,
  stage_fd: Option<OwnedFd>,
  has_sock: bool,
}

impl Drop for UnixSocketStageGuard<'_> {
  fn drop(&mut self) {
    if let Some(stage_fd) = self.stage_fd.take()
      && self.has_sock
    {
      let _ = unlinkat(&stage_fd, "s", AtFlags::empty());
    }
    let _ = unlinkat(self.parent_fd, self.stage_name.as_str(), AtFlags::REMOVEDIR);
  }
}

fn verify_unix_socket_target(parent_fd: &OwnedFd, leaf: &OsStr, path: &Path) -> io::Result<bool> {
  match statat(parent_fd, leaf.as_bytes(), AtFlags::SYMLINK_NOFOLLOW) {
    Ok(st) => {
      if FileType::from_raw_mode(st.st_mode) != FileType::Socket {
        return Err(io::Error::new(ErrorKind::AlreadyExists, format!("bind unix socket {}: path already exists and is not a socket", path.display())));
      }
      match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(ErrorKind::AddrInUse, format!("bind unix socket {}: socket is already in use", path.display()))),
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => Ok(true),
        Err(e) => Err(io::Error::new(e.kind(), format!("probe unix socket {}: {e}", path.display()))),
      }
    }
    Err(Errno::NOENT) => Ok(false),
    Err(e) => {
      let e = errno_to_io(e);
      Err(io::Error::new(e.kind(), format!("stat unix socket {}: {e}", path.display())))
    }
  }
}

fn create_unix_stage_dir(parent_fd: &OwnedFd, parent: &Path, path: &Path) -> io::Result<(String, OwnedFd, PathBuf)> {
  static NEXT_UNIX_STAGE_ID: AtomicU64 = AtomicU64::new(0);
  let pid = std::process::id();
  let mode = Mode::from_raw_mode(0o700);
  for _ in 0..64 {
    let seq = NEXT_UNIX_STAGE_ID.fetch_add(1, Ordering::Relaxed);
    let name = format!(".c{pid:x}-{seq:x}");
    match mkdirat(parent_fd, name.as_str(), mode) {
      Ok(()) => {
        let stage_fd = match openat(parent_fd, name.as_str(), OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
          Ok(fd) => fd,
          Err(e) => {
            let _ = unlinkat(parent_fd, name.as_str(), AtFlags::REMOVEDIR);
            let e = errno_to_io(e);
            return Err(io::Error::new(e.kind(), format!("open unix socket staging directory for {}: {e}", path.display())));
          }
        };
        let dir_path = if parent == Path::new(".") { PathBuf::from(&name) } else { parent.join(&name) };
        return Ok((name, stage_fd, dir_path));
      }
      Err(Errno::EXIST) => {}
      Err(e) => {
        let e = errno_to_io(e);
        return Err(io::Error::new(e.kind(), format!("create unix socket staging directory for {}: {e}", path.display())));
      }
    }
  }
  Err(io::Error::new(ErrorKind::AlreadyExists, format!("create unix socket staging directory for {}: too many name collisions", path.display())))
}

fn publish_staged_socket(stage_fd: &OwnedFd, parent_fd: &OwnedFd, leaf: &OsStr, replace_stale: bool) -> io::Result<()> {
  let leaf_bytes = leaf.as_bytes();
  #[cfg(any(target_os = "linux", target_os = "android"))]
  if !replace_stale {
    match renameat_with(stage_fd, "s", parent_fd, leaf_bytes, RenameFlags::NOREPLACE) {
      Ok(()) => return Ok(()),
      Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {}
      Err(e) => return Err(errno_to_io(e)),
    }
  }
  #[cfg(not(any(target_os = "linux", target_os = "android")))]
  let _ = replace_stale;
  renameat(stage_fd, "s", parent_fd, leaf_bytes).map_err(errno_to_io)
}

/// Safely binds a Unix domain socket at `path` via a pinned parent dirfd, a `0o700` staging
/// directory, and atomic `renameat` publication.
///
/// Rejects existing non-socket files, symlinks, and active sockets without modifying them.
/// Stale sockets (where `connect` returns `ConnectionRefused` or `NotFound`) are atomically replaced.
pub fn bind_unix_listener(path: &Path, mode: Option<u32>) -> io::Result<BoundUnixSocket> {
  let (parent, leaf) = split_parent_leaf(path)?;
  let parent_fd = open_dir_pinned(parent).map_err(|e| io::Error::new(e.kind(), format!("open unix socket parent directory for {}: {e}", path.display())))?;
  let _ = verify_unix_socket_target(&parent_fd, leaf, path)?;
  let (stage_name, stage_fd, stage_dir) = create_unix_stage_dir(&parent_fd, parent, path)?;
  let staged_sock = stage_dir.join("s");
  let mut stage_guard = UnixSocketStageGuard { parent_fd: &parent_fd, stage_name, stage_fd: Some(stage_fd), has_sock: true };
  let listener = UnixListener::bind(&staged_sock).map_err(|e| {
    if e.kind() == ErrorKind::InvalidInput {
      io::Error::new(e.kind(), format!("bind unix socket {}: staged socket path {} exceeds OS sun_path limit ({e})", path.display(), staged_sock.display()))
    } else {
      io::Error::new(e.kind(), format!("bind unix socket {}: {e}", path.display()))
    }
  })?;
  let stage_fd = stage_guard.stage_fd.as_ref().ok_or_else(|| io::Error::other("missing staging directory fd"))?;
  let st = statat(stage_fd, "s", AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
    let e = errno_to_io(e);
    io::Error::new(e.kind(), format!("stat staged unix socket {}: {e}", path.display()))
  })?;
  if FileType::from_raw_mode(st.st_mode) != FileType::Socket {
    return Err(io::Error::new(ErrorKind::InvalidInput, format!("staged unix socket {} is not a socket", path.display())));
  }
  let (dev, ino) = stat_dev_ino(&st);
  if let Some(mode) = mode {
    chmodat(stage_fd, "s", Mode::from_raw_mode((mode & 0o7777) as _), AtFlags::empty()).map_err(|e| {
      let e = errno_to_io(e);
      io::Error::new(e.kind(), format!("set unix socket permissions {}: {e}", path.display()))
    })?;
  }
  let replace_stale = verify_unix_socket_target(&parent_fd, leaf, path)?;
  publish_staged_socket(stage_fd, &parent_fd, leaf, replace_stale).map_err(|e| io::Error::new(e.kind(), format!("publish unix socket {}: {e}", path.display())))?;
  stage_guard.has_sock = false;
  drop(stage_guard);
  Ok(BoundUnixSocket { listener, cleanup: UnixSocketCleanup::with_pinned(path.to_path_buf(), dev, ino, parent_fd, leaf.to_os_string()) })
}
