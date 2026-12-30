//! Safe Unix domain socket binding, atomic staging, and `dev`/`ino`-verified cleanup.

use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Removes `path` only if `symlink_metadata(path)` still points to a socket with the
/// expected `(dev, ino)` identity.
pub fn remove_unix_socket_if_owned(path: &Path, dev: u64, ino: u64) -> bool {
  if let Ok(meta) = std::fs::symlink_metadata(path)
    && meta.file_type().is_socket()
    && meta.dev() == dev
    && meta.ino() == ino
  {
    return std::fs::remove_file(path).is_ok();
  }
  false
}

/// RAII guard that unlinks a bound Unix domain socket on drop only if its `(dev, ino)` still matches.
#[derive(Debug, Default)]
pub struct UnixSocketCleanup {
  inner: Option<(PathBuf, u64, u64)>,
}

impl UnixSocketCleanup {
  /// Creates an armed cleanup guard for the socket at `path` with identity `(dev, ino)`.
  pub fn new(path: PathBuf, dev: u64, ino: u64) -> Self {
    Self { inner: Some((path, dev, ino)) }
  }

  /// Creates an empty (disarmed) cleanup guard.
  pub const fn empty() -> Self {
    Self { inner: None }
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
  }

  /// Takes ownership of the `(path, dev, ino)` tuple and disarms the guard.
  pub fn take(&mut self) -> Option<(PathBuf, u64, u64)> {
    self.inner.take()
  }
}

impl Drop for UnixSocketCleanup {
  fn drop(&mut self) {
    if let Some((path, dev, ino)) = self.inner.take() {
      remove_unix_socket_if_owned(&path, dev, ino);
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

struct UnixSocketStageGuard {
  dir: PathBuf,
  sock: Option<PathBuf>,
}

impl Drop for UnixSocketStageGuard {
  fn drop(&mut self) {
    if let Some(sock) = self.sock.take() {
      let _ = std::fs::remove_file(sock);
    }
    let _ = std::fs::remove_dir(&self.dir);
  }
}

fn verify_unix_socket_target(path: &Path) -> io::Result<()> {
  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if !meta.file_type().is_socket() {
        return Err(io::Error::new(ErrorKind::AlreadyExists, format!("bind unix socket {}: path already exists and is not a socket", path.display())));
      }
      match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(ErrorKind::AddrInUse, format!("bind unix socket {}: socket is already in use", path.display()))),
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => Ok(()),
        Err(e) => Err(io::Error::new(e.kind(), format!("probe unix socket {}: {e}", path.display()))),
      }
    }
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
    Err(e) => Err(io::Error::new(e.kind(), format!("stat unix socket {}: {e}", path.display()))),
  }
}

fn create_unix_stage_dir(parent: Option<&Path>, path: &Path) -> io::Result<PathBuf> {
  static NEXT_UNIX_STAGE_ID: AtomicU64 = AtomicU64::new(0);
  let pid = std::process::id();
  for _ in 0..64 {
    let seq = NEXT_UNIX_STAGE_ID.fetch_add(1, Ordering::Relaxed);
    let name = format!(".c{pid:x}-{seq:x}");
    let dir = match parent {
      Some(p) => p.join(&name),
      None => PathBuf::from(&name),
    };
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
      Ok(()) => return Ok(dir),
      Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
      Err(e) => return Err(io::Error::new(e.kind(), format!("create unix socket staging directory for {}: {e}", path.display()))),
    }
  }
  Err(io::Error::new(ErrorKind::AlreadyExists, format!("create unix socket staging directory for {}: too many name collisions", path.display())))
}

/// Safely binds a Unix domain socket at `path` via a `0o700` staging directory and atomic `rename`.
///
/// Rejects existing non-socket files, symlinks, and active sockets without modifying them.
/// Stale sockets (where `connect` returns `ConnectionRefused` or `NotFound`) are atomically replaced.
pub fn bind_unix_listener(path: &Path, mode: Option<u32>) -> io::Result<BoundUnixSocket> {
  if path.file_name().is_none() {
    return Err(io::Error::new(ErrorKind::InvalidInput, format!("bind unix socket {}: invalid socket path", path.display())));
  }
  verify_unix_socket_target(path)?;
  let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
  let stage_dir = create_unix_stage_dir(parent, path)?;
  let staged_sock = stage_dir.join("s");
  let mut stage_guard = UnixSocketStageGuard { dir: stage_dir, sock: Some(staged_sock.clone()) };
  let listener = UnixListener::bind(&staged_sock).map_err(|e| {
    if e.kind() == ErrorKind::InvalidInput {
      io::Error::new(e.kind(), format!("bind unix socket {}: staged socket path {} exceeds OS sun_path limit ({e})", path.display(), staged_sock.display()))
    } else {
      io::Error::new(e.kind(), format!("bind unix socket {}: {e}", path.display()))
    }
  })?;
  let meta = std::fs::symlink_metadata(&staged_sock).map_err(|e| io::Error::new(e.kind(), format!("stat staged unix socket {}: {e}", path.display())))?;
  let (dev, ino) = (meta.dev(), meta.ino());
  if let Some(mode) = mode {
    std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(mode)).map_err(|e| io::Error::new(e.kind(), format!("set unix socket permissions {}: {e}", path.display())))?;
  }
  verify_unix_socket_target(path)?;
  std::fs::rename(&staged_sock, path).map_err(|e| io::Error::new(e.kind(), format!("publish unix socket {}: {e}", path.display())))?;
  stage_guard.sock = None;
  drop(stage_guard);
  Ok(BoundUnixSocket { listener, cleanup: UnixSocketCleanup::new(path.to_path_buf(), dev, ino) })
}
