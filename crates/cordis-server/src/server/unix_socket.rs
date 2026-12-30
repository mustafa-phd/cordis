use super::Res;
use crate::protocol::ServerError;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct BoundUnixSocket {
  pub path: String,
  pub dev: u64,
  pub ino: u64,
}

impl BoundUnixSocket {
  pub fn new(path: String, dev: u64, ino: u64) -> Self {
    Self { path, dev, ino }
  }

  pub fn id(&self) -> (u64, u64) {
    (self.dev, self.ino)
  }
}

pub fn remove_unix_socket_if_owned(sock: &BoundUnixSocket) {
  if let Ok(meta) = std::fs::symlink_metadata(&sock.path)
    && meta.dev() == sock.dev
    && meta.ino() == sock.ino
  {
    let _ = std::fs::remove_file(&sock.path);
  }
}

pub struct UnixSocketCleanup(pub(super) Option<BoundUnixSocket>);

impl UnixSocketCleanup {
  pub fn id(&self) -> Option<(u64, u64)> {
    self.0.as_ref().map(BoundUnixSocket::id)
  }

  pub fn disarm(&mut self) {
    self.0 = None;
  }

  pub fn into_bound(mut self) -> Option<BoundUnixSocket> {
    self.0.take()
  }
}

struct SpawnedSocketCleanup(Option<BoundUnixSocket>);

impl SpawnedSocketCleanup {
  fn run(mut self) {
    if let Some(sock) = self.0.take() {
      remove_unix_socket_if_owned(&sock);
    }
  }
}

impl Drop for SpawnedSocketCleanup {
  fn drop(&mut self) {
    if let Some(sock) = self.0.take() {
      remove_unix_socket_if_owned(&sock);
    }
  }
}

impl Drop for UnixSocketCleanup {
  fn drop(&mut self) {
    if let Some(sock) = self.0.take() {
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let cleanup = SpawnedSocketCleanup(Some(sock));
        drop(handle.spawn_blocking(move || cleanup.run()));
      } else {
        remove_unix_socket_if_owned(&sock);
      }
    }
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

fn verify_unix_socket_target(path: &str) -> Res {
  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      ensure!(meta.file_type().is_socket(), ServerError::internal(format!("bind unix socket {path}: path already exists and is not a socket")));
      match UnixStream::connect(path) {
        Ok(_) => Err(ServerError::internal(format!("bind unix socket {path}: socket is already in use"))),
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => Ok(()),
        Err(e) => Err(ServerError::internal(format!("probe unix socket {path}: {e}"))),
      }
    }
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
    Err(e) => Err(ServerError::internal(format!("stat unix socket {path}: {e}"))),
  }
}

fn create_unix_stage_dir(parent: Option<&Path>, path: &str) -> Res<PathBuf> {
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
      Err(e) => return Err(ServerError::internal(format!("create unix socket staging directory for {path}: {e}"))),
    }
  }
  Err(ServerError::internal(format!("create unix socket staging directory for {path}: too many name collisions")))
}

pub fn bind_unix_listener(path: &str, mode: Option<u32>) -> Res<(UnixListener, UnixSocketCleanup)> {
  let target = Path::new(path);
  ensure!(target.file_name().is_some(), ServerError::internal(format!("bind unix socket {path}: invalid socket path")));
  verify_unix_socket_target(path)?;
  let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
  let stage_dir = create_unix_stage_dir(parent, path)?;
  let staged_sock = stage_dir.join("s");
  let mut stage_guard = UnixSocketStageGuard { dir: stage_dir, sock: Some(staged_sock.clone()) };
  let listener = UnixListener::bind(&staged_sock).map_err(|e| {
    if e.kind() == ErrorKind::InvalidInput {
      ServerError::internal(format!("bind unix socket {path}: staged socket path {} exceeds OS sun_path limit ({e})", staged_sock.display()))
    } else {
      ServerError::internal(format!("bind unix socket {path}: {e}"))
    }
  })?;
  let meta = std::fs::symlink_metadata(&staged_sock).map_err(|e| ServerError::internal(format!("stat staged unix socket {path}: {e}")))?;
  let (dev, ino) = (meta.dev(), meta.ino());
  if let Some(mode) = mode {
    std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(mode)).map_err(|e| ServerError::internal(format!("set unix socket permissions {path}: {e}")))?;
  }
  verify_unix_socket_target(path)?;
  std::fs::rename(&staged_sock, target).map_err(|e| ServerError::internal(format!("publish unix socket {path}: {e}")))?;
  stage_guard.sock = None;
  drop(stage_guard);
  Ok((listener, UnixSocketCleanup(Some(BoundUnixSocket { path: path.to_owned(), dev, ino }))))
}
