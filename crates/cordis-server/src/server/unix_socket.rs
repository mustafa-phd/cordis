use super::Res;
use crate::protocol::ServerError;
use cordis_integrity::unix_socket as integrity_unix_socket;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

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
  let _ = integrity_unix_socket::remove_unix_socket_if_owned(Path::new(&sock.path), sock.dev, sock.ino);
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

impl Drop for UnixSocketCleanup {
  fn drop(&mut self) {
    if let Some(sock) = self.0.take() {
      let guard = integrity_unix_socket::UnixSocketCleanup::new(PathBuf::from(sock.path), sock.dev, sock.ino);
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(move || drop(guard)));
      } else {
        drop(guard);
      }
    }
  }
}

pub fn bind_unix_listener(path: &str, mode: Option<u32>) -> Res<(UnixListener, UnixSocketCleanup)> {
  let integrity_unix_socket::BoundUnixSocket { listener, mut cleanup } = integrity_unix_socket::bind_unix_listener(Path::new(path), mode).map_err(|e| ServerError::internal(e.to_string()))?;
  let sock = cleanup.take().map(|(_, dev, ino)| BoundUnixSocket::new(path.to_owned(), dev, ino));
  Ok((listener, UnixSocketCleanup(sock)))
}
