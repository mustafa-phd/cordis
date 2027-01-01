use super::Res;
use crate::protocol::ServerError;
pub use cordis_integrity::unix_socket::{BoundUnixSocket, UnixSocketCleanup, remove_unix_socket_if_owned};
use std::os::unix::net::UnixListener;
use std::path::Path;

pub fn bind_unix_listener(path: &str, mode: Option<u32>) -> Res<(UnixListener, UnixSocketCleanup)> {
  let BoundUnixSocket { listener, cleanup } = cordis_integrity::unix_socket::bind_unix_listener(Path::new(path), mode).map_err(|e| ServerError::internal(e.to_string()))?;
  Ok((listener, cleanup))
}
