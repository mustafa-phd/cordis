use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static TEMP_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

/// RAII temporary directory guard that removes the directory on drop.
pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
  pub(crate) fn new(prefix: &str) -> Self {
    let dir = unique_temp_dir(prefix);
    std::fs::create_dir_all(&dir).unwrap();
    Self(dir)
  }

  pub(crate) fn path(&self) -> &Path {
    &self.0
  }
}

impl Drop for TempDirGuard {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

/// Returns a unique path inside `std::env::temp_dir()` scoped to this process and sequence number.
pub(crate) fn unique_temp_dir(prefix: &str) -> PathBuf {
  let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
  std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()))
}

/// Spawns a lightweight local HTTP/1.1 test server that reads full request bodies
/// (supporting both `Content-Length` and `Transfer-Encoding: chunked`) and passes
/// `(method, path, headers, body)` to `handler`.
pub(crate) async fn spawn_http_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
  F: Fn(String, String, BTreeMap<String, String>, Vec<u8>) -> Fut + Send + Sync + 'static,
  Fut: std::future::Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send + 'static,
{
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let handler = Arc::new(handler);

  let task = tokio::spawn(async move {
    loop {
      let Ok((mut socket, _)) = listener.accept().await else {
        break;
      };
      let handler = Arc::clone(&handler);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let header_end = loop {
          match socket.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
              buf.extend_from_slice(&tmp[..n]);
              if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
              }
            }
          }
        };
        let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let path = parts.next().unwrap_or("/").to_string();
        let mut headers = BTreeMap::new();
        for line in lines {
          if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
          }
        }

        let is_chunked = headers.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

        let mut body = Vec::new();
        let mut remainder = buf[(header_end + 4)..].to_vec();
        if is_chunked {
          loop {
            while !remainder.windows(2).any(|w| w == b"\r\n") {
              match socket.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => remainder.extend_from_slice(&tmp[..n]),
              }
            }
            let crlf = remainder.windows(2).position(|w| w == b"\r\n").unwrap();
            let size_str = std::str::from_utf8(&remainder[..crlf]).unwrap_or("0").split(';').next().unwrap_or("0").trim();
            let chunk_size = usize::from_str_radix(size_str, 16).unwrap_or(0);
            remainder.drain(..(crlf + 2));
            if chunk_size == 0 {
              break;
            }
            while remainder.len() < chunk_size + 2 {
              match socket.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => remainder.extend_from_slice(&tmp[..n]),
              }
            }
            body.extend_from_slice(&remainder[..chunk_size]);
            remainder.drain(..(chunk_size + 2));
          }
        } else {
          let content_length: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
          body = remainder;
          while body.len() < content_length {
            match socket.read(&mut tmp).await {
              Ok(0) | Err(_) => break,
              Ok(n) => body.extend_from_slice(&tmp[..n]),
            }
          }
          body.truncate(content_length);
        }

        let (status, resp_headers, resp_body) = handler(method, path, headers, body).await;
        let reason = match status {
          200 => "OK",
          201 => "Created",
          204 => "No Content",
          301 => "Moved Permanently",
          302 => "Found",
          303 => "See Other",
          307 => "Temporary Redirect",
          308 => "Permanent Redirect",
          400 => "Bad Request",
          404 => "Not Found",
          429 => "Too Many Requests",
          500 => "Internal Server Error",
          503 => "Service Unavailable",
          _ => "OK",
        };
        let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
        let mut has_cl = false;
        for (k, v) in &resp_headers {
          if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
          }
          out.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_cl {
          out.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
        }
        out.push_str("Connection: close\r\n\r\n");
        let _ = socket.write_all(out.as_bytes()).await;
        let _ = socket.write_all(&resp_body).await;
        let _ = socket.shutdown().await;
      });
    }
  });

  (format!("http://127.0.0.1:{}", addr.port()), task)
}

/// Spawns a raw HTTP/1.1 server that writes a custom response stream per connection.
pub(crate) async fn spawn_raw_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
  F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
  Fut: std::future::Future<Output = ()> + Send + 'static,
{
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let handler = Arc::new(handler);

  let task = tokio::spawn(async move {
    loop {
      let Ok((socket, _)) = listener.accept().await else {
        break;
      };
      let handler = Arc::clone(&handler);
      tokio::spawn(async move {
        handler(socket).await;
      });
    }
  });

  (format!("http://127.0.0.1:{}", addr.port()), task)
}

pub(crate) async fn read_http_request_head(socket: &mut tokio::net::TcpStream) -> String {
  let mut buf = Vec::new();
  let mut tmp = [0u8; 4096];
  loop {
    match socket.read(&mut tmp).await {
      Ok(0) | Err(_) => break,
      Ok(n) => {
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
          break;
        }
      }
    }
  }
  String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(feature = "tls")]
static TLS_CACHE_LOCK: std::sync::LazyLock<tokio::sync::RwLock<()>> = std::sync::LazyLock::new(|| tokio::sync::RwLock::new(()));

#[cfg(feature = "tls")]
pub(crate) async fn tls_cache_read_guard() -> tokio::sync::RwLockReadGuard<'static, ()> {
  TLS_CACHE_LOCK.read().await
}

#[cfg(not(feature = "tls"))]
pub(crate) struct TlsCacheGuard;

#[cfg(not(feature = "tls"))]
pub(crate) async fn tls_cache_read_guard() -> TlsCacheGuard {
  TlsCacheGuard
}

#[cfg(feature = "tls")]
pub(crate) fn tls_cache_read_guard_blocking() -> tokio::sync::RwLockReadGuard<'static, ()> {
  TLS_CACHE_LOCK.blocking_read()
}

#[cfg(not(feature = "tls"))]
pub(crate) fn tls_cache_read_guard_blocking() -> TlsCacheGuard {
  TlsCacheGuard
}

#[cfg(feature = "tls")]
pub(crate) fn tls_cache_exclusive_guard() -> tokio::sync::RwLockWriteGuard<'static, ()> {
  TLS_CACHE_LOCK.blocking_write()
}

#[cfg(feature = "tls")]
pub(crate) async fn tls_cache_write_guard() -> tokio::sync::RwLockWriteGuard<'static, ()> {
  TLS_CACHE_LOCK.write().await
}
