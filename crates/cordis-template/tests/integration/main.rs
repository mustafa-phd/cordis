//! Comprehensive integration and security tests for `crates/cordis-template`.

mod atomic_reload;
mod cache_watcher;
mod components_css;
mod control_flow;
mod core_vm;
mod hardening;
mod security_ssr;
mod streaming_timeout;

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub(crate) async fn loopback_get(port: u16, target: &str) -> (u16, Vec<(String, String)>, String) {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;

  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("connect to loopback server");
  let req = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
  stream.write_all(req.as_bytes()).await.unwrap();
  stream.flush().await.unwrap();

  let mut buf = Vec::new();
  stream.read_to_end(&mut buf).await.unwrap();
  let split = buf.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP response header delimiter");
  let head = std::str::from_utf8(&buf[..split]).expect("UTF-8 HTTP response headers");
  let mut lines = head.split("\r\n");
  let status: u16 = lines.next().expect("HTTP status line").split_whitespace().nth(1).expect("status code").parse().expect("numeric status");
  let headers: Vec<_> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))).collect();
  let raw_body = &buf[split + 4..];
  let is_chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
  let body = if is_chunked {
    let mut out = Vec::new();
    let mut rest = raw_body;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
      let size_hex = std::str::from_utf8(&rest[..pos]).expect("chunk size").split(';').next().unwrap().trim();
      let size = usize::from_str_radix(size_hex, 16).expect("hex chunk size");
      rest = &rest[pos + 2..];
      if size == 0 {
        break;
      }
      out.extend_from_slice(&rest[..size]);
      rest = &rest[size + 2..];
    }
    out
  } else {
    raw_body.to_vec()
  };
  (status, headers, String::from_utf8(body).expect("UTF-8 response body"))
}
