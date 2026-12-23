use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Spawns a lightweight local HTTP/1.1 test server that accepts multiple connections
/// and delegates parsed `(method, path, headers, body)` to `handler`.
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
                let mut tmp = [0u8; 4096];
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
                let content_length: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = buf[(header_end + 4)..].to_vec();
                while body.len() < content_length {
                    match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                body.truncate(content_length);

                let (status, resp_headers, resp_body) = handler(method, path, headers, body).await;
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    302 => "Found",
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
