use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{Http, HttpConfig, HttpError, HttpErrorCode, NtexHttpTransport, NtexTransportConfig, ProxyConfig, RequestBody};
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

async fn read_head(sock: &mut TcpStream, leftover: &mut Vec<u8>) -> Option<(String, Vec<(String, String)>)> {
  let mut tmp = [0u8; 4096];
  let header_end = loop {
    if let Some(pos) = leftover.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    leftover.extend_from_slice(&tmp[..n]);
  };
  let head_text = String::from_utf8_lossy(&leftover[..header_end]).into_owned();
  let mut lines = head_text.split("\r\n");
  let req_line = lines.next()?.to_owned();
  let mut headers = Vec::new();
  for line in lines {
    if line.is_empty() {
      break;
    }
    if let Some((k, v)) = line.split_once(':') {
      headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }
  }
  leftover.drain(..header_end);
  Some((req_line, headers))
}

async fn read_chunked_wire_step(sock: &mut TcpStream, leftover: &mut Vec<u8>) -> Option<Option<Vec<u8>>> {
  let mut tmp = [0u8; 4096];
  let line_end = loop {
    if let Some(pos) = leftover.windows(2).position(|w| w == b"\r\n") {
      break pos;
    }
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    leftover.extend_from_slice(&tmp[..n]);
  };
  let size_str = std::str::from_utf8(&leftover[..line_end]).ok()?.trim().to_owned();
  leftover.drain(..line_end + 2);
  let size = usize::from_str_radix(&size_str, 16).ok()?;
  if size == 0 {
    while leftover.len() < 2 {
      let n = sock.read(&mut tmp).await.ok()?;
      if n == 0 {
        return None;
      }
      leftover.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&leftover[..2], b"\r\n");
    leftover.drain(..2);
    return Some(None);
  }
  while leftover.len() < size + 2 {
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    leftover.extend_from_slice(&tmp[..n]);
  }
  let data: Vec<u8> = leftover.drain(..size).collect();
  assert_eq!(&leftover[..2], b"\r\n");
  leftover.drain(..2);
  Some(Some(data))
}

fn single_worker_proxy_http(proxy_port: u16) -> (Context, Http) {
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let cfg = HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{proxy_port}")));
  let http = Http::register_with(&ctx, cfg, fs, transport).unwrap();
  (ctx, http)
}

#[tokio::test]
async fn proxy_http_rejects_te_cl_invalid_transfer_encoding_and_malformed_chunks() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let accepted = Arc::new(AtomicUsize::new(0));
  let accepted_srv = Arc::clone(&accepted);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      accepted_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _)) = read_head(&mut sock, &mut leftover).await {
          let resp: &[u8] = if req_line.contains("/te-cl") {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
          } else if req_line.contains("/te-not-final") {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
          } else if req_line.contains("/te-unknown") {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello"
          } else if req_line.contains("/te-dup-chunked") {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
          } else if req_line.contains("/bad-chunk-plus") {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"
          } else if req_line.contains("/bad-chunk-crlf") {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"
          } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
          };
          if sock.write_all(resp).await.is_err() {
            break;
          }
          let _ = sock.flush().await;
        }
      });
    }
  });

  let (_ctx, http) = single_worker_proxy_http(port);

  for path in ["/te-cl", "/te-not-final", "/te-unknown", "/te-dup-chunked"] {
    let err = http.get(format!("http://example.test{path}")).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "path={path}, got: {err}");
    let conns_after_err = accepted.load(Ordering::SeqCst);
    let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean, "clean-ok");
    assert!(accepted.load(Ordering::SeqCst) > conns_after_err, "path={path} socket must not be pooled");
  }

  for path in ["/bad-chunk-plus", "/bad-chunk-crlf"] {
    let resp = http.get(format!("http://example.test{path}")).send().await.unwrap();
    let err = resp.bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "path={path}, got: {err}");
    let conns_after_err = accepted.load(Ordering::SeqCst);
    let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean, "clean-ok");
    assert!(accepted.load(Ordering::SeqCst) > conns_after_err, "path={path} socket must not be pooled");
  }

  srv.abort();
}

#[tokio::test]
async fn proxy_http_rejects_unbounded_1xx_informational_response_flood() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let accepted = Arc::new(AtomicUsize::new(0));
  let accepted_srv = Arc::clone(&accepted);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      accepted_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _)) = read_head(&mut sock, &mut leftover).await {
          if req_line.contains("/info-ok") {
            let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            if sock.write_all(wire).await.is_err() {
              break;
            }
          } else if req_line.contains("/info-flood") {
            for _ in 0..256 {
              if sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
                break;
              }
            }
            break;
          } else if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok").await.is_err() {
            break;
          }
          let _ = sock.flush().await;
        }
      });
    }
  });

  let (_ctx, http) = single_worker_proxy_http(port);

  let ok = http.get("http://example.test/info-ok").send().await.unwrap().text().await.unwrap();
  assert_eq!(ok, "ok");

  let err = tokio::time::timeout(Duration::from_secs(2), http.get("http://example.test/info-flood").send()).await.expect("1xx flood must be rejected promptly").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err}");

  let conns_after_flood = accepted.load(Ordering::SeqCst);
  let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean, "clean-ok");
  assert!(accepted.load(Ordering::SeqCst) > conns_after_flood, "1xx-flooded socket must be closed, not pooled");

  srv.abort();
}

#[tokio::test]
async fn proxy_http_rejects_unbounded_chunked_trailer_flood() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let accepted = Arc::new(AtomicUsize::new(0));
  let accepted_srv = Arc::clone(&accepted);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      accepted_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _)) = read_head(&mut sock, &mut leftover).await {
          if req_line.contains("/trailer-flood") {
            if sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n").await.is_err() {
              break;
            }
            for i in 0..512 {
              let line = format!("X-Flood-{i}: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
              if sock.write_all(line.as_bytes()).await.is_err() {
                break;
              }
            }
            break;
          } else if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok").await.is_err() {
            break;
          }
          let _ = sock.flush().await;
        }
      });
    }
  });

  let (_ctx, http) = single_worker_proxy_http(port);

  let resp = http.get("http://example.test/trailer-flood").send().await.unwrap();
  let err = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("trailer flood must be rejected promptly").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err}");

  let conns_after_flood = accepted.load(Ordering::SeqCst);
  let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean, "clean-ok");
  assert!(accepted.load(Ordering::SeqCst) > conns_after_flood, "trailer-flooded socket must be closed, not pooled");

  srv.abort();
}

#[tokio::test]
async fn proxy_http_stream_upload_caller_chunked_and_incremental_flushing() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let chunk1_seen = Arc::new(Notify::new());
  let chunk1_seen_srv = Arc::clone(&chunk1_seen);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let notify = Arc::clone(&chunk1_seen_srv);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        let Some((_req_line, headers)) = read_head(&mut sock, &mut leftover).await else {
          return;
        };
        let te_headers: Vec<&str> = headers.iter().filter(|(k, _)| k == "transfer-encoding").map(|(_, v)| v.as_str()).collect();
        assert_eq!(te_headers, vec!["chunked"], "expected single Transfer-Encoding: chunked header");

        // Must receive chunk 1 before producer sends chunk 2 (proves incremental flushing).
        let first = read_chunked_wire_step(&mut sock, &mut leftover).await.expect("expected chunk 1").expect("chunk 1 must be non-empty");
        assert_eq!(first, b"hello");
        notify.notify_one();

        let mut full = first;
        while let Some(part) = read_chunked_wire_step(&mut sock, &mut leftover).await.expect("valid chunked frame") {
          full.extend_from_slice(&part);
        }
        let body = format!("rx:{}", String::from_utf8_lossy(&full));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.flush().await;
      });
    }
  });

  let (_ctx, http) = single_worker_proxy_http(port);

  for with_caller_te in [true, false] {
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
    let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    let http_client = http.clone();

    let send_task = tokio::spawn(async move {
      let mut req = http_client.post("http://example.test/stream-upload").body(RequestBody::stream(body_stream, Some("text/plain".into())));
      if with_caller_te {
        req = req.header("transfer-encoding", "chunked");
      }
      req.send().await.unwrap().text().await.unwrap()
    });

    tx.send(Ok(Bytes::from_static(b"hello"))).unwrap();
    tokio::time::timeout(Duration::from_secs(2), chunk1_seen.notified()).await.expect("proxy must receive chunk 1 incrementally before stream EOF");
    tx.send(Ok(Bytes::from_static(b" world"))).unwrap();
    drop(tx);

    let reply = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("upload response").unwrap();
    assert_eq!(reply, "rx:hello world");
  }

  // Invalid caller Transfer-Encoding combinations must be rejected cleanly with ConfigError.
  let err_bad_te = http.post("http://example.test/bad-te").header("transfer-encoding", "gzip").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
  assert_eq!(err_bad_te.code(), Some(HttpErrorCode::ConfigError));

  let err_te_cl =
    http.post("http://example.test/bad-te-cl").header("transfer-encoding", "chunked").header("content-length", "5").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
  assert_eq!(err_te_cl.code(), Some(HttpErrorCode::ConfigError));

  let err_te_order = http.post("http://example.test/bad-te-order").header("transfer-encoding", "chunked, gzip").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
  assert_eq!(err_te_order.code(), Some(HttpErrorCode::ConfigError));

  srv.abort();
}

#[tokio::test]
async fn direct_and_proxy_http_strictly_reject_malformed_headers_and_framing() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let accepted = Arc::new(AtomicUsize::new(0));
  let accepted_srv = Arc::clone(&accepted);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      accepted_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _)) = read_head(&mut sock, &mut leftover).await {
          let resp: &[u8] = if req_line.contains("/missing-colon") {
            b"HTTP/1.1 200 OK\r\nBadHeaderWithoutColon\r\nContent-Length: 2\r\n\r\nok"
          } else if req_line.contains("/obs-fold-sp") {
            b"HTTP/1.1 200 OK\r\nX-Test: a\r\n folded\r\nContent-Length: 2\r\n\r\nok"
          } else if req_line.contains("/obs-fold-tab") {
            b"HTTP/1.1 200 OK\r\nX-Test: a\r\n\tfolded\r\nContent-Length: 2\r\n\r\nok"
          } else if req_line.contains("/te-cl-conflict") {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
          } else if req_line.contains("/cl-dup-conflict") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello"
          } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
          };
          if sock.write_all(resp).await.is_err() {
            break;
          }
          let _ = sock.flush().await;
        }
      });
    }
  });

  // Direct HTTP client (no proxy)
  let direct_ctx = Context::new();
  let direct_transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let direct_http = Http::register_with(&direct_ctx, HttpConfig::default(), Arc::new(Fs::new()), direct_transport).unwrap();
  // Proxied HTTP client
  let (_proxy_ctx, proxy_http) = single_worker_proxy_http(port);

  for (mode, http, base) in [("direct", &direct_http, format!("http://127.0.0.1:{port}")), ("proxy", &proxy_http, "http://example.test".to_owned())] {
    for path in ["/missing-colon", "/obs-fold-sp", "/obs-fold-tab", "/te-cl-conflict", "/cl-dup-conflict"] {
      let err = http.get(format!("{base}{path}")).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "mode={mode} path={path}, got: {err}");
      let conns_after_err = accepted.load(Ordering::SeqCst);
      let clean = http.get(format!("{base}/clean")).send().await.unwrap().text().await.unwrap();
      assert_eq!(clean, "clean-ok");
      assert!(accepted.load(Ordering::SeqCst) > conns_after_err, "mode={mode} path={path} socket must not be pooled");
    }
  }

  srv.abort();
}

#[tokio::test]
async fn proxy_http_interim_100_continue_does_not_corrupt_body_containing_space_slash() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let interim_sent = Arc::new(Notify::new());
  let interim_sent_srv = Arc::clone(&interim_sent);
  let seen_req_lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let seen_req_lines_srv = Arc::clone(&seen_req_lines);

  let chunk1 = b"part1 ";
  let chunk2 = b"payload /not-a-path HTTP/1.1 /more";
  let expected_body: Vec<u8> = [chunk1.as_slice(), chunk2.as_slice()].concat();
  let expected_len = expected_body.len();

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let interim_sent_conn = Arc::clone(&interim_sent_srv);
      let seen_conn = Arc::clone(&seen_req_lines_srv);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, headers)) = read_head(&mut sock, &mut leftover).await {
          seen_conn.lock().unwrap().push(req_line.clone());
          if req_line.starts_with("POST ") {
            let cl: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).expect("Content-Length header must be present");
            assert_eq!(cl, expected_len);

            // Wait for chunk 1, then send interim 100 Continue before notifying producer to send chunk 2.
            let mut tmp = [0u8; 4096];
            while leftover.len() < chunk1.len() {
              let n = sock.read(&mut tmp).await.unwrap();
              assert!(n > 0, "unexpected EOF before chunk 1");
              leftover.extend_from_slice(&tmp[..n]);
            }
            sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
            interim_sent_conn.notify_one();

            while leftover.len() < cl {
              let n = sock.read(&mut tmp).await.unwrap();
              assert!(n > 0, "unexpected EOF reading fixed body");
              leftover.extend_from_slice(&tmp[..n]);
            }
            let body1: Vec<u8> = leftover.drain(..cl).collect();
            let resp1 = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body1.len());
            sock.write_all(resp1.as_bytes()).await.unwrap();
            sock.write_all(&body1).await.unwrap();
            sock.flush().await.unwrap();
          } else {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nnext-ok").await.unwrap();
            sock.flush().await.unwrap();
            break;
          }
        }
      });
    }
  });

  let (_ctx, http) = single_worker_proxy_http(port);
  let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
  let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
  let http_client = http.clone();

  let send_task = tokio::spawn(async move {
    http_client
      .post("http://example.test/upload")
      .header("content-length", expected_len.to_string())
      .body(RequestBody::stream(body_stream, Some("text/plain".into())))
      .send()
      .await
      .unwrap()
      .bytes()
      .await
      .unwrap()
  });

  tx.send(Ok(Bytes::from_static(chunk1))).unwrap();
  tokio::time::timeout(Duration::from_secs(2), interim_sent.notified()).await.expect("proxy must send 100 Continue");
  // Yield briefly so ntex worker reads the 100 Continue frame before chunk 2 is written.
  tokio::time::sleep(Duration::from_millis(25)).await;
  tx.send(Ok(Bytes::from_static(chunk2))).unwrap();
  drop(tx);

  let echoed = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("POST response").unwrap();
  assert_eq!(echoed.as_ref(), expected_body.as_slice(), "body containing \" /\" must arrive intact without origin injection");

  let next = http.get("http://example.test/after").send().await.unwrap().text().await.unwrap();
  assert_eq!(next, "next-ok");

  let lines = seen_req_lines.lock().unwrap().clone();
  assert_eq!(lines[0], "POST http://example.test/upload HTTP/1.1");
  assert_eq!(lines[1], "GET http://example.test/after HTTP/1.1");

  srv.abort();
}
