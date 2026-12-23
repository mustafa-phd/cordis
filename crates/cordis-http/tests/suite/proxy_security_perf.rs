use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
  DnsCacheConfig, Http, HttpConfig, HttpErrorCode, NoProxy, NtexHttpTransport, NtexTransportConfig, ProxyConfig, RequestConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, from_postcard_bytes,
  to_postcard_bytes, validate_http_config,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use url::Url;

async fn read_one_request(sock: &mut TcpStream, leftover: &mut Vec<u8>) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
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
  let mut content_len = 0usize;
  for line in lines {
    if line.is_empty() {
      break;
    }
    if let Some((k, v)) = line.split_once(':') {
      let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim().to_owned());
      if kl == "content-length" {
        content_len = vt.parse().unwrap_or(0);
      }
      headers.push((kl, vt));
    }
  }
  leftover.drain(..header_end);
  while leftover.len() < content_len {
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      break;
    }
    leftover.extend_from_slice(&tmp[..n]);
  }
  let body: Vec<u8> = leftover.drain(..content_len.min(leftover.len())).collect();
  Some((req_line, headers, body))
}

#[tokio::test]
async fn proxy_ssrf_pins_http_absolute_form_and_https_connect_and_blocks_rebinding() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let observed = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
  let observed_srv = Arc::clone(&observed);

  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let obs = Arc::clone(&observed_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let Some((req_line, headers, _)) = read_one_request(&mut sock, &mut buf).await else {
          return;
        };
        let host_hdr = headers.iter().find(|(k, _)| k == "host").map(|(_, v)| v.clone());
        obs.lock().unwrap().push((req_line.clone(), host_hdr));
        if req_line.starts_with("CONNECT ") {
          let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        } else if req_line.contains("rebind.example") {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\nConnection: close\r\n\r\nINTERNAL_CANARY_TOKEN").await;
        } else {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\npinned-ok").await;
        }
      });
    }
  });

  let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), |host, _| match host {
    "rebind.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
    "v6.example" => Ok(vec![IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 0x0001, 0, 0, 0, 1))]),
    "other.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))]),
    _ => Err("unknown host".to_owned()),
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(false), proxy: Some(ProxyConfig::all(format!("http://127.0.0.1:{}", proxy_addr.port()))), ..HttpConfig::default() };
  let http = Http::register_with(&ctx, http_cfg, fs, transport).unwrap();

  // 1. Plain HTTP default port: request-target uses pinned IPv4, Host keeps original hostname
  let body = http.request("http://rebind.example/secret", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
  assert_eq!(body, "pinned-ok");

  // 2. Plain HTTP non-default port + query: preserves port and query
  let body = http.request("http://rebind.example:8080/secret?k=1", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
  assert_eq!(body, "pinned-ok");

  // 3. Plain HTTP IPv6 pinned address: bracketed in request-target
  let body = http.request("http://v6.example/v6", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
  assert_eq!(body, "pinned-ok");

  // 4. HTTPS CONNECT IPv4, IPv6 non-default port, and second distinct host (verifies pool key isolation)
  #[cfg(feature = "tls")]
  {
    let err1 = http.request("https://rebind.example/secret", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
    assert_eq!(err1.code(), Some(HttpErrorCode::NetworkError));
    let err2 = http.request("https://v6.example:8443/v6", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
    assert_eq!(err2.code(), Some(HttpErrorCode::NetworkError));
    let err3 = http.request("https://other.example/x", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
    assert_eq!(err3.code(), Some(HttpErrorCode::NetworkError));
  }

  // 5. Non-SSRF (block_private_ips = false) keeps raw hostname behavior
  let unpinned_body = http.request("http://rebind.example/open", RequestConfig::new().block_private_ips(false)).await.unwrap().text().await.unwrap();
  assert_eq!(unpinned_body, "INTERNAL_CANARY_TOKEN");

  let obs = observed.lock().unwrap().clone();
  assert_eq!(obs[0], ("GET http://93.184.216.34/secret HTTP/1.1".into(), Some("rebind.example".into())));
  assert_eq!(obs[1], ("GET http://93.184.216.34:8080/secret?k=1 HTTP/1.1".into(), Some("rebind.example:8080".into())));
  assert_eq!(obs[2], ("GET http://[2606:2800:220:1::1]/v6 HTTP/1.1".into(), Some("v6.example".into())));
  #[cfg(feature = "tls")]
  {
    assert_eq!(obs[3], ("CONNECT 93.184.216.34:443 HTTP/1.1".into(), Some("93.184.216.34:443".into())));
    assert_eq!(obs[4], ("CONNECT [2606:2800:220:1::1]:8443 HTTP/1.1".into(), Some("[2606:2800:220:1::1]:8443".into())));
    assert_eq!(obs[5], ("CONNECT 93.184.216.35:443 HTTP/1.1".into(), Some("93.184.216.35:443".into())));
    assert_eq!(obs[6], ("GET http://rebind.example/open HTTP/1.1".into(), Some("rebind.example".into())));
  }
  #[cfg(not(feature = "tls"))]
  {
    assert_eq!(obs[3], ("GET http://rebind.example/open HTTP/1.1".into(), Some("rebind.example".into())));
  }

  proxy_srv.abort();
}

#[tokio::test]
async fn proxy_chunked_streaming_rejects_oversized_chunk_immediately_without_buffering() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let release = Arc::new(Notify::new());
  let release_srv = Arc::clone(&release);

  let proxy_srv = tokio::spawn(async move {
    let Ok((mut sock, _)) = proxy_listener.accept().await else {
      return;
    };
    let mut buf = Vec::new();
    let Some(_) = read_one_request(&mut sock, &mut buf).await else {
      return;
    };
    // Declare a 2 MiB single chunk, send only 64 KiB, then pause indefinitely until notified.
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n200000\r\n").await;
    let _ = sock.write_all(&vec![b'a'; 64 * 1024]).await;
    let _ = sock.flush().await;
    release_srv.notified().await;
  });

  let ctx = Context::new();
  let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port())));
  cfg.max_body_bytes = Some(1024);
  let http = Http::register(&ctx, cfg).unwrap();

  let resp = http.get("http://example.test/large-chunk").send().await.unwrap();
  let err = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("must reject oversized chunk immediately without waiting for remainder").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  release.notify_one();
  proxy_srv.abort();
}

#[tokio::test]
async fn proxy_chunked_streaming_handles_multi_slice_chunks_over_64kib() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();

  let first_chunk = vec![b'X'; 200 * 1024];
  let second_chunk = vec![b'Y'; 10 * 1024];
  let mut expected = Vec::with_capacity(first_chunk.len() + second_chunk.len());
  expected.extend_from_slice(&first_chunk);
  expected.extend_from_slice(&second_chunk);

  let c1 = first_chunk.clone();
  let c2 = second_chunk.clone();
  let proxy_srv = tokio::spawn(async move {
    let Ok((mut sock, _)) = proxy_listener.accept().await else {
      return;
    };
    let mut buf = Vec::new();
    let Some(_) = read_one_request(&mut sock, &mut buf).await else {
      return;
    };
    let mut wire = Vec::new();
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    wire.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
    wire.extend_from_slice(&c1);
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
    wire.extend_from_slice(&c2);
    wire.extend_from_slice(b"\r\n0\r\n\r\n");
    let _ = sock.write_all(&wire).await;
    let _ = sock.flush().await;
  });

  let ctx = Context::new();
  let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port())));
  cfg.max_body_bytes = Some(256 * 1024);
  let http = Http::register(&ctx, cfg).unwrap();

  let got = http.get("http://example.test/multi-slice").send().await.unwrap().bytes().await.unwrap();
  assert_eq!(got.len(), expected.len());
  assert_eq!(got.as_ref(), expected.as_slice());

  proxy_srv.abort();
}

#[tokio::test]
async fn proxy_http_keep_alive_reuses_connections_across_200_requests() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let accepted_conns = Arc::new(AtomicUsize::new(0));
  let total_reqs = Arc::new(AtomicUsize::new(0));
  let close_headers = Arc::new(AtomicUsize::new(0));

  let (c_srv, r_srv, cl_srv) = (Arc::clone(&accepted_conns), Arc::clone(&total_reqs), Arc::clone(&close_headers));
  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      c_srv.fetch_add(1, Ordering::SeqCst);
      let (reqs, closes) = (Arc::clone(&r_srv), Arc::clone(&cl_srv));
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((_req_line, headers, _body)) = read_one_request(&mut sock, &mut leftover).await {
          reqs.fetch_add(1, Ordering::SeqCst);
          let has_close = headers.iter().any(|(k, v)| k == "connection" && v.eq_ignore_ascii_case("close"));
          if has_close {
            closes.fetch_add(1, Ordering::SeqCst);
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            break;
          }
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        }
      });
    }
  });

  let ctx = Context::new();
  let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port())));
  cfg.keep_alive = Some(true);
  let http = Http::register(&ctx, cfg).unwrap();

  for i in 0..200 {
    let body = http.get(format!("http://example.test/ka/{i}")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(total_reqs.load(Ordering::SeqCst), 200);
  assert!(accepted_conns.load(Ordering::SeqCst) <= 2, "expected <= 2 TCP connections (DEFAULT_WORKERS), got {}", accepted_conns.load(Ordering::SeqCst));
  assert_eq!(close_headers.load(Ordering::SeqCst), 0, "expected zero connection: close headers with keep_alive=true");

  // keep_alive = Some(false) must send connection: close and never reuse
  let before_conns = accepted_conns.load(Ordering::SeqCst);
  let no_ka_http = http.extend(HttpConfig { keep_alive: Some(false), ..HttpConfig::default() });
  for i in 0..4 {
    let body = no_ka_http.get(format!("http://example.test/noka/{i}")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(accepted_conns.load(Ordering::SeqCst) - before_conns, 4);
  assert_eq!(close_headers.load(Ordering::SeqCst), 4);

  // Explicit Connection: close header must also avoid reuse
  let before_explicit = accepted_conns.load(Ordering::SeqCst);
  for i in 0..3 {
    let body = http.get(format!("http://example.test/explicit-close/{i}")).header("connection", "close").send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(accepted_conns.load(Ordering::SeqCst) - before_explicit, 3);
  assert_eq!(close_headers.load(Ordering::SeqCst), 7);

  proxy_srv.abort();
}

#[tokio::test]
async fn proxy_http_stale_pooled_socket_retries_once_for_get_and_post() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let conn_num = Arc::new(AtomicUsize::new(0));
  let conn_num_srv = Arc::clone(&conn_num);

  // Every connection serves 1 request WITHOUT Connection: close, then immediately closes the socket.
  // The client caches the socket, checks it out on the next request, hits EOF, and retries once on a fresh socket.
  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let n = conn_num_srv.fetch_add(1, Ordering::SeqCst) + 1;
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        let Some((req_line, _headers, body)) = read_one_request(&mut sock, &mut leftover).await else {
          return;
        };
        let payload = format!("conn{n}:{req_line}:{}", String::from_utf8_lossy(&body));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.flush().await;
        let _ = sock.shutdown().await;
      });
    }
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let http = Http::register_with(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port()))), fs, transport).unwrap();

  let b1 = http.get("http://example.test/one").send().await.unwrap().text().await.unwrap();
  assert!(b1.starts_with("conn1:GET http://example.test/one HTTP/1.1:"));

  // Stale socket retry on GET
  let b2 = http.get("http://example.test/two").send().await.unwrap().text().await.unwrap();
  assert!(b2.starts_with("conn2:GET http://example.test/two HTTP/1.1:"));

  // Stale socket retry on buffered POST
  let b3 = http.post("http://example.test/three").body("payload-xyz").send().await.unwrap().text().await.unwrap();
  assert_eq!(b3, "conn3:POST http://example.test/three HTTP/1.1:payload-xyz");

  proxy_srv.abort();
}

#[tokio::test]
async fn proxy_http_stream_body_never_reuses_stale_pooled_socket() {
  use bytes::Bytes;
  use cordis_http::{HttpError, RequestBody};
  use futures_util::stream;

  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let conn_num = Arc::new(AtomicUsize::new(0));
  let conn_num_srv = Arc::clone(&conn_num);
  let conn1_closed = Arc::new(tokio::sync::Notify::new());
  let conn1_closed_srv = Arc::clone(&conn1_closed);

  // Connection 1 serves a keep-alive GET response then immediately closes the idle socket.
  // Connection 2 receives a chunked RequestBody::Stream POST and echoes the streamed body.
  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let n = conn_num_srv.fetch_add(1, Ordering::SeqCst) + 1;
      let conn1_closed = Arc::clone(&conn1_closed_srv);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        let Some((req_line, headers, mut body)) = read_one_request(&mut sock, &mut leftover).await else {
          return;
        };
        let is_chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
        if is_chunked {
          let mut tmp = [0u8; 4096];
          loop {
            while !leftover.windows(2).any(|w| w == b"\r\n") {
              let Ok(read) = sock.read(&mut tmp).await else {
                return;
              };
              if read == 0 {
                return;
              }
              leftover.extend_from_slice(&tmp[..read]);
            }
            let pos = leftover.windows(2).position(|w| w == b"\r\n").unwrap();
            let sz_str = std::str::from_utf8(&leftover[..pos]).unwrap().trim().to_owned();
            leftover.drain(..pos + 2);
            let sz = usize::from_str_radix(&sz_str, 16).unwrap();
            if sz == 0 {
              break;
            }
            while leftover.len() < sz + 2 {
              let Ok(read) = sock.read(&mut tmp).await else {
                return;
              };
              if read == 0 {
                return;
              }
              leftover.extend_from_slice(&tmp[..read]);
            }
            body.extend_from_slice(&leftover[..sz]);
            leftover.drain(..sz + 2);
          }
        }
        let payload = format!("conn{n}:{req_line}:{}", String::from_utf8_lossy(&body));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.flush().await;
        let _ = sock.shutdown().await;
        drop(sock);
        if n == 1 {
          conn1_closed.notify_one();
        }
      });
    }
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let http = Http::register_with(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port()))), fs, transport).unwrap();

  // Request 1 populates the proxy keep-alive pool; the server closes the idle socket right after.
  let b1 = http.get("http://example.test/prime").send().await.unwrap().text().await.unwrap();
  assert_eq!(b1, "conn1:GET http://example.test/prime HTTP/1.1:");

  // Deterministically wait until connection 1 has shut down and dropped its socket (sending FIN).
  tokio::time::timeout(Duration::from_secs(2), conn1_closed.notified()).await.expect("connection 1 should close promptly");

  // Request 2 uses a non-replayable RequestBody::Stream; it must dial a fresh proxy connection
  // instead of checking out the stale pooled socket and failing mid-stream.
  let chunks = vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload-ok"))];
  let b2 = http.post("http://example.test/upload").body(RequestBody::stream(stream::iter(chunks), Some("text/plain".into()))).send().await.unwrap().text().await.unwrap();
  assert_eq!(b2, "conn2:POST http://example.test/upload HTTP/1.1:stream-payload-ok");

  proxy_srv.abort();
}

#[tokio::test]
async fn proxy_http_chunked_trailers_and_eof_and_dropped_stream_pool_invariants() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let accepted_conns = Arc::new(AtomicUsize::new(0));
  let accepted_srv = Arc::clone(&accepted_conns);

  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      accepted_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _headers, _body)) = read_one_request(&mut sock, &mut leftover).await {
          if req_line.contains("/trailers") {
            let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: abc123\r\nX-Trailer-Two: ok\r\n\r\n";
            if sock.write_all(wire).await.is_err() {
              break;
            }
          } else if req_line.contains("/after-trailers") {
            if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean").await.is_err() {
              break;
            }
          } else if req_line.contains("/eof-body") {
            // EOF-delimited response (no Content-Length, no Transfer-Encoding)
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\neof-data").await;
            let _ = sock.shutdown().await;
            break;
          } else if req_line.contains("/dropped-stream") {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n").await;
            // Keep open briefly; consumer drops response without finishing body
            let mut drain = [0u8; 64];
            let _ = sock.read(&mut drain).await;
            break;
          } else {
            if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh").await.is_err() {
              break;
            }
          }
        }
      });
    }
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let http = Http::register_with(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port()))), fs, transport).unwrap();

  // 1. Chunked response with multiple trailer headers followed by another request on the SAME pooled socket
  let r1 = http.get("http://example.test/trailers").send().await.unwrap().text().await.unwrap();
  assert_eq!(r1, "hello world");
  let r2 = http.get("http://example.test/after-trailers").send().await.unwrap().text().await.unwrap();
  assert_eq!(r2, "clean");
  assert_eq!(accepted_conns.load(Ordering::SeqCst), 1, "chunked response with trailers must drain cleanly and reuse socket");

  // 2. EOF-delimited body must never return socket to pool
  let r3 = http.get("http://example.test/eof-body").send().await.unwrap().text().await.unwrap();
  assert_eq!(r3, "eof-data");
  let conns_after_eof = accepted_conns.load(Ordering::SeqCst);
  let r4 = http.get("http://example.test/fresh-after-eof").send().await.unwrap().text().await.unwrap();
  assert_eq!(r4, "fresh");
  assert_eq!(accepted_conns.load(Ordering::SeqCst), conns_after_eof + 1, "EOF-delimited socket must not be pooled");

  // 3. Dropped streaming response must never return socket to pool
  let conns_before_drop = accepted_conns.load(Ordering::SeqCst);
  let resp_dropped = http.get("http://example.test/dropped-stream").send().await.unwrap();
  drop(resp_dropped);
  let r5 = http.get("http://example.test/fresh-after-drop").send().await.unwrap().text().await.unwrap();
  assert_eq!(r5, "fresh");
  assert!(accepted_conns.load(Ordering::SeqCst) > conns_before_drop, "dropped streaming response must not return socket to pool");

  proxy_srv.abort();
}

#[tokio::test]
async fn precompiled_no_proxy_parity_serde_validation_extend_and_scaling() {
  // 1. Serde (JSON + postcard), Clone, PartialEq, Debug, and rules() preservation
  let np = NoProxy::from_string("Example.COM, .corp.local, api.test:8443, 127.0.0.1, [::1]:9000, 10.0.0.0/8, 0.0.0.0/0");
  let json = serde_json::to_string(&np).unwrap();
  let from_json: NoProxy = serde_json::from_str(&json).unwrap();
  assert_eq!(np, from_json);
  assert_eq!(np.rules(), from_json.rules());
  let pc = to_postcard_bytes(&np).unwrap();
  let from_pc: NoProxy = from_postcard_bytes(&pc).unwrap();
  assert_eq!(np, from_pc);
  assert!(format!("{np:?}").contains("Example.COM"));
  assert!(from_json.matches_url(&Url::parse("https://sub.example.com./x").unwrap()));
  assert!(from_json.matches_url(&Url::parse("http://198.51.100.1/").unwrap())); // 0.0.0.0/0

  // 2. Validation error index & message preserved in O(1)
  let bad = NoProxy::from_rules(["ok.example", "10.0.0.0/33", "also-bad:0"]);
  let err = bad.validate().unwrap_err();
  assert_eq!(err.path, "proxy.no_proxy[1]");
  assert!(bad.matches("sub.ok.example", Some(443)));

  let bad_cfg = HttpConfig::default().with_proxy(ProxyConfig::http("http://127.0.0.1:8080").with_no_proxy(bad.clone()));
  assert_eq!(validate_http_config(&bad_cfg).unwrap_err(), err);

  // 3. Http::extend with invalid config defers error to Http::request, and per-request override recovers
  let ctx = Context::new();
  let base = Http::register(&ctx, HttpConfig::default()).unwrap();
  let broken = base.extend(HttpConfig { base_url: Some("ftp://invalid.example".into()), ..HttpConfig::default() });
  let err = broken.request("/path", RequestConfig::new()).await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(err.message().contains("base_url"));
  // Override base_url with valid http URL -> passes validation (fails only on SSRF/network or data: URL)
  let ok_resp = broken.request("data:text/plain,ok", RequestConfig::new().base_url("http://valid.example")).await.unwrap();
  assert_eq!(ok_resp.text().await.unwrap(), "ok");

  // 4. HttpConfig::is_empty checks
  assert!(HttpConfig::default().is_empty());
  assert!(!HttpConfig { timeout: Some(100), ..HttpConfig::default() }.is_empty());

  // 5. Large NoProxy table parity across 10 and 500 precompiled rules
  let make_rules = |n: usize| -> NoProxy { NoProxy::from_rules((0..n).map(|i| format!("svc-{i}.internal.example"))) };
  let np_10 = make_rules(10);
  let np_500 = make_rules(500);
  let miss_url = Url::parse("https://api.external.example/v1/items").unwrap();
  let hit_first = Url::parse("https://deep.sub.svc-0.internal.example/v1/items").unwrap();
  let hit_mid = Url::parse("https://deep.sub.svc-9.internal.example/v1/items").unwrap();
  let hit_last = Url::parse("https://deep.sub.svc-499.internal.example/v1/items").unwrap();
  assert!(!np_10.matches_url(&miss_url));
  assert!(!np_500.matches_url(&miss_url));
  assert!(np_10.matches_url(&hit_first));
  assert!(np_10.matches_url(&hit_mid));
  assert!(!np_10.matches_url(&hit_last));
  assert!(np_500.matches_url(&hit_first));
  assert!(np_500.matches_url(&hit_mid));
  assert!(np_500.matches_url(&hit_last));
  assert_eq!(np_500.rules().len(), 500);
  let _ = SSRF_BLOCKED_PREFIX;
}

#[tokio::test]
async fn proxy_http_pool_never_reuses_101_or_connection_upgrade_sockets() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let accepted_conns = Arc::new(AtomicUsize::new(0));
  let c_srv = Arc::clone(&accepted_conns);

  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      c_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _headers, _body)) = read_one_request(&mut sock, &mut leftover).await {
          if req_line.contains("/ws") {
            let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await;
            let _ = sock.flush().await;
            // Keep socket open briefly to simulate an upgraded non-HTTP stream; client must close it, not pool it.
            let mut drain = [0u8; 64];
            let _ = sock.read(&mut drain).await;
            break;
          } else if req_line.contains("/after-101") {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nafter-101").await;
            let _ = sock.flush().await;
          } else if req_line.contains("/upgrade-200") {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok").await;
            let _ = sock.flush().await;
          } else {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh").await;
            let _ = sock.flush().await;
          }
        }
      });
    }
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let cfg = HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port())));
  let http = Http::register_with(&ctx, cfg, fs, transport).unwrap();

  let r1 = http.get("http://example.test/ws").send().await.unwrap();
  assert_eq!(r1.status, 101);
  assert_eq!(accepted_conns.load(Ordering::SeqCst), 1);

  // Must open a fresh connection rather than reusing the 101 upgraded socket.
  let r2 = http.get("http://example.test/after-101").send().await.unwrap().text().await.unwrap();
  assert_eq!(r2, "after-101");
  assert_eq!(accepted_conns.load(Ordering::SeqCst), 2, "101 Switching Protocols socket must never be pooled");

  // Reuses r2's healthy keep-alive socket, but its response has `Connection: upgrade`.
  let r3 = http.get("http://example.test/upgrade-200").send().await.unwrap().text().await.unwrap();
  assert_eq!(r3, "ok");
  assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

  // Must open a fresh connection rather than reusing the `Connection: upgrade` socket.
  let r4 = http.get("http://example.test/after-upgrade").send().await.unwrap().text().await.unwrap();
  assert_eq!(r4, "fresh");
  assert_eq!(accepted_conns.load(Ordering::SeqCst), 3, "Connection: upgrade socket must never be pooled");

  proxy_srv.abort();
}

#[tokio::test]
async fn proxy_http_pool_rejects_conflicting_and_invalid_content_length_without_poisoning() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let accepted_conns = Arc::new(AtomicUsize::new(0));
  let c_srv = Arc::clone(&accepted_conns);

  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      c_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _headers, _body)) = read_one_request(&mut sock, &mut leftover).await {
          let resp: &[u8] = if req_line.contains("/conflict-dup") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 10\r\n\r\nPOISONDATA"
          } else if req_line.contains("/conflict-comma") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\n12345"
          } else if req_line.contains("/invalid-alpha") {
            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello"
          } else if req_line.contains("/invalid-plus") {
            b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok"
          } else if req_line.contains("/same-dup") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"
          } else if req_line.contains("/after-dup") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nreused-ok"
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

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let cfg = HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{}", proxy_addr.port())));
  let http = Http::register_with(&ctx, cfg, fs, transport).unwrap();

  // Conflicting duplicate Content-Length headers must error and never poison the pool.
  let err1 = http.get("http://example.test/conflict-dup").send().await.unwrap_err();
  assert_eq!(err1.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err1}");
  let c1 = accepted_conns.load(Ordering::SeqCst);

  // Next request must open a fresh socket and receive uncorrupted body.
  let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean, "clean-ok");
  assert!(accepted_conns.load(Ordering::SeqCst) > c1, "conflicting Content-Length socket must be closed, not pooled");

  // Comma-separated conflicting Content-Length must also be rejected.
  let err2 = http.get("http://example.test/conflict-comma").send().await.unwrap_err();
  assert_eq!(err2.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err2}");

  // Invalid non-digit Content-Length values must be rejected.
  let err3 = http.get("http://example.test/invalid-alpha").send().await.unwrap_err();
  assert_eq!(err3.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err3}");

  let err4 = http.get("http://example.test/invalid-plus").send().await.unwrap_err();
  assert_eq!(err4.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err4}");

  // RFC 9112 §6.3 permits rejecting any duplicate Content-Length header; verify strict rejection
  // and that a subsequent valid response still reuses its healthy pooled connection.
  let err5 = http.get("http://example.test/same-dup").send().await.unwrap_err();
  assert_eq!(err5.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err5}");
  let clean2 = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean2, "clean-ok");
  let c_before_reuse = accepted_conns.load(Ordering::SeqCst);
  let reused = http.get("http://example.test/after-dup").send().await.unwrap().text().await.unwrap();
  assert_eq!(reused, "reused-ok");
  assert_eq!(accepted_conns.load(Ordering::SeqCst), c_before_reuse, "valid Content-Length response should reuse pooled connection");

  proxy_srv.abort();
}
