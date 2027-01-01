use std::borrow::Cow;
use std::sync::Arc;

use bytes::Bytes;
use cordis_http::{HttpError, HttpErrorCode, ProxyConfig, ProxyScheme, ResolvedProxy, SseConfig, SseEvent, SseStream};
use futures_util::stream;
use url::Url;

#[test]
fn socks_proxy_url_parsing_redaction_and_env() {
  for (raw, expected_scheme, expected_port) in [
    ("socks4://proxy.example", ProxyScheme::Socks4, 1080),
    ("socks4a://proxy.example:1081", ProxyScheme::Socks4a, 1081),
    ("socks5://proxy.example", ProxyScheme::Socks5, 1080),
    ("socks5h://proxy.example:9050", ProxyScheme::Socks5h, 9050),
    ("socks://proxy.example", ProxyScheme::Socks5h, 1080),
    ("socks5://[::1]:1080", ProxyScheme::Socks5, 1080),
  ] {
    let rp = ResolvedProxy::from_url(raw).unwrap_or_else(|e| panic!("failed to parse {raw}: {e}"));
    assert_eq!(rp.scheme(), expected_scheme, "scheme for {raw}");
    assert_eq!(rp.port(), expected_port, "port for {raw}");
    assert!(rp.is_socks());
    assert!(!rp.is_https());
    assert_eq!(rp.scheme().default_port(), 1080);
  }

  let s5_auth = ResolvedProxy::from_url("socks5h://alice:top-secret@proxy.example:1080").unwrap();
  let s5_auth_same = ResolvedProxy::from_url("socks5h://alice:top-secret@proxy.example:1080").unwrap();
  let s5_auth_other = ResolvedProxy::from_url("socks5h://bob:top-secret@proxy.example:1080").unwrap();
  assert!(s5_auth.authorization().is_none());
  assert!(!s5_auth.sanitized_url().contains("top-secret"));
  assert!(!format!("{s5_auth:?}").contains("top-secret"));
  let d1 = s5_auth.auth_digest().expect("socks auth digest");
  assert_eq!(s5_auth_same.auth_digest(), Some(d1));
  assert_ne!(s5_auth_other.auth_digest(), Some(d1));

  // Env ALL_PROXY with socks5h
  let cfg = ProxyConfig::from_env_with(|k| (k == "ALL_PROXY").then(|| "socks5h://tor-user:tor-pass@127.0.0.1:9050".into()));
  let resolved = cfg.resolve_for(&Url::parse("https://external.example/path").unwrap()).unwrap().unwrap();
  assert_eq!(resolved.scheme(), ProxyScheme::Socks5h);
  assert_eq!(resolved.port(), 9050);
  assert!(!format!("{cfg:?}").contains("tor-pass"));
}

#[test]
fn socks5_auth_digest_prevents_nul_concatenation_and_domain_collisions() {
  let left = ResolvedProxy::from_url("socks5://a%00b:c@proxy.example:1080").unwrap();
  let right = ResolvedProxy::from_url("socks5://a:b%00c@proxy.example:1080").unwrap();
  let left_same = ResolvedProxy::from_url("socks5://a%00b:c@proxy.example:1080").unwrap();
  assert_eq!(left.auth_digest(), left_same.auth_digest());
  assert_ne!(left.auth_digest(), right.auth_digest());

  // Empty-field NUL boundary pairs must produce distinct digests.
  let empty_user_nul_pass = ResolvedProxy::from_url("socks5://:%00@proxy.example:1080").unwrap();
  let nul_user_empty_pass = ResolvedProxy::from_url("socks5://%00:@proxy.example:1080").unwrap();
  let empty_both = ResolvedProxy::from_url("socks5://:@proxy.example:1080").unwrap();
  let nul_user_no_pass = ResolvedProxy::from_url("socks5://%00@proxy.example:1080").unwrap();
  assert_ne!(empty_user_nul_pass.auth_digest(), nul_user_empty_pass.auth_digest());
  assert_ne!(empty_both.auth_digest(), empty_user_nul_pass.auth_digest());
  assert_ne!(empty_both.auth_digest(), nul_user_empty_pass.auth_digest());
  assert_eq!(nul_user_empty_pass.auth_digest(), nul_user_no_pass.auth_digest());

  // Unauthenticated SOCKS5 proxy still returns None, and SOCKS5 digests stay disjoint from HTTP digests.
  let unauth = ResolvedProxy::from_url("socks5://proxy.example:1080").unwrap();
  assert!(unauth.auth_digest().is_none());
  let http_auth = ResolvedProxy::from_url("http://a%00b:c@proxy.example:1080").unwrap();
  assert_ne!(left.auth_digest(), http_auth.auth_digest());
}

#[tokio::test]
async fn sse_cow_default_event_shared_arc_id_and_comment_limits() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let payload = b"\xEF\xBB\xBFid: shared-42\n: this is a comment\ndata: first\n\ndata: second\n\nevent: custom\ndata: third\n\n";
  // Split 1 byte at a time to verify partial BOM, CRLF/LF, and cursor framing.
  let chunks: Vec<Result<Bytes, HttpError>> = payload.iter().map(|&b| Ok(Bytes::copy_from_slice(&[b]))).collect();
  let mut sse = SseStream::new(Box::pin(stream::iter(chunks)));

  let ev1 = sse.next_event().await.unwrap().unwrap();
  assert!(matches!(ev1.event, Cow::Borrowed("message")));
  assert_eq!(ev1.data, "first");
  let id1 = ev1.id.as_ref().expect("id1").clone();
  assert_eq!(id1.as_ref(), "shared-42");

  let ev2 = sse.next_event().await.unwrap().unwrap();
  assert!(matches!(ev2.event, Cow::Borrowed("message")));
  assert_eq!(ev2.data, "second");
  let id2 = ev2.id.as_ref().expect("id2");
  assert!(Arc::ptr_eq(&id1, id2), "persistent SSE id should share Arc<str> without reallocating");

  let ev3 = sse.next_event().await.unwrap().unwrap();
  assert!(matches!(ev3.event, Cow::Owned(ref s) if s == "custom"));
  assert_eq!(ev3.data, "third");
  assert!(Arc::ptr_eq(&id1, ev3.id.as_ref().expect("id3")));
  assert!(sse.next_event().await.is_none());

  // Comment line exceeding max_line_bytes must still fail even with raw-byte comment short-circuiting.
  let long_comment = format!(":{}\ndata: ok\n\n", "x".repeat(200));
  let mut sse_lim = SseStream::with_config(Box::pin(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(long_comment))])), SseConfig::new().with_max_line_bytes(64));
  let err = sse_lim.next_event().await.unwrap().unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  let _ = SseEvent { event: Cow::Borrowed("message"), data: String::new(), id: None, retry: None };
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn multi_chunk_and_multi_layer_decompression_inline_and_offload() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{CompressionEncoding, codec};
  use futures_util::StreamExt;

  // 1. Small 2-layer and 3-layer payloads run inline via decompress_bytes_layers and decompress_stream.
  let small = b"cordis-http multi-layer inline payload ".repeat(16);
  let gz_small = codec::compress_bytes(CompressionEncoding::Gzip, &small).unwrap();
  let gz_zstd_small = codec::compress_bytes(CompressionEncoding::Zstd, &gz_small).unwrap();
  let layers2 = vec![CompressionEncoding::Gzip, CompressionEncoding::Zstd];
  let out2 = codec::decompress_bytes_layers(Bytes::from(gz_zstd_small.clone()), layers2.clone(), None, None).await.unwrap();
  assert_eq!(out2.as_ref(), small.as_slice());

  let mut s2 = codec::decompress_stream(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(gz_zstd_small))]), &layers2, None, None, std::convert::identity).unwrap();
  let mut collected = Vec::new();
  while let Some(chunk) = s2.next().await {
    collected.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(collected, small);

  // 3-layer: gzip -> deflate -> br
  let d_small = codec::compress_bytes(CompressionEncoding::Deflate, &gz_small).unwrap();
  let br_small = codec::compress_bytes(CompressionEncoding::Br, &d_small).unwrap();
  let layers3 = vec![CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br];
  let out3 = codec::decompress_bytes_layers(Bytes::from(br_small), layers3, None, None).await.unwrap();
  assert_eq!(out3.as_ref(), small.as_slice());

  // 2. 256 KiB multi-chunk streams across all 4 encodings (4 KiB chunks).
  let big: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 31 + (i >> 7)) & 0xff) as u8).collect();
  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
    let comp = codec::compress_bytes(enc, &big).unwrap();
    let chunks: Vec<Result<Bytes, HttpError>> = comp.chunks(4096).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
    let mut ds = codec::decompress_stream(stream::iter(chunks), &[enc], None, None, std::convert::identity).unwrap();
    let mut out = Vec::with_capacity(big.len());
    while let Some(item) = ds.next().await {
      out.extend_from_slice(&item.unwrap());
    }
    assert_eq!(out, big, "roundtrip mismatch for {enc:?}");

    // Truncated stream fails with DecodeError
    if comp.len() > 8 {
      let trunc = comp[..comp.len() / 2].to_vec();
      let mut ts = codec::decompress_stream(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(trunc))]), &[enc], None, None, std::convert::identity).unwrap();
      let mut saw_err = false;
      while let Some(item) = ts.next().await {
        if item.is_err() {
          saw_err = true;
          break;
        }
      }
      assert!(saw_err, "truncated {enc:?} should error");
    }

    // Over max_body fails with ResponseBodyTooLarge
    let mut lim = codec::decompress_stream(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(comp))]), &[enc], Some(16 * 1024), None, std::convert::identity).unwrap();
    let mut err_code = None;
    while let Some(item) = lim.next().await {
      if let Err(e) = item {
        err_code = e.code();
        break;
      }
    }
    assert_eq!(err_code, Some(HttpErrorCode::ResponseBodyTooLarge), "max_body for {enc:?}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_socks_and_replay {
  use std::net::SocketAddr;
  use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  };

  use cordis_http::{HttpConfig, HttpErrorCode, ProxyConfig, RedirectMode, RequestBody};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};

  use crate::common::{assert_err_code, ok_text, redirect_resp, single_worker_http, spawn_http_sync};

  #[derive(Clone)]
  struct MockSocks5Config {
    required_auth: Option<(String, String)>,
    force_reply: u8,
    override_target: Option<SocketAddr>,
    observed_atyp: Arc<Mutex<Vec<u8>>>,
    observed_domains: Arc<Mutex<Vec<String>>>,
  }

  async fn spawn_mock_socks5(cfg: MockSocks5Config) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      while let Ok((mut client, _)) = listener.accept().await {
        let cfg = cfg.clone();
        tokio::spawn(async move {
          let mut hdr = [0u8; 2];
          if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
            return;
          }
          let mut methods = vec![0u8; hdr[1] as usize];
          if client.read_exact(&mut methods).await.is_err() {
            return;
          }
          if let Some((ref exp_u, ref exp_p)) = cfg.required_auth {
            if !methods.contains(&0x02) {
              let _ = client.write_all(&[0x05, 0xFF]).await;
              return;
            }
            let _ = client.write_all(&[0x05, 0x02]).await;
            let mut ah = [0u8; 2];
            if client.read_exact(&mut ah).await.is_err() || ah[0] != 0x01 {
              return;
            }
            let mut user = vec![0u8; ah[1] as usize];
            if client.read_exact(&mut user).await.is_err() {
              return;
            }
            let mut plen = [0u8; 1];
            if client.read_exact(&mut plen).await.is_err() {
              return;
            }
            let mut pass = vec![0u8; plen[0] as usize];
            if client.read_exact(&mut pass).await.is_err() {
              return;
            }
            if user != exp_u.as_bytes() || pass != exp_p.as_bytes() {
              let _ = client.write_all(&[0x01, 0x01]).await;
              return;
            }
            let _ = client.write_all(&[0x01, 0x00]).await;
          } else {
            if !methods.contains(&0x00) {
              let _ = client.write_all(&[0x05, 0xFF]).await;
              return;
            }
            let _ = client.write_all(&[0x05, 0x00]).await;
          }

          let mut req = [0u8; 4];
          if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
            return;
          }
          cfg.observed_atyp.lock().unwrap().push(req[3]);
          let target_addr: SocketAddr = match req[3] {
            0x01 => {
              let mut b = [0u8; 6];
              if client.read_exact(&mut b).await.is_err() {
                return;
              }
              let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
              let port = u16::from_be_bytes([b[4], b[5]]);
              cfg.override_target.unwrap_or_else(|| SocketAddr::from((ip, port)))
            }
            0x03 => {
              let mut dlen = [0u8; 1];
              if client.read_exact(&mut dlen).await.is_err() {
                return;
              }
              let mut dom = vec![0u8; dlen[0] as usize];
              if client.read_exact(&mut dom).await.is_err() {
                return;
              }
              let mut pb = [0u8; 2];
              if client.read_exact(&mut pb).await.is_err() {
                return;
              }
              cfg.observed_domains.lock().unwrap().push(String::from_utf8_lossy(&dom).into_owned());
              match cfg.override_target {
                Some(t) => t,
                None => return,
              }
            }
            0x04 => {
              let mut b = [0u8; 18];
              if client.read_exact(&mut b).await.is_err() {
                return;
              }
              let mut ip6 = [0u8; 16];
              ip6.copy_from_slice(&b[..16]);
              let port = u16::from_be_bytes([b[16], b[17]]);
              cfg.override_target.unwrap_or_else(|| SocketAddr::from((std::net::Ipv6Addr::from(ip6), port)))
            }
            _ => return,
          };

          if cfg.force_reply != 0x00 {
            let _ = client.write_all(&[0x05, cfg.force_reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return;
          }
          let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return;
          };
          let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
          let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
      }
    });
    addr
  }

  async fn spawn_mock_socks4(override_target: Option<SocketAddr>, reject: bool, observed_domains: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      while let Ok((mut client, _)) = listener.accept().await {
        let observed_domains = Arc::clone(&observed_domains);
        tokio::spawn(async move {
          let mut hdr = [0u8; 8];
          if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x04 || hdr[1] != 0x01 {
            return;
          }
          let port = u16::from_be_bytes([hdr[2], hdr[3]]);
          let ip = std::net::Ipv4Addr::new(hdr[4], hdr[5], hdr[6], hdr[7]);
          // Read userid until NUL
          let mut b = [0u8; 1];
          loop {
            if client.read_exact(&mut b).await.is_err() {
              return;
            }
            if b[0] == 0 {
              break;
            }
          }
          // SOCKS4a: 0.0.0.x (x != 0) followed by NUL-terminated domain
          let target_addr = if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 {
            let mut dom = Vec::new();
            loop {
              if client.read_exact(&mut b).await.is_err() {
                return;
              }
              if b[0] == 0 {
                break;
              }
              dom.push(b[0]);
            }
            observed_domains.lock().unwrap().push(String::from_utf8_lossy(&dom).into_owned());
            match override_target {
              Some(t) => t,
              None => return,
            }
          } else {
            override_target.unwrap_or_else(|| SocketAddr::from((ip, port)))
          };
          if reject {
            let _ = client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            return;
          }
          let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
            let _ = client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            return;
          };
          let _ = client.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await;
          let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
      }
    });
    addr
  }

  #[tokio::test]
  async fn socks5_no_auth_rfc1929_auth_socks5h_and_errors() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h_srv = Arc::clone(&hits);
    let origin = spawn_http_sync(move |req| {
      h_srv.fetch_add(1, Ordering::SeqCst);
      ok_text(format!("origin:{}", req.path))
    })
    .await;

    // 1. SOCKS5 no-auth with IPv4 target
    let atyps = Arc::new(Mutex::new(Vec::new()));
    let domains = Arc::new(Mutex::new(Vec::new()));
    let s5_noauth =
      spawn_mock_socks5(MockSocks5Config { required_auth: None, force_reply: 0x00, override_target: None, observed_atyp: Arc::clone(&atyps), observed_domains: Arc::clone(&domains) }).await;
    let (ctx, http) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks5://{s5_noauth}"))));
    let body = http.get(origin.url_for("/hello")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "origin:/hello");
    assert_eq!(*atyps.lock().unwrap(), vec![0x01]);
    ctx.fiber().dispose().await.unwrap();

    // 2. SOCKS5 RFC 1929 username/password auth (good + bad password)
    let s5_auth = spawn_mock_socks5(MockSocks5Config {
      required_auth: Some(("alice".into(), "s3cr3t".into())),
      force_reply: 0x00,
      override_target: None,
      observed_atyp: Arc::new(Mutex::new(Vec::new())),
      observed_domains: Arc::new(Mutex::new(Vec::new())),
    })
    .await;
    let (ctx_ok, http_ok) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks5://alice:s3cr3t@{s5_auth}"))));
    assert_eq!(http_ok.get(origin.url_for("/auth-ok")).send().await.unwrap().text().await.unwrap(), "origin:/auth-ok");
    ctx_ok.fiber().dispose().await.unwrap();

    let (ctx_bad, http_bad) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks5://alice:wrong@{s5_auth}"))));
    let err = http_bad.get(origin.url_for("/auth-bad")).send().await.unwrap_err();
    assert_err_code(&err, HttpErrorCode::NetworkError);
    ctx_bad.fiber().dispose().await.unwrap();

    // 3. SOCKS5h remote DNS (ATYP=0x03) without local DNS resolution
    let atyps_h = Arc::new(Mutex::new(Vec::new()));
    let domains_h = Arc::new(Mutex::new(Vec::new()));
    let s5h = spawn_mock_socks5(MockSocks5Config {
      required_auth: None,
      force_reply: 0x00,
      override_target: Some(origin.addr()),
      observed_atyp: Arc::clone(&atyps_h),
      observed_domains: Arc::clone(&domains_h),
    })
    .await;
    let (ctx_h, http_h) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks5h://{s5h}"))));
    assert_eq!(http_h.get("http://remote-only.invalid/s5h").send().await.unwrap().text().await.unwrap(), "origin:/s5h");
    assert_eq!(*atyps_h.lock().unwrap(), vec![0x03]);
    assert_eq!(*domains_h.lock().unwrap(), vec!["remote-only.invalid".to_string()]);
    ctx_h.fiber().dispose().await.unwrap();

    // 4. Non-zero SOCKS5 reply code (0x05 connection refused) -> ProxyError
    let s5_refused = spawn_mock_socks5(MockSocks5Config {
      required_auth: None,
      force_reply: 0x05,
      override_target: None,
      observed_atyp: Arc::new(Mutex::new(Vec::new())),
      observed_domains: Arc::new(Mutex::new(Vec::new())),
    })
    .await;
    let (ctx_ref, http_ref) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks5://{s5_refused}"))));
    let err = http_ref.get(origin.url_for("/refused")).send().await.unwrap_err();
    assert_err_code(&err, HttpErrorCode::NetworkError);
    ctx_ref.fiber().dispose().await.unwrap();

    // 5. NO_PROXY bypasses SOCKS5 proxy
    let (ctx_np, http_np) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks5://{s5_refused}")).with_no_proxy("127.0.0.1")));
    assert_eq!(http_np.get(origin.url_for("/bypass")).send().await.unwrap().text().await.unwrap(), "origin:/bypass");
    ctx_np.fiber().dispose().await.unwrap();

    // 6. >255 byte RFC 1929 username rejected before wire send
    let long_user = "u".repeat(256);
    let (ctx_lu, http_lu) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks5://{long_user}:pw@{s5_noauth}"))));
    let err = http_lu.get(origin.url_for("/long-user")).send().await.unwrap_err();
    assert_err_code(&err, HttpErrorCode::ConfigError);
    ctx_lu.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn socks4_and_socks4a_roundtrip_and_rejection() {
    let origin = spawn_http_sync(|req| ok_text(format!("s4:{}", req.path))).await;

    let domains4 = Arc::new(Mutex::new(Vec::new()));
    let s4_addr = spawn_mock_socks4(None, false, Arc::clone(&domains4)).await;
    let (ctx4, http4) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks4://{s4_addr}"))));
    assert_eq!(http4.get(origin.url_for("/v4")).send().await.unwrap().text().await.unwrap(), "s4:/v4");
    assert!(domains4.lock().unwrap().is_empty());
    ctx4.fiber().dispose().await.unwrap();

    let domains4a = Arc::new(Mutex::new(Vec::new()));
    let s4a_addr = spawn_mock_socks4(Some(origin.addr()), false, Arc::clone(&domains4a)).await;
    let (ctx4a, http4a) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks4a://{s4a_addr}"))));
    assert_eq!(http4a.get("http://remote-4a.invalid/v4a").send().await.unwrap().text().await.unwrap(), "s4:/v4a");
    assert_eq!(*domains4a.lock().unwrap(), vec!["remote-4a.invalid".to_string()]);
    ctx4a.fiber().dispose().await.unwrap();

    let s4_rej = spawn_mock_socks4(None, true, Arc::new(Mutex::new(Vec::new()))).await;
    let (ctx_r, http_r) = single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("socks4://{s4_rej}"))));
    let err = http_r.get(origin.url_for("/rej")).send().await.unwrap_err();
    assert_err_code(&err, HttpErrorCode::NetworkError);
    ctx_r.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "tls")]
  #[tokio::test]
  async fn socks5_https_tunnel_preserves_target_tls_sni() {
    use std::io::{Read, Write};
    let _guard = crate::common::tls_cache_read_guard().await;
    let tls_srv = crate::common::tls_pki::spawn_tls_raw_server(crate::common::tls_pki::build_default_tls_server_config(), |stream| {
      let mut buf = [0u8; 4096];
      let _ = stream.read(&mut buf);
      let _ = stream.write_all(&crate::common::http_ok_response(b"https-via-socks5", false));
      let _ = stream.flush();
    })
    .await;
    let atyps = Arc::new(Mutex::new(Vec::new()));
    let s5 = spawn_mock_socks5(MockSocks5Config {
      required_auth: None,
      force_reply: 0x00,
      override_target: Some(tls_srv.addr()),
      observed_atyp: Arc::clone(&atyps),
      observed_domains: Arc::new(Mutex::new(Vec::new())),
    })
    .await;
    let cfg = HttpConfig::new().block_private_ips(false).with_tls(crate::common::tls_pki::test_tls_config()).proxy(ProxyConfig::all(format!("socks5h://{s5}")));
    let (ctx, http) = single_worker_http(cfg);
    // TEST_SERVER_CERT_PEM is valid for "localhost"
    let body = http.get(format!("https://localhost:{}/secure", tls_srv.addr().port())).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "https-via-socks5");
    assert_eq!(*atyps.lock().unwrap(), vec![0x03]);
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn lazy_header_replay_redirects_and_cross_origin_stripping() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let observed = Arc::new(Mutex::new(Vec::<(String, Option<String>, Option<String>, Option<String>)>::new()));
    let obs_target = Arc::clone(&observed);
    let target = spawn_http_sync(move |req| {
      obs_target.lock().unwrap().push((req.method.clone(), req.header("x-custom").map(str::to_owned), req.header("authorization").map(str::to_owned), req.header("content-type").map(str::to_owned)));
      ok_text("landed")
    })
    .await;
    let target_url_303 = target.url_for("/after-303");
    let target_url_307 = target.url_for("/after-307");
    let redir = spawn_http_sync(move |req| match req.path.as_str() {
      "/r303" => redirect_resp(303, &target_url_303),
      "/r307" => redirect_resp(307, &target_url_307),
      _ => ok_text("other"),
    })
    .await;

    let (ctx, http) = single_worker_http(HttpConfig::new().block_private_ips(false).header("x-base", "1"));
    // 303 cross-origin (different port): strips authorization and content-type, preserves x-custom
    let res1 = http
      .post(redir.url_for("/r303"))
      .header("x-custom", "overlay-val")
      .header("authorization", "Bearer secret")
      .body(RequestBody::text("payload"))
      .redirect(RedirectMode::Follow)
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    assert_eq!(res1, "landed");

    // 307 cross-origin: strips authorization, preserves POST + content-type + x-custom
    let res2 = http
      .post(redir.url_for("/r307"))
      .header("x-custom", "overlay-val")
      .header("authorization", "Bearer secret")
      .body(RequestBody::text("payload"))
      .redirect(RedirectMode::Follow)
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    assert_eq!(res2, "landed");

    {
      let recs = observed.lock().unwrap();
      assert_eq!(recs.len(), 2);
      assert_eq!(recs[0], ("GET".into(), Some("overlay-val".into()), None, None));
      assert_eq!(recs[1], ("POST".into(), Some("overlay-val".into()), None, Some("text/plain; charset=utf-8".into())));
    }
    ctx.fiber().dispose().await.unwrap();
  }
}
