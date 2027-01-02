use std::time::Duration;

use cordis_http::{HttpConfig, HttpResponse, HttpTiming, from_postcard_bytes, to_postcard_bytes};

#[test]
fn http_timing_types_accessors_config_and_serde() {
  let timing = HttpTiming {
    dns_lookup: Some(Duration::from_millis(3)),
    tcp_connect: Some(Duration::from_millis(7)),
    tls_handshake: Some(Duration::from_millis(12)),
    ttfb: Duration::from_millis(30),
    total: Duration::from_millis(35),
  };
  assert_eq!(timing.upstream_wait(), Duration::from_millis(8));
  assert!(!timing.is_reused_connection());

  let reused = HttpTiming { dns_lookup: Some(Duration::from_millis(1)), tcp_connect: None, tls_handshake: None, ttfb: Duration::from_millis(5), total: Duration::from_millis(6) };
  assert!(reused.is_reused_connection());
  assert_eq!(reused.upstream_wait(), Duration::from_millis(4));

  let enc = to_postcard_bytes(&timing).unwrap();
  let dec: HttpTiming = from_postcard_bytes(&enc).unwrap();
  assert_eq!(dec, timing);

  let resp = HttpResponse::new(200, "OK", "hello");
  assert!(resp.timing().is_none());
  let with_timing = resp.with_timing(timing);
  assert_eq!(with_timing.timing(), Some(&timing));
  assert_eq!(with_timing.clone().timing(), Some(&timing));

  let cfg_default = HttpConfig::new();
  assert!(!cfg_default.effective_capture_timing());
  let cfg_enabled = HttpConfig::new().capture_timing(true);
  assert!(cfg_enabled.effective_capture_timing());
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&cfg_enabled).unwrap()).unwrap(), cfg_enabled);

  #[cfg(feature = "json")]
  {
    let timing_json = serde_json::to_string(&timing).unwrap();
    let timing_dec: HttpTiming = serde_json::from_str(&timing_json).unwrap();
    assert_eq!(timing_dec, timing);

    let cfg_json = serde_json::to_value(&cfg_enabled).unwrap();
    #[cfg(not(target_arch = "wasm32"))]
    assert!(cordis_http::config_schema().validate(&crate::common::json_to_cv(&cfg_json)).is_ok());
    let cfg_dec: HttpConfig = serde_json::from_value(cfg_json).unwrap();
    assert_eq!(cfg_dec.capture_timing, Some(true));
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_timing {
  use std::io;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_http::{HttpConfig, HttpTiming, HttpVersion, HttpVersionPolicy};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  use crate::common::*;

  const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  const FRAME_DATA: u8 = 0x00;
  const FRAME_HEADERS: u8 = 0x01;
  const FRAME_SETTINGS: u8 = 0x04;
  const FRAME_PING: u8 = 0x06;
  const FRAME_CONTINUATION: u8 = 0x09;
  const FLAG_END_STREAM: u8 = 0x01;
  const FLAG_ACK: u8 = 0x01;
  const FLAG_END_HEADERS: u8 = 0x04;

  fn assert_timing_monotonic(t: &HttpTiming) {
    let setup = t.dns_lookup.unwrap_or_default().saturating_add(t.tcp_connect.unwrap_or_default()).saturating_add(t.tls_handshake.unwrap_or_default());
    assert!(setup <= t.ttfb, "setup ({setup:?}) must not exceed ttfb ({:?}) in {t:?}", t.ttfb);
    assert!(t.ttfb <= t.total, "ttfb ({:?}) must not exceed total ({:?}) in {t:?}", t.ttfb, t.total);
    assert_eq!(setup.saturating_add(t.upstream_wait()), t.ttfb, "setup + upstream_wait must equal ttfb in {t:?}");
  }

  async fn write_h2_frame_async(stream: &mut (impl AsyncWriteExt + Unpin), ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> io::Result<()> {
    let len = payload.len();
    let hdr = [
      ((len >> 16) & 0xFF) as u8,
      ((len >> 8) & 0xFF) as u8,
      (len & 0xFF) as u8,
      ftype,
      flags,
      ((stream_id >> 24) & 0x7F) as u8,
      ((stream_id >> 16) & 0xFF) as u8,
      ((stream_id >> 8) & 0xFF) as u8,
      (stream_id & 0xFF) as u8,
    ];
    stream.write_all(&hdr).await?;
    if !payload.is_empty() {
      stream.write_all(payload).await?;
    }
    stream.flush().await
  }

  async fn read_h2_frame_async(stream: &mut (impl AsyncReadExt + Unpin)) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr).await?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
      stream.read_exact(&mut payload).await?;
    }
    Ok((ftype, flags, stream_id, payload))
  }

  #[tokio::test]
  async fn http1_cleartext_phase_timing_and_keep_alive_reuse() {
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&conns);
    let srv = spawn_raw_server(move |mut stream| {
      let conns_srv = Arc::clone(&conns_srv);
      async move {
        conns_srv.fetch_add(1, Ordering::Relaxed);
        loop {
          let mut buf = Vec::with_capacity(256);
          let mut tmp = [0u8; 256];
          let got_head = loop {
            match stream.read(&mut tmp).await {
              Ok(0) | Err(_) => break false,
              Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                  break true;
                }
              }
            }
          };
          if !got_head {
            return;
          }
          if stream.write_all(&http_ok_response(b"h1-timing-ok", true)).await.is_err() || stream.flush().await.is_err() {
            return;
          }
        }
      }
    })
    .await;
    let url = format!("http://127.0.0.1:{}/h1", srv.addr().port());

    // Disabled by default: resp.timing() is None.
    let (_ctx_def, http_def) = single_worker_http(HttpConfig::default());
    let r_def = http_def.get(&url).send().await.unwrap();
    assert!(r_def.timing().is_none(), "timing must be None by default");
    assert_eq!(r_def.text().await.unwrap(), "h1-timing-ok");

    // Enabled via HttpConfig: first request populates DNS + TCP + TTFB + total, no TLS.
    let (_ctx, http) = single_worker_http(HttpConfig::default().capture_timing(true));
    let conns_before = conns.load(Ordering::Relaxed);
    let r1 = http.get(&url).send().await.unwrap();
    assert_eq!(r1.version(), Some(HttpVersion::Http11));
    let t1 = *r1.timing().expect("expected Some(HttpTiming) when capture_timing(true)");
    assert!(t1.dns_lookup.is_some(), "expected dns_lookup on fresh HTTP/1.1 request: {t1:?}");
    assert!(t1.tcp_connect.is_some(), "expected tcp_connect on fresh HTTP/1.1 request: {t1:?}");
    assert!(t1.tls_handshake.is_none(), "cleartext HTTP/1.1 must not report tls_handshake: {t1:?}");
    assert!(!t1.is_reused_connection());
    assert_timing_monotonic(&t1);
    assert_eq!(r1.text().await.unwrap(), "h1-timing-ok");

    // Second request reuses keep-alive connection: tcp_connect and tls_handshake are None.
    let r2 = http.get(&url).send().await.unwrap();
    let t2 = *r2.timing().expect("expected Some(HttpTiming) on reused HTTP/1.1 request");
    assert!(t2.dns_lookup.is_some());
    assert!(t2.tcp_connect.is_none(), "reused keep-alive connection must not report tcp_connect: {t2:?}");
    assert!(t2.tls_handshake.is_none());
    assert!(t2.is_reused_connection());
    assert_timing_monotonic(&t2);
    assert_eq!(r2.text().await.unwrap(), "h1-timing-ok");
    assert_eq!(conns.load(Ordering::Relaxed) - conns_before, 1, "expected second HTTP/1.1 request to reuse TCP connection");

    // Per-request override capture_timing(false) disables timing cleanly.
    let r3 = http.get(&url).capture_timing(false).send().await.unwrap();
    assert!(r3.timing().is_none(), "per-request capture_timing(false) must return None");
    assert_eq!(r3.text().await.unwrap(), "h1-timing-ok");
  }

  #[tokio::test]
  async fn http2_prior_knowledge_h2c_phase_timing_and_multiplex_reuse() {
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&conns);
    let srv = spawn_raw_server(move |mut stream| {
      let conns_srv = Arc::clone(&conns_srv);
      async move {
        conns_srv.fetch_add(1, Ordering::Relaxed);
        let mut preface = [0u8; 24];
        if stream.read_exact(&mut preface).await.is_err() || &preface != H2_PREFACE {
          return;
        }
        if write_h2_frame_async(&mut stream, FRAME_SETTINGS, 0, 0, &[]).await.is_err() {
          return;
        }
        let resp_hdrs = h2_encode_literal_headers(&[(":status", "200"), ("content-length", "12")]);
        loop {
          let Ok((ftype, flags, sid, payload)) = read_h2_frame_async(&mut stream).await else {
            return;
          };
          match ftype {
            FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
              if write_h2_frame_async(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]).await.is_err() {
                return;
              }
            }
            FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => {
              if write_h2_frame_async(&mut stream, FRAME_PING, FLAG_ACK, 0, &payload).await.is_err() {
                return;
              }
            }
            FRAME_HEADERS => {
              let mut end_headers = (flags & FLAG_END_HEADERS) != 0;
              while !end_headers {
                let Ok((cf_type, cf_flags, _, _)) = read_h2_frame_async(&mut stream).await else {
                  return;
                };
                if cf_type != FRAME_CONTINUATION {
                  return;
                }
                end_headers = (cf_flags & FLAG_END_HEADERS) != 0;
              }
              if write_h2_frame_async(&mut stream, FRAME_HEADERS, FLAG_END_HEADERS, sid, &resp_hdrs).await.is_err() {
                return;
              }
              if write_h2_frame_async(&mut stream, FRAME_DATA, FLAG_END_STREAM, sid, b"h2c-timed-ok").await.is_err() {
                return;
              }
            }
            _ => {}
          }
        }
      }
    })
    .await;

    let url = format!("http://127.0.0.1:{}/h2c", srv.addr().port());
    let (_ctx, http) = single_worker_http(HttpConfig::default().http_version(HttpVersionPolicy::Http2PriorKnowledge).capture_timing(true));

    let r1 = http.get(&url).send().await.unwrap();
    assert_eq!(r1.version(), Some(HttpVersion::Http2));
    let t1 = *r1.timing().expect("expected Some(HttpTiming) on h2c request");
    assert!(t1.dns_lookup.is_some());
    assert!(t1.tcp_connect.is_some(), "first h2c request must report tcp_connect: {t1:?}");
    assert!(t1.tls_handshake.is_none(), "cleartext h2c must not report tls_handshake: {t1:?}");
    assert_timing_monotonic(&t1);
    assert_eq!(r1.text().await.unwrap(), "h2c-timed-ok");

    // Second request reuses the multiplexed HTTP/2 connection.
    let r2 = http.get(&url).send().await.unwrap();
    assert_eq!(r2.version(), Some(HttpVersion::Http2));
    let t2 = *r2.timing().expect("expected Some(HttpTiming) on reused h2c request");
    assert!(t2.tcp_connect.is_none(), "reused h2c connection must not report tcp_connect: {t2:?}");
    assert!(t2.tls_handshake.is_none());
    assert!(t2.is_reused_connection());
    assert_timing_monotonic(&t2);
    assert_eq!(r2.text().await.unwrap(), "h2c-timed-ok");
    assert_eq!(conns.load(Ordering::Relaxed), 1, "expected h2c requests to share a single TCP connection");
  }

  #[cfg(feature = "tls")]
  mod tls_timing {
    use super::*;
    use crate::common::tls_pki::{TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, build_default_tls_server_config, pem_certs, pem_key, spawn_tls_raw_server, test_tls_config};
    use cordis_http::pq_crypto_provider;
    use rustls::ServerConfig;
    use std::io::{Read, Write};
    use std::time::Duration;

    fn build_h2_tls_server_config() -> Arc<ServerConfig> {
      let mut cfg = ServerConfig::builder_with_provider(pq_crypto_provider(false))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pem_certs(TEST_SERVER_CERT_PEM), pem_key(TEST_SERVER_KEY_PEM))
        .unwrap();
      cfg.alpn_protocols = vec![b"h2".to_vec()];
      Arc::new(cfg)
    }

    fn write_h2_frame_sync(stream: &mut impl Write, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> io::Result<()> {
      let len = payload.len();
      let hdr = [
        ((len >> 16) & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        (len & 0xFF) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7F) as u8,
        ((stream_id >> 16) & 0xFF) as u8,
        ((stream_id >> 8) & 0xFF) as u8,
        (stream_id & 0xFF) as u8,
      ];
      stream.write_all(&hdr)?;
      if !payload.is_empty() {
        stream.write_all(payload)?;
      }
      stream.flush()
    }

    fn read_h2_frame_sync(stream: &mut impl Read) -> io::Result<(u8, u8, u32, Vec<u8>)> {
      let mut hdr = [0u8; 9];
      stream.read_exact(&mut hdr)?;
      let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
      let ftype = hdr[3];
      let flags = hdr[4];
      let stream_id = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
      let mut payload = vec![0u8; len];
      if len > 0 {
        stream.read_exact(&mut payload)?;
      }
      Ok((ftype, flags, stream_id, payload))
    }

    #[tokio::test]
    async fn http1_tls_phase_timing_and_reuse() {
      let _guard = tls_cache_read_guard().await;
      let conns = Arc::new(AtomicUsize::new(0));
      let conns_srv = Arc::clone(&conns);
      let srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
        conns_srv.fetch_add(1, Ordering::Relaxed);
        let mut buf = Vec::new();
        while let Some((_, headers)) = read_sync_http_head(stream, &mut buf) {
          let wants_close = headers.get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
          if stream.write_all(&http_ok_response(b"tls-h1-ok", !wants_close)).is_err() || stream.flush().is_err() || wants_close {
            return;
          }
        }
      })
      .await;
      let url = format!("https://127.0.0.1:{}/tls-h1", srv.addr().port());

      let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config()).capture_timing(true));
      let r1 = http.get(&url).send().await.unwrap();
      assert_eq!(r1.version(), Some(HttpVersion::Http11));
      assert!(r1.tls_info().is_none(), "capture_timing alone must not populate tls_info");
      let t1 = *r1.timing().expect("expected Some(HttpTiming) for HTTPS/1.1");
      assert!(t1.dns_lookup.is_some());
      assert!(t1.tcp_connect.is_some(), "expected tcp_connect on fresh HTTPS/1.1: {t1:?}");
      assert!(t1.tls_handshake.is_some(), "expected tls_handshake on fresh HTTPS/1.1: {t1:?}");
      assert!(t1.tls_handshake.unwrap() > Duration::ZERO || t1.total >= t1.ttfb);
      assert!(!t1.is_reused_connection());
      assert_timing_monotonic(&t1);
      assert_eq!(r1.text().await.unwrap(), "tls-h1-ok");

      // Reused TLS keep-alive connection.
      let r2 = http.get(&url).send().await.unwrap();
      let t2 = *r2.timing().expect("expected Some(HttpTiming) for reused HTTPS/1.1");
      assert!(t2.tcp_connect.is_none());
      assert!(t2.tls_handshake.is_none());
      assert!(t2.is_reused_connection());
      assert_timing_monotonic(&t2);
      assert_eq!(r2.text().await.unwrap(), "tls-h1-ok");
      assert_eq!(conns.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn http2_tls_alpn_phase_timing_and_multiplex_reuse() {
      let _guard = tls_cache_read_guard().await;
      let conns = Arc::new(AtomicUsize::new(0));
      let conns_srv = Arc::clone(&conns);
      let srv = spawn_tls_raw_server(build_h2_tls_server_config(), move |stream| {
        conns_srv.fetch_add(1, Ordering::Relaxed);
        let mut preface = [0u8; 24];
        if stream.read_exact(&mut preface).is_err() || &preface != H2_PREFACE {
          return;
        }
        if write_h2_frame_sync(stream, FRAME_SETTINGS, 0, 0, &[]).is_err() {
          return;
        }
        let resp_hdrs = h2_encode_literal_headers(&[(":status", "200"), ("content-length", "12")]);
        loop {
          let Ok((ftype, flags, sid, payload)) = read_h2_frame_sync(stream) else {
            return;
          };
          match ftype {
            FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
              if write_h2_frame_sync(stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]).is_err() {
                return;
              }
            }
            FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => {
              if write_h2_frame_sync(stream, FRAME_PING, FLAG_ACK, 0, &payload).is_err() {
                return;
              }
            }
            FRAME_HEADERS => {
              let mut end_headers = (flags & FLAG_END_HEADERS) != 0;
              while !end_headers {
                let Ok((cf_type, cf_flags, _, _)) = read_h2_frame_sync(stream) else {
                  return;
                };
                if cf_type != FRAME_CONTINUATION {
                  return;
                }
                end_headers = (cf_flags & FLAG_END_HEADERS) != 0;
              }
              if write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS, sid, &resp_hdrs).is_err() {
                return;
              }
              if write_h2_frame_sync(stream, FRAME_DATA, FLAG_END_STREAM, sid, b"h2-tls-timed").is_err() {
                return;
              }
            }
            _ => {}
          }
        }
      })
      .await;
      let url = format!("https://127.0.0.1:{}/h2-tls", srv.addr().port());

      let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config()).http_version(HttpVersionPolicy::Http2Only).capture_timing(true));

      let r1 = http.get(&url).send().await.unwrap();
      assert_eq!(r1.version(), Some(HttpVersion::Http2));
      let t1 = *r1.timing().expect("expected Some(HttpTiming) for HTTPS HTTP/2");
      assert!(t1.dns_lookup.is_some());
      assert!(t1.tcp_connect.is_some(), "expected tcp_connect on fresh HTTPS HTTP/2: {t1:?}");
      assert!(t1.tls_handshake.is_some(), "expected tls_handshake on fresh HTTPS HTTP/2: {t1:?}");
      assert!(!t1.is_reused_connection());
      assert_timing_monotonic(&t1);
      assert_eq!(r1.text().await.unwrap(), "h2-tls-timed");

      // Second request reuses the multiplexed TLS HTTP/2 connection.
      let r2 = http.get(&url).send().await.unwrap();
      assert_eq!(r2.version(), Some(HttpVersion::Http2));
      let t2 = *r2.timing().expect("expected Some(HttpTiming) for reused HTTPS HTTP/2");
      assert!(t2.tcp_connect.is_none());
      assert!(t2.tls_handshake.is_none());
      assert!(t2.is_reused_connection());
      assert_timing_monotonic(&t2);
      assert_eq!(r2.text().await.unwrap(), "h2-tls-timed");
      assert_eq!(conns.load(Ordering::Relaxed), 1, "expected HTTP/2 TLS requests to share one connection");
    }
  }

  #[tokio::test]
  async fn concurrent_pooled_requests_correlate_connect_timing_without_theft() {
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&conns);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let barrier_srv = Arc::clone(&barrier);

    let srv = spawn_raw_server(move |mut stream| {
      let conns_srv = Arc::clone(&conns_srv);
      let barrier_srv = Arc::clone(&barrier_srv);
      async move {
        let conn_idx = conns_srv.fetch_add(1, Ordering::Relaxed);
        let mut leftover = Vec::new();
        if read_http_head(&mut stream, &mut leftover).await.is_none() {
          return;
        }
        // Synchronize both concurrent connections before replying so they overlap in flight.
        if conn_idx < 2 {
          barrier_srv.wait().await;
        }
        let body = format!("conn-{conn_idx}");
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}", body.len());
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        // Handle a follow-up keep-alive request on the same connection.
        if read_http_head(&mut stream, &mut leftover).await.is_some() {
          let resp2 = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nreused";
          let _ = stream.write_all(resp2.as_bytes()).await;
          let _ = stream.flush().await;
        }
      }
    })
    .await;

    let url = format!("http://127.0.0.1:{}/conc-timing", srv.addr().port());
    let (_ctx, http) = single_worker_http(HttpConfig::default().capture_timing(true).pool_max_idle_per_host(4));

    let (r1, r2) = tokio::join!(http.get(&url).send(), http.get(&url).send());
    let (r1, r2) = (r1.unwrap(), r2.unwrap());
    let t1 = *r1.timing().expect("r1 timing");
    let t2 = *r2.timing().expect("r2 timing");
    assert!(t1.tcp_connect.is_some(), "concurrent fresh connection 1 must report tcp_connect: {t1:?}");
    assert!(t2.tcp_connect.is_some(), "concurrent fresh connection 2 must report tcp_connect: {t2:?}");
    assert!(!t1.is_reused_connection());
    assert!(!t2.is_reused_connection());
    assert_timing_monotonic(&t1);
    assert_timing_monotonic(&t2);
    let _ = r1.text().await.unwrap();
    let _ = r2.text().await.unwrap();

    // Third request reuses one of the pooled connections.
    let r3 = http.get(&url).send().await.unwrap();
    let t3 = *r3.timing().expect("r3 timing");
    assert!(t3.tcp_connect.is_none(), "reused connection must not report tcp_connect: {t3:?}");
    assert!(t3.is_reused_connection());
    assert_timing_monotonic(&t3);
    assert_eq!(r3.text().await.unwrap(), "reused");
    assert_eq!(conns.load(Ordering::Relaxed), 2);
  }

  #[tokio::test]
  async fn streaming_body_completed_timing_tracks_body_eof() {
    let release = Arc::new(tokio::sync::Notify::new());
    let release_srv = Arc::clone(&release);
    let first_chunk_sent = Arc::new(tokio::sync::Notify::new());
    let first_chunk_srv = Arc::clone(&first_chunk_sent);

    let srv = spawn_raw_server(move |mut stream| {
      let release_srv = Arc::clone(&release_srv);
      let first_chunk_srv = Arc::clone(&first_chunk_srv);
      async move {
        let _req = read_http_head(&mut stream, &mut Vec::new()).await;
        // Send >64 KiB across two chunks so it takes the streaming response path.
        let chunk1 = vec![b'a'; 40 * 1024];
        let chunk2 = vec![b'b'; 40 * 1024];
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", chunk1.len() + chunk2.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&chunk1).await.unwrap();
        stream.flush().await.unwrap();
        first_chunk_srv.notify_one();
        release_srv.notified().await;
        stream.write_all(&chunk2).await.unwrap();
        stream.flush().await.unwrap();
      }
    })
    .await;

    let url = format!("http://127.0.0.1:{}/stream-timing", srv.addr().port());
    let (_ctx, http) = single_worker_http(HttpConfig::default().capture_timing(true));

    let mut resp = http.get(&url).send().await.unwrap();
    first_chunk_sent.notified().await;
    let head_t = *resp.timing().expect("head timing present");
    assert_timing_monotonic(&head_t);
    assert_eq!(resp.completed_timing(), Some(head_t), "before streaming EOF completed_timing returns header timing");

    release.notify_one();
    let mut total_bytes = 0usize;
    while let Some(chunk) = resp.chunk().await.unwrap() {
      total_bytes += chunk.len();
    }
    assert_eq!(total_bytes, 80 * 1024);

    let done_t = resp.completed_timing().expect("completed_timing must be populated after streaming EOF");
    assert_timing_monotonic(&done_t);
    assert!(done_t.total >= head_t.total, "completed total ({:?}) must be >= head total ({:?})", done_t.total, head_t.total);
    assert!(done_t.total >= head_t.ttfb, "completed total ({:?}) must be >= head ttfb ({:?})", done_t.total, head_t.ttfb);
  }

  #[tokio::test]
  async fn cache_hit_populates_http_timing_when_capture_timing_enabled() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = spawn_raw_server(move |mut stream| {
      let hits_srv = Arc::clone(&hits_srv);
      async move {
        let _req = read_http_head(&mut stream, &mut Vec::new()).await;
        hits_srv.fetch_add(1, Ordering::Relaxed);
        let resp = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 9\r\nConnection: close\r\n\r\ncacheable";
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
      }
    })
    .await;

    let url = format!("http://127.0.0.1:{}/cached-timed", srv.addr().port());
    let (_ctx, http) = single_worker_http(HttpConfig::default().cache(cordis_http::CacheConfig::default()).capture_timing(true));

    let r1 = http.get(&url).send().await.unwrap();
    let t1 = *r1.timing().expect("origin timing");
    assert!(t1.tcp_connect.is_some());
    assert_eq!(r1.text().await.unwrap(), "cacheable");

    let r2 = http.get(&url).send().await.unwrap();
    assert!(r2.headers.get("age").is_some(), "expected Age header on cache hit");
    let t2 = *r2.timing().expect("cache hit must populate HttpTiming when capture_timing is enabled");
    assert!(t2.dns_lookup.is_none());
    assert!(t2.tcp_connect.is_none());
    assert!(t2.tls_handshake.is_none());
    assert!(t2.is_reused_connection());
    assert_timing_monotonic(&t2);
    assert_eq!(r2.text().await.unwrap(), "cacheable");
    assert_eq!(hits.load(Ordering::Relaxed), 1, "second request must be served from HTTP cache");
  }
}
