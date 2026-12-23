mod protocols_and_sse {
  use std::collections::BTreeMap;
  use std::sync::Arc;
  use std::time::Duration;

  use bytes::Bytes;
  use cordis_core::{Context, EventOptions};
  use cordis_fs::Fs;
  use cordis_fs::memory::{MemoryFs, MemoryTree};
  use cordis_http::{
    DecodedValue, HeaderPatch, Http, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta, HttpFetchEvent, HttpResponse, NtexHttpTransport, RequestBody, RequestConfig, ResponseType, RetryConfig,
    from_postcard_bytes, to_postcard_bytes, validate_http_config,
  };
  use futures_util::stream::{self, StreamExt};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  #[tokio::test]
  async fn data_url_and_file_url_protocols_via_cordis_fs() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let ctx = Context::new();
    let fs = Arc::new(Fs::new());
    let mem = Arc::new(MemoryFs::new());
    mem.populate("file:///", &BTreeMap::from([("hello.txt".to_string(), MemoryTree::text("from-memory-fs"))])).unwrap();
    let _mount = fs.mount("file:", mem).unwrap();

    let transport = Arc::new(NtexHttpTransport::new());
    let http = Http::register_with(&ctx, HttpConfig::default(), fs, transport).unwrap();

    // data: base64
    let b64 = http.get("data:text/plain;base64,SGVsbG8gV29ybGQ=").send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(b64, "Hello World");

    // data: percent-encoded
    let pct = http.get("data:text/plain,hello%20cordis%21").send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(pct, "hello cordis!");

    // data: non-GET returns 405
    let err_405 = http.post("data:text/plain,hi").body(RequestBody::empty()).send_decoded().await.unwrap_err();
    assert_eq!(err_405.status(), Some(405));

    // file: via cordis-fs MemoryFs
    let file_text = http.get("file:///hello.txt").send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(file_text, "from-memory-fs");

    // file: missing -> 404
    let err_404 = http.get("file:///does-not-exist.txt").send_decoded().await.unwrap_err();
    assert_eq!(err_404.status(), Some(404));

    // file: non-GET -> 405
    let file_405 = http.post("file:///hello.txt").body(RequestBody::empty()).send_decoded().await.unwrap_err();
    assert_eq!(file_405.status(), Some(405));
  }

  #[tokio::test]
  async fn custom_decoder_and_http_fetch_interceptor() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Register custom http/fetch handler
    let _fetch_guard = ctx
      .events()
      .on_cascade_async::<HttpFetchEvent, _>(
        |_payload, _next| Box::pin(async move { Ok(Ok(HttpResponse::new(200, "OK", b"21".as_slice()).with_header("content-type", "text/plain"))) }),
        EventOptions::prepend(),
      )
      .unwrap();

    // Register custom decoder
    let decoder_guard = http
      .decoder("double", |resp| {
        Box::pin(async move {
          let text = resp.text().await?;
          let n: i64 = text.trim().parse().unwrap_or(0);
          DecodedValue::from_json(&(n * 2))
        })
      })
      .unwrap();

    let val: i64 = http.get("http://intercepted.local/num").response_type(ResponseType::Custom("double".into())).send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(val, 42);

    // Disposing decoder removes it
    decoder_guard.dispose().await.unwrap();
    let missing_err = http.get("http://intercepted.local/num").response_type(ResponseType::Custom("double".into())).send_decoded().await.unwrap_err();
    assert!(missing_err.to_string().contains("Unknown responseType"));
  }

  #[test]
  fn config_validation_and_postcard_round_trips() {
    // Config validation
    let valid_cfg = HttpConfig {
      base_url: Some("https://api.example.com".into()),
      timeout: Some(3000),
      keep_alive: Some(true),
      retry: Some(RetryConfig {
        max_retries: Some(2),
        delay: Some(100),
        backoff_factor: Some(2.0),
        max_delay: Some(1000),
        jitter: Some(true),
        status_codes: Some(vec![429, 503]),
        methods: Some(vec!["GET".into(), "HEAD".into()]),
      }),
      headers: HeaderPatch::new().set("x-token", "abc").omit("x-drop"),
      ..HttpConfig::default()
    };
    validate_http_config(&valid_cfg).unwrap();

    // Postcard binary round-trip: HttpConfig
    let cfg_bytes = to_postcard_bytes(&valid_cfg).unwrap();
    let cfg_back: HttpConfig = from_postcard_bytes(&cfg_bytes).unwrap();
    assert_eq!(cfg_back, valid_cfg);

    // Postcard binary round-trip: HttpErrorMeta
    let err_meta = HttpErrorMeta { code: Some(HttpErrorCode::StatusError), method: Some("GET".into()), url: Some("https://api.example.com/v1".into()), status: Some(503), timeout_ms: None };
    let em_bytes = to_postcard_bytes(&err_meta).unwrap();
    let em_back: HttpErrorMeta = from_postcard_bytes(&em_bytes).unwrap();
    assert_eq!(em_back, err_meta);
  }

  #[test]
  fn request_body_stream_is_not_replayable() {
    let stream_body = RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"hello"))]), None);
    assert!(stream_body.try_clone_replayable().is_none());
  }

  #[tokio::test]
  async fn direct_streaming_upload_delivers_first_chunk_before_stream_ends() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (first_chunk_seen_tx, first_chunk_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let first_chunk_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_chunk_seen_tx)));
    let received_body = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let body_srv = Arc::clone(&received_body);
    let gate_srv = Arc::clone(&first_chunk_seen_tx);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 4096];
      let header_end = loop {
        let n = sock.read(&mut tmp).await.unwrap();
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos;
        }
      };
      buf.drain(..header_end + 4);

      let mut decoded = Vec::new();
      loop {
        while !buf.windows(2).any(|w| w == b"\r\n") {
          let n = sock.read(&mut tmp).await.unwrap();
          assert!(n > 0, "unexpected EOF before chunk size");
          buf.extend_from_slice(&tmp[..n]);
        }
        let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap();
        let size_hex = String::from_utf8_lossy(&buf[..line_end]).trim().to_string();
        buf.drain(..line_end + 2);
        let chunk_len = usize::from_str_radix(&size_hex, 16).unwrap();
        if chunk_len == 0 {
          while !buf.windows(2).any(|w| w == b"\r\n") {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
              break;
            }
            buf.extend_from_slice(&tmp[..n]);
          }
          break;
        }
        while buf.len() < chunk_len + 2 {
          let n = sock.read(&mut tmp).await.unwrap();
          assert!(n > 0, "unexpected EOF in chunk data");
          buf.extend_from_slice(&tmp[..n]);
        }
        decoded.extend_from_slice(&buf[..chunk_len]);
        buf.drain(..chunk_len + 2);

        if let Some(tx) = gate_srv.lock().unwrap().take() {
          let _ = tx.send(());
        }
      }

      *body_srv.lock().unwrap() = decoded.clone();
      let resp_body = format!("direct:{}", decoded.len());
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", resp_body.len(), resp_body);
      let _ = sock.write_all(resp.as_bytes()).await;
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, HttpError>>(4);
    tokio::spawn(async move {
      tx.send(Ok(Bytes::from_static(b"first-direct-"))).await.unwrap();
      tokio::time::timeout(Duration::from_secs(3), first_chunk_seen_rx).await.expect("direct server must receive first chunk before stream finishes").unwrap();
      tx.send(Ok(Bytes::from_static(b"second-direct"))).await.unwrap();
    });
    let body_stream = stream::unfold(rx, |mut r| async move { r.recv().await.map(|item| (item, r)) });

    let res = http.post(format!("http://127.0.0.1:{port}/stream-upload")).body(RequestBody::stream(body_stream, None)).send().await.unwrap().text().await.unwrap();
    assert_eq!(res, "direct:26");
    assert_eq!(*received_body.lock().unwrap(), b"first-direct-second-direct");

    server.abort();
  }

  #[tokio::test]
  async fn file_url_streams_incrementally_without_buffering_whole_file() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    use cordis_fs::{BoxFuture, Capabilities, FsProvider, ReadOptions, ReadResult, SupportedOps};

    struct GatedStreamFs {
      release_second: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    }

    impl FsProvider for GatedStreamFs {
      fn capabilities(&self) -> Capabilities {
        Capabilities::default()
      }

      fn supported_ops(&self) -> SupportedOps {
        SupportedOps { read: true, ..SupportedOps::default() }
      }

      fn read(&self, _url: url::Url, _options: ReadOptions) -> BoxFuture<'_, cordis_fs::FsResult<ReadResult>> {
        let gate = Arc::clone(&self.release_second);
        Box::pin(async move {
          let rx = gate.lock().await.take();
          let (tx, ch_rx) = tokio::sync::mpsc::channel::<cordis_fs::FsResult<Vec<u8>>>(2);
          tokio::spawn(async move {
            let _ = tx.send(Ok(b"file-chunk-1-".to_vec())).await;
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            let _ = tx.send(Ok(b"file-chunk-2".to_vec())).await;
          });
          let byte_stream = Box::pin(stream::unfold(ch_rx, |mut r| async move { r.recv().await.map(|item| (item, r)) }));
          Ok(ReadResult { stream: byte_stream, version: None })
        })
      }
    }

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let fs = Arc::new(Fs::new());
    let provider = Arc::new(GatedStreamFs { release_second: Arc::new(tokio::sync::Mutex::new(Some(release_rx))) });
    let _mount = fs.mount("file:", provider).unwrap();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::new());
    let http = Http::register_with(&ctx, HttpConfig::default(), fs, transport).unwrap();

    // `request()` must return 200 OK and yield chunk 1 BEFORE chunk 2 is released.
    let resp =
      tokio::time::timeout(Duration::from_secs(3), http.request("file:///streamed.txt", RequestConfig::default())).await.expect("file: URL response must resolve before whole file is read").unwrap();
    assert_eq!(resp.status, 200);

    let mut body = resp.stream();
    let c1 = tokio::time::timeout(Duration::from_secs(3), body.next()).await.expect("first file chunk must arrive before second chunk is released").unwrap().unwrap();
    assert_eq!(&c1[..], b"file-chunk-1-");

    let _ = release_tx.send(());

    let c2 = tokio::time::timeout(Duration::from_secs(3), body.next()).await.expect("second file chunk must arrive after release").unwrap().unwrap();
    assert_eq!(&c2[..], b"file-chunk-2");
    assert!(body.next().await.is_none());
  }
}

mod new_apis {
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::Context;
  use cordis_http::{FetchInit, Http, HttpConfig, HttpError, HttpErrorCode, IpClass, RedirectAction, RedirectMode, ResolvedProxy, classify_ip, decode_percent_strict, handle_data_url};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use url::Url;

  #[test]
  fn classify_ip_covers_public_loopback_and_private_ranges() {
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))), IpClass::Public);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), IpClass::Loopback);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), IpClass::Private);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))), IpClass::LinkLocal);
    assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))), IpClass::CarrierGradeNat);
    assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), IpClass::Loopback);
    assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))), IpClass::Private);
    assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1))), IpClass::Public);
    // IPv4-mapped IPv6 loopback -> Loopback, private -> Private
    assert_eq!(classify_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())), IpClass::Loopback);
    assert_eq!(classify_ip(IpAddr::V6(Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped())), IpClass::Private);
  }

  #[test]
  fn zero_dep_percent_decoder_handles_valid_and_invalid_inputs() {
    assert_eq!(decode_percent_strict("hello%20world%21").unwrap(), "hello world!");
    assert_eq!(decode_percent_strict("caf%C3%A9").unwrap(), "café");
    assert_eq!(decode_percent_strict("plain+text").unwrap(), "plain+text");
    assert_eq!(decode_percent_strict("bad%2"), Err("malformed percent-encoding"));
    assert_eq!(decode_percent_strict("bad%ZZ"), Err("malformed percent-encoding"));
    assert_eq!(decode_percent_strict("%FF%FE"), Err("invalid UTF-8"));
    assert_eq!(decode_percent_strict("%FF%2"), Err("malformed percent-encoding"));
  }

  #[tokio::test]
  async fn data_url_rejects_malformed_percent_escapes_and_invalid_utf8() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    #[allow(clippy::field_reassign_with_default)]
    let get_init = {
      let mut init = FetchInit::default();
      init.method = "GET".into();
      init
    };

    for (raw, expected_msg) in [
      ("data:text/plain,bad%2", "invalid percent-encoding: malformed percent-encoding"),
      ("data:text/plain,bad%ZZ", "invalid percent-encoding: malformed percent-encoding"),
      ("data:text/plain,%FF", "invalid percent-encoding: invalid UTF-8"),
    ] {
      let direct_err = handle_data_url(&Url::parse(raw).unwrap(), &get_init).expect_err(raw);
      assert_eq!(direct_err.code(), Some(HttpErrorCode::DecodeError), "direct error code for {raw}");
      assert_eq!(direct_err.message(), expected_msg, "direct error message for {raw}");

      let http_err = http.get(raw).send().await.expect_err(raw);
      assert_eq!(http_err.code(), Some(HttpErrorCode::DecodeError), "http error code for {raw}");
      assert_eq!(http_err.message(), expected_msg, "http error message for {raw}");
    }

    let ok_text = http.get("data:text/plain,caf%C3%A9%21").send().await.unwrap().text().await.unwrap();
    assert_eq!(ok_text, "café!");

    for (raw, expected_msg) in [
      ("http://user%2:pass@127.0.0.1:8080", "invalid proxy username encoding: malformed percent-encoding"),
      ("http://user:pass%ZZ@127.0.0.1:8080", "invalid proxy password encoding: malformed percent-encoding"),
      ("http://user%FF:pass@127.0.0.1:8080", "invalid proxy username encoding: invalid UTF-8"),
      ("http://user:pass%FF@127.0.0.1:8080", "invalid proxy password encoding: invalid UTF-8"),
    ] {
      let err = ResolvedProxy::from_url(raw).expect_err(raw);
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "proxy error code for {raw}");
      assert_eq!(err.message(), expected_msg, "proxy error message for {raw}");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn on_redirect_hook_observes_hops_and_can_block_or_pin() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        tokio::spawn(async move {
          let mut buf = [0u8; 2048];
          let Ok(n) = sock.read(&mut buf).await else {
            return;
          };
          let req = String::from_utf8_lossy(&buf[..n]);
          let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
          let resp = match path {
            "/step1" => "HTTP/1.1 302 Found\r\nLocation: /step2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "/step2" => "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nreached",
            "/blocked" => "HTTP/1.1 302 Found\r\nLocation: /forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
          };
          let _ = sock.write_all(resp.as_bytes()).await;
        });
      }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(format!("http://127.0.0.1:{}", addr.port())), ..Default::default() }).unwrap();

    let seen_hops = Arc::new(AtomicUsize::new(0));
    let seen_clone = Arc::clone(&seen_hops);
    let resp = http
      .get("/step1")
      .redirect(RedirectMode::Follow)
      .on_redirect(Arc::new(move |hop| {
        let seen = Arc::clone(&seen_clone);
        Box::pin(async move {
          seen.fetch_add(1, Ordering::SeqCst);
          assert_eq!(hop.status, 302);
          assert_eq!(hop.to.path(), "/step2");
          Ok(RedirectAction { pinned_addrs: Some(vec![addr]) })
        })
      }))
      .send()
      .await
      .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "reached");
    assert_eq!(seen_hops.load(Ordering::SeqCst), 1);

    let err = http
      .get("/blocked")
      .redirect(RedirectMode::Follow)
      .on_redirect(Arc::new(|hop| {
        Box::pin(async move { if hop.to.path() == "/forbidden" { Err(HttpError::config_error("redirect blocked by hook")) } else { Ok(RedirectAction { pinned_addrs: None }) } })
      }))
      .send()
      .await
      .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains("redirect blocked by hook"));

    server.abort();
  }
}
