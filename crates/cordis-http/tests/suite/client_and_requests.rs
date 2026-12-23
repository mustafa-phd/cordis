mod core_parity {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use bytes::Bytes;
  use cordis_core::{Context, Service};
  use cordis_http::{
    AbortController, HeaderPatch, Http, HttpConfig, HttpErrorCode, RedirectMode, RequestBody, RequestConfig, RetryConfig, compute_backoff_delay, merge_headers, parse_retry_after,
    parse_retry_after_at, resolve_retry_policy, resolve_url, sanitize_url,
  };
  use tokio::sync::Notify;

  use crate::common::{spawn_http_server, tls_cache_read_guard};

  #[tokio::test]
  async fn basic_get_post_put_patch_delete_head_and_auto_json() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      let payload = serde_json::json!({
          "method": req.method,
          "path": req.path,
          "contentType": req.header("content-type"),
          "customHeader": req.header("x-test"),
          "body": String::from_utf8_lossy(&req.body),
      });
      if req.method == "HEAD" {
        return (200, vec![("Content-Type".into(), "application/json".into()), ("X-Head-Marker".into(), "present".into())], Vec::new());
      }
      if req.path == "/text" {
        return (200, vec![("Content-Type".into(), "text/plain; charset=utf-8".into())], b"hello world".to_vec());
      }
      if req.path == "/vnd-json" {
        return (200, vec![("Content-Type".into(), "application/vnd.api+json".into())], br#"{"ok":true}"#.to_vec());
      }
      (200, vec![("Content-Type".into(), "application/json; charset=utf-8".into())], serde_json::to_vec(&payload).unwrap())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // GET text
    let text = http.get("/text").send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(text, "hello world");

    // GET auto JSON with charset
    let json: serde_json::Value = http.get("/echo").header("X-Test", "abc").send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(json["method"], "GET");
    assert_eq!(json["path"], "/echo");
    assert_eq!(json["customHeader"], "abc");

    // GET +json suffix
    let vnd: serde_json::Value = http.get("/vnd-json").send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(vnd["ok"], true);

    // POST JSON
    let posted: serde_json::Value = http.post("/items").json(&serde_json::json!({"a": 1})).send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(posted["method"], "POST");
    assert_eq!(posted["contentType"], "application/json");
    assert_eq!(posted["body"], r#"{"a":1}"#);

    // POST form-urlencoded
    let form: serde_json::Value = http
      .post("/form")
      .body(RequestBody::Bytes { data: Bytes::from_static(b"foo=bar+baz&n=42"), content_type: Some("application/x-www-form-urlencoded".into()) })
      .send_decoded()
      .await
      .unwrap()
      .into_json()
      .unwrap();
    assert_eq!(form["contentType"], "application/x-www-form-urlencoded");
    assert_eq!(form["body"], "foo=bar+baz&n=42");

    // PUT / PATCH / DELETE
    let put: serde_json::Value = http.put("/r").body(RequestBody::text("up")).send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(put["method"], "PUT");
    assert_eq!(put["body"], "up");

    let patch: serde_json::Value = http.patch("/r").body(RequestBody::bytes(b"bin".as_slice())).send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(patch["method"], "PATCH");
    assert_eq!(patch["body"], "bin");

    let del: serde_json::Value = http.delete("/r").send_decoded().await.unwrap().into_json().unwrap();
    assert_eq!(del["method"], "DELETE");

    // HEAD returns headers
    let head_headers = http.head("/h").send_decoded().await.unwrap().into_headers().unwrap();
    assert_eq!(head_headers.get("x-head-marker"), Some("present"));
  }

  #[tokio::test]
  async fn config_merging_headers_omission_extend_and_intercept() {
    let _tls_guard = tls_cache_read_guard().await;
    // Case-insensitive header merging with nullable removal
    let base_headers = HeaderPatch::new().set("Authorization", "Bearer a").set("X-Keep", "1");

    let override_headers = HeaderPatch::new().omit("authorization").set("x-keep", "2").set("X-New", "3");

    let merged = merge_headers([&base_headers, &override_headers]);
    assert_eq!(merged.get("authorization"), None);
    assert_eq!(merged.get("x-keep"), Some("2"));
    assert_eq!(merged.get("x-new"), Some("3"));

    // URL resolution with base_url and params
    let params = vec![("b".to_string(), "2".to_string()), ("c".to_string(), "hello world".to_string())];
    let resolved = resolve_url("/api/v1/items?a=1", Some("https://example.com/root/"), &params).unwrap();
    assert_eq!(resolved.as_str(), "https://example.com/api/v1/items?a=1&b=2&c=hello+world");

    // Absolute URL overrides base_url
    let abs = resolve_url("https://other.test/path", Some("https://example.com/root/"), &[]).unwrap();
    assert_eq!(abs.as_str(), "https://other.test/path");

    // Service extend + intercept merging
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some("https://base.example".into()), timeout: Some(5000), headers: base_headers.clone(), ..HttpConfig::default() }).unwrap();

    let child = http.extend(HttpConfig { timeout: Some(2500), headers: override_headers.clone(), ..HttpConfig::default() });
    let effective = child.resolve_config(None);
    assert_eq!(effective.base_url.as_deref(), Some("https://base.example"));
    assert_eq!(effective.timeout, Some(2500));

    let intercepted = http.merge_intercept(&[HttpConfig { timeout: Some(1500), ..HttpConfig::default() }, HttpConfig { base_url: Some("https://override.example".into()), ..HttpConfig::default() }]);
    assert_eq!(intercepted.base_url.as_deref(), Some("https://override.example"));
    assert_eq!(intercepted.timeout, Some(1500));
  }

  #[tokio::test]
  async fn status_error_validate_status_and_sanitize_url() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      if req.path == "/404" {
        return (404, vec![("Content-Type".into(), "text/plain".into())], b"not found".to_vec());
      }
      (500, vec![], b"boom".to_vec())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Non-2xx returns HttpError::StatusError with sanitized URL (credentials stripped)
    let url_with_creds = server.url().replace("http://", "http://alice:supersecret@") + "/500";
    let err = http.get(&url_with_creds).send_decoded().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err.status(), Some(500));
    let meta = err.meta();
    let meta_url = meta.url.as_deref().unwrap_or("");
    assert!(!meta_url.contains("alice"));
    assert!(!meta_url.contains("supersecret"));
    assert!(!err.to_string().contains("supersecret"));

    // Custom validate_status allows 404
    let resp = http.get(server.url_for("/404")).validate_status(|s| s == 404).send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(resp, "not found");

    // sanitize_url standalone
    assert_eq!(sanitize_url("https://user:pass@example.com:8443/a?b=1"), "https://example.com:8443/a?b=1");
  }

  #[tokio::test]
  async fn timeout_and_abort_signal() {
    let _tls_guard = tls_cache_read_guard().await;
    let mid_flight_received = Arc::new(Notify::new());
    let mid_flight_srv = Arc::clone(&mid_flight_received);
    let server = spawn_http_server(move |req| {
      let mid_flight_srv = Arc::clone(&mid_flight_srv);
      async move {
        if req.path == "/abort-mid-flight" {
          mid_flight_srv.notify_one();
        }
        std::future::pending().await
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Timeout
    let url_with_creds = server.url().replace("http://", "http://u:p@") + "/slow";
    let err = http.get(&url_with_creds).timeout(100).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(!err.meta().url.as_deref().unwrap_or("").contains("u:p"));

    // Pre-aborted signal
    let controller = AbortController::new();
    controller.abort_with_reason("cancelled early");
    let err = http.get(server.url_for("/slow")).signal(controller.signal()).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Aborted));

    // Mid-flight abort
    let controller2 = AbortController::new();
    let signal2 = controller2.signal();
    let mid_flight_url = server.url_for("/abort-mid-flight");
    let aborter = tokio::spawn(async move {
      mid_flight_received.notified().await;
      controller2.abort_with_reason("mid-flight");
    });
    let err2 = http.get(&mid_flight_url).signal(signal2).send().await.unwrap_err();
    aborter.await.unwrap();
    assert_eq!(err2.code(), Some(HttpErrorCode::Aborted));
  }

  #[tokio::test]
  async fn redirect_follow_manual_and_error() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      if req.path == "/start" {
        return (302, vec![("Location".into(), "/dest".into())], Vec::new());
      }
      (200, vec![("Content-Type".into(), "text/plain".into())], b"arrived".to_vec())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let start_url = server.url_for("/start");

    // Follow (default)
    let text = http.get(&start_url).send().await.unwrap().text().await.unwrap();
    assert_eq!(text, "arrived");

    // Manual
    let mut manual_cfg = RequestConfig::default().validate_status(|s| s == 302);
    manual_cfg.redirect = RedirectMode::Manual;
    let resp = http.request(&start_url, manual_cfg).await.unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(resp.headers.get("location"), Some("/dest"));

    // Error
    let err = http.get(&start_url).redirect(RedirectMode::Error).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
  }

  #[tokio::test]
  async fn retry_policy_backoff_retry_after_and_live_retries() {
    let _tls_guard = tls_cache_read_guard().await;
    // Unit checks on retry helpers
    let policy = resolve_retry_policy(&RetryConfig { max_retries: Some(3), delay: Some(100), backoff_factor: Some(2.0), max_delay: Some(500), jitter: Some(false), status_codes: None, methods: None });
    assert_eq!(policy.max_retries, 3);
    assert_eq!(compute_backoff_delay(&policy, 0), Duration::from_millis(100));
    assert_eq!(compute_backoff_delay(&policy, 1), Duration::from_millis(200));
    assert_eq!(compute_backoff_delay(&policy, 2), Duration::from_millis(400));
    assert_eq!(compute_backoff_delay(&policy, 3), Duration::from_millis(500));

    // parse_retry_after delta-seconds and HTTP-date
    assert_eq!(parse_retry_after("12"), Some(Duration::from_secs(12)));
    assert_eq!(parse_retry_after("0"), Some(Duration::from_secs(0)));
    assert_eq!(parse_retry_after("-5"), None);
    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000); // Tue, 14 Nov 2023 22:13:20 GMT
    let target = "Tue, 14 Nov 2023 22:13:25 GMT";
    assert_eq!(parse_retry_after_at(target, now), Some(Duration::from_secs(5)));

    // Live server: fails twice with 503 + Retry-After: 0, succeeds on 3rd attempt
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let server = spawn_http_server(move |req| {
      let attempts_srv = Arc::clone(&attempts_srv);
      async move {
        let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
        if req.path == "/flaky" && n < 3 {
          return (503, vec![("Retry-After".into(), "0".into())], format!("fail {n}").into_bytes());
        }
        if req.path == "/post-fail" {
          return (503, vec![], b"unavailable".to_vec());
        }
        (200, vec![("Content-Type".into(), "text/plain".into())], format!("ok:{}:{n}", req.method).into_bytes())
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
      &ctx,
      HttpConfig {
        retry: Some(RetryConfig { max_retries: Some(3), delay: Some(10), backoff_factor: Some(1.0), max_delay: Some(50), jitter: None, status_codes: None, methods: None }),
        ..HttpConfig::default()
      },
    )
    .unwrap();

    // GET retries and succeeds on 3rd try
    let body = http.get(server.url_for("/flaky")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok:GET:3");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // POST does not retry by default
    attempts.store(0, Ordering::SeqCst);
    let post_err = http.post(server.url_for("/post-fail")).body(RequestBody::text("x")).send_decoded().await.unwrap_err();
    assert_eq!(post_err.status(), Some(503));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
  }
}

mod headers_and_redirects {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::Context;
  use cordis_http::{HeaderPatch, Http, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpHeaders, RedirectMode, RequestConfig, from_postcard_bytes, merge_headers, to_postcard_bytes};
  use tokio::io::AsyncWriteExt;
  use tokio::sync::mpsc;

  use crate::common::{read_http_request_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};

  fn extract_host_header(raw_head: &str) -> Option<String> {
    raw_head.split("\r\n").skip(1).find_map(|line| {
      let (name, value) = line.split_once(':')?;
      if name.eq_ignore_ascii_case("host") { Some(value.trim().to_owned()) } else { None }
    })
  }

  #[tokio::test]
  async fn multi_value_headers_patch_merge_postcard_and_transport() {
    let _tls_guard = tls_cache_read_guard().await;

    // 1. HeaderPatch::append / set / omit & HttpHeaders multi-value operations + postcard round-trip
    let patch1 = HeaderPatch::new().set("X-Trace", "first").append("Cookie", "a=1").append("Cookie", "b=2").append("Accept", "text/html").append("Accept", "application/json");
    let patch2 = HeaderPatch::new().append("cookie", "c=3").set("x-trace", "replaced").omit("x-removed");

    let encoded_patch = to_postcard_bytes(&patch1).expect("encode HeaderPatch");
    let decoded_patch: HeaderPatch = from_postcard_bytes(&encoded_patch).expect("decode HeaderPatch");
    assert_eq!(decoded_patch, patch1);

    let merged = merge_headers([&patch1, &patch2]);
    assert_eq!(merged.get("x-trace"), Some("replaced"));
    assert_eq!(merged.get("cookie"), Some("a=1"));
    assert_eq!(merged.get_all("cookie"), &["a=1", "b=2", "c=3"]);
    assert_eq!(merged.get_all("accept"), &["text/html", "application/json"]);
    assert_eq!(merged.get_all("missing"), &[] as &[String]);

    let encoded_headers = to_postcard_bytes(&merged).expect("encode HttpHeaders");
    let decoded_headers: HttpHeaders = from_postcard_bytes(&encoded_headers).expect("decode HttpHeaders");
    assert_eq!(decoded_headers, merged);

    // Round-trip through HeaderPatch preserves all multi-value entries
    let mut rt_patch = HeaderPatch::new();
    for (k, v) in merged.iter() {
      rt_patch = rt_patch.append(k, v);
    }
    let roundtrip = merge_headers([&rt_patch]);
    assert_eq!(roundtrip.get_all("cookie"), &["a=1", "b=2", "c=3"]);
    assert_eq!(roundtrip.get_all("accept"), &["text/html", "application/json"]);

    // 2. End-to-end transport test: repeated request headers & repeated Set-Cookie response headers
    let server = spawn_raw_server(|mut sock| async move {
      let Some(raw_req) = read_http_request_head(&mut sock).await else {
        return;
      };
      let resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Set-Cookie: s1=alpha; Path=/\r\n\
         Set-Cookie: s2=beta; HttpOnly\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        raw_req.len(),
        raw_req
      );
      let _ = sock.write_all(resp.as_bytes()).await;
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let cfg = RequestConfig::new().append_header("cookie", "k1=v1").append_header("cookie", "k2=v2").append_header("x-multi", "one").append_header("x-multi", "two");
    let resp = http.request(&server.url_for("/multi"), cfg).await.unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers.get_all("set-cookie"), &["s1=alpha; Path=/", "s2=beta; HttpOnly"]);
    assert_eq!(resp.headers.get("set-cookie"), Some("s1=alpha; Path=/"));

    let echoed = resp.text().await.unwrap();
    let lower_echoed = echoed.to_ascii_lowercase();
    assert!(lower_echoed.contains("k1=v1") && lower_echoed.contains("k2=v2"), "expected both cookie values in request: {echoed}");
    assert!(lower_echoed.contains("x-multi: one") && lower_echoed.contains("x-multi: two"), "expected both x-multi headers in request: {echoed}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn direct_fetch_rejects_invalid_headers_with_config_error() {
    let _tls_guard = tls_cache_read_guard().await;
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Direct fetch: invalid header name
    let bad_name_err = http.request("http://127.0.0.1:1/test", RequestConfig::new().header("X-Bad Name", "ok")).await.unwrap_err();
    assert_eq!(bad_name_err.code(), Some(HttpErrorCode::ConfigError));

    // Direct fetch: invalid header value (CRLF injection)
    let bad_val_err = http.request("http://127.0.0.1:1/test", RequestConfig::new().header("X-Test", "ok\r\nX-Injected: 1")).await.unwrap_err();
    assert_eq!(bad_val_err.code(), Some(HttpErrorCode::ConfigError));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn direct_fetch_honors_keep_alive_false_with_connection_close() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_raw_server(|mut sock| async move {
      let Some(head) = read_http_request_head(&mut sock).await else {
        return;
      };
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", head.len(), head);
      let _ = sock.write_all(resp.as_bytes()).await;
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { keep_alive: Some(false), ..HttpConfig::default() }).unwrap();

    let echoed1 = http.get(server.url_for("/close-default")).send().await.unwrap().text().await.unwrap();
    assert!(echoed1.to_ascii_lowercase().contains("connection: close"), "expected Connection: close when keep_alive=Some(false), got:\n{echoed1}");

    // Explicit Connection: keep-alive header is not overridden with Connection: close.
    let echoed2 = http.get(server.url_for("/explicit-conn")).header("Connection", "keep-alive").send().await.unwrap().text().await.unwrap();
    assert!(!echoed2.to_ascii_lowercase().contains("connection: close"), "expected explicit Connection header not to be overridden with close, got:\n{echoed2}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn head_validates_status_by_default_and_respects_custom_validator() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      assert_eq!(req.method, "HEAD");
      match req.path.as_str() {
        "/ok" => (200, vec![("X-Head-Status".into(), "ok".into())], Vec::new()),
        "/missing" => (404, vec![("X-Head-Status".into(), "missing".into())], Vec::new()),
        "/boom" => (500, vec![("X-Head-Status".into(), "boom".into())], Vec::new()),
        _ => (204, vec![], Vec::new()),
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // 2xx succeeds and returns headers.
    let ok_headers = http.head("/ok").send_decoded().await.unwrap().into_headers().unwrap();
    assert_eq!(ok_headers.get("x-head-status"), Some("ok"));

    // 4xx fails with StatusError by default.
    let err_404 = http.head("/missing").send_decoded().await.unwrap_err();
    assert_eq!(err_404.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err_404.status(), Some(404));

    // 5xx fails with StatusError by default.
    let err_500 = http.head("/boom").send_decoded().await.unwrap_err();
    assert_eq!(err_500.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err_500.status(), Some(500));

    // Custom validate_status override allows 4xx and 5xx and returns headers.
    let headers_404 = http.head("/missing").validate_status(|s| s == 404).send_decoded().await.unwrap().into_headers().unwrap();
    assert_eq!(headers_404.get("x-head-status"), Some("missing"));

    let headers_500 = http.head("/boom").validate_status(|s| s == 500).send_decoded().await.unwrap().into_headers().unwrap();
    assert_eq!(headers_500.get("x-head-status"), Some("boom"));
  }

  #[tokio::test]
  async fn cross_origin_redirect_strips_caller_host_on_direct_path() {
    let _tls_guard = tls_cache_read_guard().await;
    let (target_tx, mut target_rx) = mpsc::unbounded_channel();
    let target_server = spawn_raw_server(move |mut sock| {
      let tx = target_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", head.len(), head);
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;
    let target_port = target_server.port();
    let target_host = format!("127.0.0.1:{target_port}");

    let (origin_tx, mut origin_rx) = mpsc::unbounded_channel();
    let origin_server = spawn_raw_server(move |mut sock| {
      let tx = origin_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Mixed-case Host header name is normalized and stripped on cross-origin redirect.
    let resp = http.request(&origin_server.url_for("/start"), RequestConfig::new().header("HoSt", "spoofed.direct.test")).await.unwrap();
    assert_eq!(resp.status, 200);
    let _ = resp.text().await.unwrap();

    assert_eq!(origin_rx.recv().await.unwrap().as_deref(), Some("spoofed.direct.test"));
    assert_eq!(target_rx.recv().await.unwrap().as_deref(), Some(target_host.as_str()));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn cross_origin_redirect_strips_caller_host_on_cascade_path() {
    let _tls_guard = tls_cache_read_guard().await;
    let (target_tx, mut target_rx) = mpsc::unbounded_channel();
    let target_server = spawn_raw_server(move |mut sock| {
      let tx = target_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", head.len(), head);
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;
    let target_port = target_server.port();
    let target_host = format!("127.0.0.1:{target_port}");

    let (origin_tx, mut origin_rx) = mpsc::unbounded_channel();
    let origin_server = spawn_raw_server(move |mut sock| {
      let tx = origin_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/cascade-final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Register a passthrough `HttpFetchEvent` listener so the request enters the cascade loop.
    let cascade_hits = Arc::new(AtomicUsize::new(0));
    let cascade_hits_clone = Arc::clone(&cascade_hits);
    let _hook = ctx
      .events()
      .on_cascade_async::<HttpFetchEvent, _>(
        move |_payload, next| {
          let hits = Arc::clone(&cascade_hits_clone);
          Box::pin(async move {
            hits.fetch_add(1, Ordering::SeqCst);
            next().await
          })
        },
        cordis_core::EventOptions::default(),
      )
      .unwrap();

    let resp = http.request(&origin_server.url_for("/cascade-start"), RequestConfig::new().header("Host", "spoofed.cascade.test")).await.unwrap();
    assert_eq!(resp.status, 200);
    let _ = resp.text().await.unwrap();

    assert_eq!(cascade_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin_rx.recv().await.unwrap().as_deref(), Some("spoofed.cascade.test"));
    assert_eq!(target_rx.recv().await.unwrap().as_deref(), Some(target_host.as_str()));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn multi_hop_cross_origin_redirect_chain_does_not_reintroduce_original_host() {
    let _tls_guard = tls_cache_read_guard().await;
    let (hop3_tx, mut hop3_rx) = mpsc::unbounded_channel();
    let hop3_server = spawn_raw_server(move |mut sock| {
      let tx = hop3_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      }
    })
    .await;
    let hop3_port = hop3_server.port();
    let hop3_host = format!("127.0.0.1:{hop3_port}");

    let (hop2_tx, mut hop2_rx) = mpsc::unbounded_channel();
    let hop2_server = spawn_raw_server(move |mut sock| {
      let tx = hop2_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let resp = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{hop3_port}/hop3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;
    let hop2_port = hop2_server.port();
    let hop2_host = format!("127.0.0.1:{hop2_port}");

    let (hop1_tx, mut hop1_rx) = mpsc::unbounded_channel();
    let hop1_server = spawn_raw_server(move |mut sock| {
      let tx = hop1_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{hop2_port}/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let resp = http.request(&hop1_server.url_for("/hop1"), RequestConfig::new().header("hOsT", "initial.multihop.test")).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    assert_eq!(hop1_rx.recv().await.unwrap().as_deref(), Some("initial.multihop.test"));
    assert_eq!(hop2_rx.recv().await.unwrap().as_deref(), Some(hop2_host.as_str()));
    assert_eq!(hop3_rx.recv().await.unwrap().as_deref(), Some(hop3_host.as_str()));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn same_origin_redirect_and_manual_mode_preserve_caller_host() {
    let _tls_guard = tls_cache_read_guard().await;
    let (host_tx, mut host_rx) = mpsc::unbounded_channel();
    let server = spawn_raw_server(move |mut sock| {
      let tx = host_tx.clone();
      async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let _ = tx.send(extract_host_header(&head));
        let resp = if head.starts_with("GET /start ") {
          "HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        } else if head.starts_with("GET /dest ") {
          "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
        } else {
          "HTTP/1.1 302 Found\r\nLocation: http://other.example.test/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        };
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Same-origin redirect preserves caller-supplied Host on both hops.
    let resp = http.request(&server.url_for("/start"), RequestConfig::new().header("Host", "vhost.same-origin.test")).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "done");

    // RedirectMode::Manual preserves caller-supplied Host and returns the 302 directly.
    let manual_resp = http.request(&server.url_for("/manual"), RequestConfig::new().header("Host", "vhost.manual.test").redirect(RedirectMode::Manual)).await.unwrap();
    assert_eq!(manual_resp.status, 302);
    manual_resp.cancel();

    assert_eq!(host_rx.recv().await.unwrap().as_deref(), Some("vhost.same-origin.test"));
    assert_eq!(host_rx.recv().await.unwrap().as_deref(), Some("vhost.same-origin.test"));
    assert_eq!(host_rx.recv().await.unwrap().as_deref(), Some("vhost.manual.test"));

    ctx.fiber().dispose().await.unwrap();
  }
}

mod request_builder {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use bytes::Bytes;
  use cordis_core::Context;
  use cordis_http::{AbortController, CookieStore, DecodedValue, HeaderPatch, Http, HttpConfig, HttpErrorCode, RedirectMode, RequestBody, RequestConfig, ResponseType, RetryConfig};
  use serde::{Deserialize, Serialize};

  use crate::common::{closed_ephemeral_port, spawn_http_server, tls_cache_read_guard};

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ItemPayload {
    name: String,
    count: u32,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct QueryFilter {
    page: u32,
    tag: String,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct EchoResponse {
    method: String,
    path: String,
    auth: Option<String>,
    omitted_present: bool,
    multi: Vec<String>,
    content_type: Option<String>,
    body: String,
  }

  struct FailingSerialize;

  impl Serialize for FailingSerialize {
    fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
    where
      S: serde::Serializer,
    {
      Err(serde::ser::Error::custom("intentional serialize failure"))
    }
  }

  #[tokio::test]
  async fn fluent_chaining_verbs_headers_auth_query_and_json_roundtrip() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      if req.method == "HEAD" {
        return (200, vec![("X-Head-Ok".into(), "yes".into())], Vec::new());
      }
      let reply = EchoResponse {
        auth: req.header("authorization").map(str::to_owned),
        omitted_present: req.headers.contains_key("x-default-drop"),
        multi: req.headers_all("x-multi").to_vec(),
        content_type: req.header("content-type").map(str::to_owned),
        method: req.method,
        path: req.path,
        body: String::from_utf8_lossy(&req.body).into_owned(),
      };
      (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&reply).unwrap())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), headers: HeaderPatch::new().set("X-Default-Drop", "should-omit"), ..HttpConfig::default() }).unwrap();

    // POST with bearer_auth, headers, append_header, omit_header, param, params, query, and serde_json JSON
    let payload = ItemPayload { name: "widget".into(), count: 7 };
    let filter = QueryFilter { page: 2, tag: "rust".into() };
    let echoed: EchoResponse = http
      .post("/items")
      .bearer_auth("tok_live_123")
      .omit_header("x-default-drop")
      .header("X-Single", "one")
      .append_header("X-Multi", "a")
      .append_header("X-Multi", "b")
      .param("k", "v")
      .params([("p1", "1"), ("p2", "2")])
      .query(&filter)
      .json(&payload)
      .send()
      .await
      .unwrap()
      .error_for_status()
      .unwrap()
      .json()
      .await
      .unwrap();

    assert_eq!(echoed.method, "POST");
    assert_eq!(echoed.path, "/items?k=v&p1=1&p2=2&page=2&tag=rust");
    assert_eq!(echoed.auth.as_deref(), Some("Bearer tok_live_123"));
    assert!(!echoed.omitted_present);
    assert_eq!(echoed.multi, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(echoed.content_type.as_deref(), Some("application/json"));
    let parsed_body: ItemPayload = serde_json::from_str(&echoed.body).unwrap();
    assert_eq!(parsed_body, payload);

    // basic_auth with password & without password, plus headers(HeaderPatch)
    let basic_resp: EchoResponse = http.get("/auth").headers(HeaderPatch::new().set("X-Custom", "patch")).basic_auth("alice", Some("s3cr3t")).send().await.unwrap().json().await.unwrap();
    assert_eq!(basic_resp.method, "GET");
    // base64("alice:s3cr3t") == "YWxpY2U6czNjcjN0"
    assert_eq!(basic_resp.auth.as_deref(), Some("Basic YWxpY2U6czNjcjN0"));

    let basic_no_pw: EchoResponse = http.get("/auth-nopw").basic_auth("bob", None::<&str>).send().await.unwrap().json().await.unwrap();
    // base64("bob:") == "Ym9iOg=="
    assert_eq!(basic_no_pw.auth.as_deref(), Some("Basic Ym9iOg=="));

    // PUT, PATCH, DELETE, HEAD, and custom verb via request_builder
    let put_resp: EchoResponse = http.put("/res").body("put-data").send().await.unwrap().json().await.unwrap();
    assert_eq!(put_resp.method, "PUT");
    assert_eq!(put_resp.body, "put-data");

    let patch_resp: EchoResponse = http.patch("/res").body(Bytes::from_static(b"patch-bytes")).send().await.unwrap().json().await.unwrap();
    assert_eq!(patch_resp.method, "PATCH");
    assert_eq!(patch_resp.body, "patch-bytes");

    let del_resp: EchoResponse = http.delete("/res").send().await.unwrap().json().await.unwrap();
    assert_eq!(del_resp.method, "DELETE");

    let head_resp = http.head("/res").send().await.unwrap();
    assert_eq!(head_resp.status, 200);
    assert_eq!(head_resp.headers.get("x-head-ok"), Some("yes"));

    let custom_resp: EchoResponse = http.request_builder("OPTIONS", "/res").send().await.unwrap().json().await.unwrap();
    assert_eq!(custom_resp.method, "OPTIONS");
  }

  #[tokio::test]
  async fn postcard_request_and_response_roundtrip_and_decode_errors() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      if req.path == "/rpc" {
        assert_eq!(req.header("content-type").unwrap_or_default(), "application/x-postcard");
        let decoded: ItemPayload = cordis_integrity::codec::decode_postcard(&req.body).unwrap();
        let reply = ItemPayload { name: format!("ack:{}", decoded.name), count: decoded.count + 1 };
        let encoded = cordis_integrity::codec::encode_postcard(&reply).unwrap();
        return (200, vec![("Content-Type".into(), "application/x-postcard".into())], encoded);
      }
      if req.path == "/trailing" {
        let mut encoded = cordis_integrity::codec::encode_postcard(&ItemPayload { name: "ok".into(), count: 1 }).unwrap();
        encoded.push(0xFF);
        return (200, vec![("Content-Type".into(), "application/x-postcard".into())], encoded);
      }
      (200, vec![("Content-Type".into(), "application/x-postcard".into())], vec![0xFF, 0xFF])
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // Direct RequestBody::postcard sets application/x-postcard
    let req_payload = ItemPayload { name: "sensor".into(), count: 41 };
    let rb = RequestBody::postcard(&req_payload).unwrap();
    assert_eq!(rb.default_content_type(), Some("application/x-postcard"));

    // End-to-end binary postcard round-trip via RequestBuilder::postcard + HttpResponse::postcard
    let reply: ItemPayload = http.post("/rpc").postcard(&req_payload).send().await.unwrap().error_for_status().unwrap().postcard().await.unwrap();
    assert_eq!(reply, ItemPayload { name: "ack:sensor".into(), count: 42 });

    // Trailing unconsumed bytes are rejected with DecodeError
    let trailing_err = http.get("/trailing").send().await.unwrap().postcard::<ItemPayload>().await.unwrap_err();
    assert_eq!(trailing_err.code(), Some(HttpErrorCode::DecodeError));

    // Corrupt postcard bytes are rejected with DecodeError
    let corrupt_err = http.get("/corrupt").send().await.unwrap().postcard::<ItemPayload>().await.unwrap_err();
    assert_eq!(corrupt_err.code(), Some(HttpErrorCode::DecodeError));
  }

  #[tokio::test]
  async fn forms_form_pairs_multipart_and_response_extraction() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      if req.path == "/err" {
        return (404, vec![("Content-Type".into(), "text/plain".into())], b"not here".to_vec());
      }
      let ct = req.header("content-type").unwrap_or_default();
      let text = format!("{}|{ct}|{}", req.method, String::from_utf8_lossy(&req.body));
      (200, vec![("Content-Type".into(), "text/plain".into())], text.into_bytes())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // .form(&struct)
    let form_out = http.post("/form").form(&QueryFilter { page: 3, tag: "hello world".into() }).send().await.unwrap().text().await.unwrap();
    assert_eq!(form_out, "POST|application/x-www-form-urlencoded|page=3&tag=hello+world");

    // .form_pairs(...)
    let pairs_out = http.post("/pairs").form_pairs([("a", "1"), ("b", "two words")]).send().await.unwrap().text().await.unwrap();
    assert_eq!(pairs_out, "POST|application/x-www-form-urlencoded|a=1&b=two+words");

    // error_for_status() on 404
    let status_err = http.get("/err").send().await.unwrap().error_for_status().unwrap_err();
    assert_eq!(status_err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(status_err.status(), Some(404));
  }

  #[tokio::test]
  async fn deferred_builder_errors_surface_without_sending_network_request() {
    let _tls_guard = tls_cache_read_guard().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_http_server(move |_| {
      let hits = Arc::clone(&hits_srv);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        (200, vec![], b"ok".to_vec())
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // 1. bearer_auth error
    let err = http.get("/never").bearer_auth("bad\r\ntoken").send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 2. basic_auth error
    let err = http.get("/never").basic_auth("user:colon", Some("pw")).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 3. query error
    let err = http.get("/never").query(&"bare-string").send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 4. json error
    let err = http.post("/never").json(&FailingSerialize).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 5. postcard error
    let err = http.post("/never").postcard(&FailingSerialize).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 6. form error
    let err = http.post("/never").form(&"bare-string").send_decoded().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 7. First error wins when multiple fallible builder steps fail
    let first_err = http.post("/never").bearer_auth("bad\r\ntoken").json(&FailingSerialize).postcard(&FailingSerialize).send().await.unwrap_err();
    assert_eq!(first_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(first_err.to_string().to_ascii_lowercase().contains("bearer"), "expected first error (bearer_auth) to win, got: {first_err}");

    // Zero network requests should have reached the server
    assert_eq!(hits.load(Ordering::SeqCst), 0);
  }

  #[tokio::test]
  async fn send_decoded_custom_decoder_head_and_validate_status() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      if req.method == "HEAD" {
        return (200, vec![("X-Head-Val".into(), "42".into())], Vec::new());
      }
      if req.path == "/teapot" {
        return (418, vec![("Content-Type".into(), "text/plain".into())], b"short and stout".to_vec());
      }
      (200, vec![("Content-Type".into(), "text/plain".into())], b"cordis".to_vec())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    let _guard = http
      .decoder("reverse", |resp| {
        Box::pin(async move {
          let text = resp.text().await?;
          Ok(DecodedValue::Text(text.chars().rev().collect()))
        })
      })
      .unwrap();

    let reversed = http.get("/word").response_type(ResponseType::Custom("reverse".into())).send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(reversed, "sidroc");

    // HEAD defaults to ResponseType::Headers in send_decoded
    let head_headers = http.head("/head").send_decoded().await.unwrap().into_headers().unwrap();
    assert_eq!(head_headers.get("x-head-val"), Some("42"));

    // Default status validator rejects 418; custom validate_status accepts it
    let err = http.get("/teapot").send_decoded().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err.status(), Some(418));

    let teapot = http.get("/teapot").validate_status(|s| s == 418).send_decoded().await.unwrap().into_text().unwrap();
    assert_eq!(teapot, "short and stout");
  }

  #[tokio::test]
  async fn builder_options_cookies_redirects_limits_retry_abort_and_ssrf() {
    let _tls_guard = tls_cache_read_guard().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let server = spawn_http_server(move |req| {
      let attempts = Arc::clone(&attempts_srv);
      async move {
        match req.path.as_str() {
          "/set-cookie" => (200, vec![("Set-Cookie".into(), "sid=abc; Path=/".into()), ("Content-Type".into(), "text/plain".into())], b"cookie-set".to_vec()),
          "/check-cookie" => {
            let cookie = req.header("cookie").unwrap_or_default().to_owned();
            (200, vec![("Content-Type".into(), "text/plain".into())], cookie.into_bytes())
          }
          "/redir" => (302, vec![("Location".into(), "/final".into())], Vec::new()),
          "/final" => (200, vec![("Content-Type".into(), "text/plain".into())], b"final-ok".to_vec()),
          "/flaky" => {
            let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 { (503, vec![("Retry-After".into(), "0".into())], b"retry".to_vec()) } else { (200, vec![("Content-Type".into(), "text/plain".into())], format!("ok:{n}").into_bytes()) }
          }
          "/big" => (200, vec![("Content-Type".into(), "text/plain".into())], vec![b'x'; 256]),
          _ => (200, vec![], b"ok".to_vec()),
        }
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // CookieStore + timeouts + decompression limits + pinned_addrs + block_private_ips + allow_loopback
    struct SimpleJar(std::sync::Mutex<Option<String>>);
    impl CookieStore for SimpleJar {
      fn cookie_header_for_url(&self, _url: &url::Url) -> Option<String> {
        self.0.lock().unwrap().clone()
      }
      fn store_response_cookies(&self, _url: &url::Url, set_cookie_headers: &[String]) {
        if let Some(first) = set_cookie_headers.first() {
          let pair = first.split(';').next().unwrap_or(first).trim().to_string();
          *self.0.lock().unwrap() = Some(pair);
        }
      }
    }
    let jar = Arc::new(SimpleJar(std::sync::Mutex::new(None)));
    let r1 = http
      .get("/set-cookie")
      .cookie_store(Arc::clone(&jar) as Arc<dyn CookieStore>)
      .timeout(5_000)
      .connect_timeout(2_000)
      .headers_timeout(2_000)
      .body_timeout(2_000)
      .auto_decompress(true)
      .max_decompression_ratio(20)
      .pinned_addrs(vec![server.addr()])
      .block_private_ips(true)
      .allow_loopback(true)
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    assert_eq!(r1, "cookie-set");

    let r2 = http.get("/check-cookie").cookie_store(jar as Arc<dyn CookieStore>).send().await.unwrap().text().await.unwrap();
    assert_eq!(r2, "sid=abc");

    // redirect + max_redirects
    let redir_manual = http.get("/redir").redirect(RedirectMode::Manual).send().await.unwrap();
    assert_eq!(redir_manual.status, 302);

    let redir_zero = http.get("/redir").redirect(RedirectMode::Follow).max_redirects(0).send().await.unwrap_err();
    assert_eq!(redir_zero.code(), Some(HttpErrorCode::RedirectError));

    // max_body_bytes
    let body_limit_err = http.get("/big").max_body_bytes(32).send().await.unwrap().bytes().await.unwrap_err();
    assert_eq!(body_limit_err.code(), Some(HttpErrorCode::DecodeError));

    // retry
    let retry_text = http
      .get("/flaky")
      .retry(RetryConfig { max_retries: Some(2), delay: Some(5), backoff_factor: Some(1.0), max_delay: Some(20), jitter: Some(false), status_codes: None, methods: None })
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    assert_eq!(retry_text, "ok:2");

    // signal (pre-aborted)
    let ctrl = AbortController::new();
    ctrl.abort_with_reason("builder-abort");
    let abort_err = http.get("/final").signal(ctrl.signal()).timeout(Duration::from_secs(2).as_millis() as u64).send().await.unwrap_err();
    assert_eq!(abort_err.code(), Some(HttpErrorCode::Aborted));
  }

  #[tokio::test]
  async fn try_clone_replayable_executes_independently_and_rejects_streams() {
    let _tls_guard = tls_cache_read_guard().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_http_server(move |req| {
      let hits = Arc::clone(&hits_srv);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        let reply = EchoResponse {
          auth: req.header("authorization").map(str::to_owned),
          omitted_present: req.headers.contains_key("x-clone-only"),
          multi: req.headers_all("x-shared").to_vec(),
          content_type: req.header("content-type").map(str::to_owned),
          method: req.method,
          path: req.path,
          body: String::from_utf8_lossy(&req.body).into_owned(),
        };
        (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&reply).unwrap())
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // Direct RequestConfig::try_clone: replayable succeeds, streaming returns None
    let replayable_cfg = RequestConfig::new().method("POST").header("X-Test", "1").param("k", "v").body("hello");
    let cloned_cfg = replayable_cfg.try_clone().expect("replayable RequestConfig should clone");
    assert_eq!(cloned_cfg.method.as_deref(), Some("POST"));
    assert_eq!(cloned_cfg.params, vec![("k".into(), "v".into())]);
    assert!(cloned_cfg.body.is_replayable());

    let streaming_cfg = RequestConfig::new().body(RequestBody::stream(futures_util::stream::iter(vec![Ok(Bytes::from_static(b"chunk"))]), Some("application/octet-stream".into())));
    assert!(streaming_cfg.try_clone().is_none());

    // Replayable RequestBuilder::try_clone executes both original and mutated clone independently
    let payload = ItemPayload { name: "cloned-item".into(), count: 9 };
    let original = http.post("/items").bearer_auth("tok_clone").header("X-Shared", "base").param("a", "1").json(&payload);
    let cloned = original.try_clone().expect("replayable RequestBuilder should clone").header("X-Clone-Only", "yes").param("b", "2");

    let orig_resp: EchoResponse = original.send().await.unwrap().json().await.unwrap();
    let clone_resp: EchoResponse = cloned.send().await.unwrap().json().await.unwrap();

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(orig_resp.method, "POST");
    assert_eq!(orig_resp.path, "/items?a=1");
    assert_eq!(orig_resp.auth.as_deref(), Some("Bearer tok_clone"));
    assert!(!orig_resp.omitted_present);
    assert_eq!(orig_resp.multi, vec!["base".to_string()]);
    assert_eq!(serde_json::from_str::<ItemPayload>(&orig_resp.body).unwrap(), payload);

    assert_eq!(clone_resp.method, "POST");
    assert_eq!(clone_resp.path, "/items?a=1&b=2");
    assert_eq!(clone_resp.auth.as_deref(), Some("Bearer tok_clone"));
    assert!(clone_resp.omitted_present);
    assert_eq!(clone_resp.multi, vec!["base".to_string()]);
    assert_eq!(serde_json::from_str::<ItemPayload>(&clone_resp.body).unwrap(), payload);

    // Streaming RequestBuilder::try_clone returns None (direct stream and stream + build_err)
    let stream_builder = http.post("/stream").body(RequestBody::stream(futures_util::stream::iter(vec![Ok(Bytes::from_static(b"part1"))]), Some("application/octet-stream".into())));
    assert!(stream_builder.try_clone().is_none());

    let stream_with_err = http.post("/stream").body(RequestBody::stream(futures_util::stream::iter(vec![Ok(Bytes::from_static(b"part1"))]), None)).bearer_auth("bad\r\ntoken");
    assert!(stream_with_err.try_clone().is_none());
  }

  #[tokio::test]
  async fn try_clone_preserves_deferred_build_err_for_replayable_builder() {
    let _tls_guard = tls_cache_read_guard().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_http_server(move |_| {
      let hits = Arc::clone(&hits_srv);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        (200, vec![], b"ok".to_vec())
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    let original = http.post("/never").body("replayable").bearer_auth("invalid\r\ntoken");
    let cloned = original.try_clone().expect("replayable builder with deferred build_err should still clone");

    let err_orig = original.send().await.unwrap_err();
    let err_clone = cloned.send().await.unwrap_err();

    assert!(err_orig.is_config());
    assert!(err_clone.is_config());
    assert_eq!(err_orig.message(), err_clone.message());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
  }

  #[tokio::test]
  async fn live_http_error_predicates_match_server_failures() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      match req.path.as_str() {
        "/status" => (404, vec![("Content-Type".into(), "text/plain".into())], b"missing".to_vec()),
        "/redir" => (302, vec![("Location".into(), "/status".into())], Vec::new()),
        "/bad-json" => (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec()),
        "/slow" => std::future::pending().await,
        _ => (200, vec![], b"ok".to_vec()),
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

    // StatusError
    let status_err = http.get("/status").send().await.unwrap().error_for_status().unwrap_err();
    assert!(status_err.is_status());
    assert!(!status_err.is_retryable());
    assert_eq!(status_err.status(), Some(404));

    // RedirectError
    let redir_err = http.get("/redir").redirect(RedirectMode::Follow).max_redirects(0).send().await.unwrap_err();
    assert!(redir_err.is_redirect());
    assert!(!redir_err.is_retryable());

    // DecodeError
    let decode_err = http.get("/bad-json").send().await.unwrap().json::<ItemPayload>().await.unwrap_err();
    assert!(decode_err.is_decode());
    assert!(!decode_err.is_retryable());

    // ConfigError
    let config_err = http.get("/status").bearer_auth("bad\r\ntoken").send().await.unwrap_err();
    assert!(config_err.is_config());
    assert!(!config_err.is_retryable());

    // Aborted
    let ctrl = AbortController::new();
    ctrl.abort_with_reason("live-abort");
    let abort_err = http.get("/status").signal(ctrl.signal()).send().await.unwrap_err();
    assert!(abort_err.is_aborted());
    assert!(!abort_err.is_retryable());

    // Timeout (retryable)
    let timeout_err = http.get("/slow").timeout(50).send().await.unwrap_err();
    assert!(timeout_err.is_timeout());
    assert!(timeout_err.is_retryable());

    // NetworkError (retryable): closed ephemeral port refuses connections
    let closed_port = closed_ephemeral_port().await;
    let net_err = http.get(format!("http://127.0.0.1:{closed_port}/unreachable")).send().await.unwrap_err();
    assert!(net_err.is_network());
    assert!(net_err.is_retryable());
  }
}

mod cookie_jar {
  use std::sync::{Arc, Barrier};
  use std::time::{Duration, SystemTime};

  use cordis_core::Context;
  use cordis_http::{CookieJar, CookieStore, Http, HttpConfig, RedirectMode};
  use url::Url;

  use crate::common::{spawn_http_server, tls_cache_read_guard};

  #[tokio::test]
  async fn cookie_jar_persists_overwrites_and_evicts_across_real_http_redirects() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_http_server(|req| async move {
      let cookie = req.header("cookie").unwrap_or_default().to_owned();
      match req.path.as_str() {
        "/login" => (
          302,
          vec![
            ("Location".into(), "/app/dashboard".into()),
            ("Set-Cookie".into(), "session=abc123; Path=/; HttpOnly; SameSite=Lax".into()),
            ("Set-Cookie".into(), "scope=root; Path=/".into()),
            ("Set-Cookie".into(), "scope=app; Path=/app".into()),
            ("Set-Cookie".into(), "sec=onlyhttps; Path=/; Secure".into()),
            ("Set-Cookie".into(), "evil=blocked; Domain=example.com; Path=/".into()),
          ],
          Vec::new(),
        ),
        "/app/dashboard" => (
          200,
          vec![("Content-Type".into(), "application/json".into()), ("Set-Cookie".into(), "session=rotated; Path=/".into())],
          serde_json::to_vec(&serde_json::json!({ "cookie": cookie })).unwrap(),
        ),
        "/logout" => {
          (200, vec![("Set-Cookie".into(), "session=gone; Path=/; Max-Age=0".into()), ("Set-Cookie".into(), "scope=gone; Path=/app; Expires=Thu, 01 Jan 1970 00:00:00 GMT".into())], Vec::new())
        }
        "/app/check" | "/other" => (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&serde_json::json!({ "cookie": cookie })).unwrap()),
        _ => (404, Vec::new(), Vec::new()),
      }
    })
    .await;

    let jar = CookieJar::new();
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(srv.url()), cookie_store: Some(Arc::new(jar.clone())), ..Default::default() }).unwrap();

    // 1. /login sets cookies and redirects to /app/dashboard:
    //    - longest-path cookie (`scope=app` for /app) comes before `/`-scoped cookies
    //    - `Secure` cookie is NOT sent over plain HTTP
    //    - cross-domain/IP override (`Domain=example.com`) is rejected
    let dash: serde_json::Value = http.get("/login").redirect(RedirectMode::Follow).send().await.unwrap().json().await.unwrap();
    assert_eq!(dash["cookie"].as_str().unwrap(), "scope=app; session=abc123; scope=root");

    // 2. /app/dashboard overwrote `session=rotated` (preserving key `(name, domain, path)`)
    let check1: serde_json::Value = http.get("/app/check").send().await.unwrap().json().await.unwrap();
    assert_eq!(check1["cookie"].as_str().unwrap(), "scope=app; session=rotated; scope=root");

    // 3. Path scoping: /other must NOT receive `/app`-scoped cookie
    let other: serde_json::Value = http.get("/other").send().await.unwrap().json().await.unwrap();
    assert_eq!(other["cookie"].as_str().unwrap(), "session=rotated; scope=root");

    // 4. Max-Age=0 and past Expires evict matching cookies
    assert_eq!(http.get("/logout").send().await.unwrap().status, 200);
    let check2: serde_json::Value = http.get("/app/check").send().await.unwrap().json().await.unwrap();
    assert_eq!(check2["cookie"].as_str().unwrap(), "scope=root");

    // 5. clear() removes all remaining cookies
    jar.clear();
    assert!(jar.is_empty());
    let check3: serde_json::Value = http.get("/app/check").send().await.unwrap().json().await.unwrap();
    assert_eq!(check3["cookie"].as_str().unwrap(), "");
  }

  #[test]
  fn cookie_jar_domain_path_secure_expiry_and_precedence_rules() {
    let jar = CookieJar::new();
    let api_https = Url::parse("https://api.example.com/v1/items").unwrap();
    let api_http = Url::parse("http://api.example.com/v1/items").unwrap();
    let sub_https = Url::parse("https://sub.api.example.com/v1/items").unwrap();
    let root_https = Url::parse("https://example.com/v1/items").unwrap();
    let other_https = Url::parse("https://notexample.com/v1/items").unwrap();

    // Host-only cookie (no Domain attr) + domain-suffix cookie (leading dot normalized)
    jar.add_cookie_str("hostonly=1; Path=/v1", &api_https);
    jar.add_cookie_str("shared=2; Domain=.example.com; Path=/; Secure", &api_https);
    // Default path from /v1/items is /v1
    jar.add_cookie_str("defpath=3", &api_https);
    // Cross-domain override rejected
    jar.add_cookie_str("bad=4; Domain=other.com", &api_https);
    // IP override rejected
    let ip_url = Url::parse("http://127.0.0.1:8080/").unwrap();
    jar.add_cookie_str("ipbad=5; Domain=0.0.1", &ip_url);
    jar.add_cookie_str("ipbad2=6; Domain=127.0.0.1", &ip_url);
    assert_eq!(jar.cookie_header_for_url(&ip_url), None);

    // Exact host over HTTPS gets hostonly, defpath (/v1) before shared (/)
    assert_eq!(jar.cookie_header_for_url(&api_https).as_deref(), Some("hostonly=1; defpath=3; shared=2"));
    // Same host over HTTP omits Secure cookie
    assert_eq!(jar.cookie_header_for_url(&api_http).as_deref(), Some("hostonly=1; defpath=3"));
    // Subdomain gets domain-suffix cookie, NOT host-only cookies
    assert_eq!(jar.cookie_header_for_url(&sub_https).as_deref(), Some("shared=2"));
    // Parent domain matches normalized `example.com`
    assert_eq!(jar.cookie_header_for_url(&root_https).as_deref(), Some("shared=2"));
    // Suffix-collision domain `notexample.com` must NOT match `example.com`
    assert_eq!(jar.cookie_header_for_url(&other_https), None);

    // Path boundary: `/v10` must NOT match `/v1`
    let v10 = Url::parse("https://api.example.com/v10").unwrap();
    assert_eq!(jar.cookie_header_for_url(&v10).as_deref(), Some("shared=2"));

    // Max-Age takes precedence over Expires (past Expires + positive Max-Age stays alive)
    jar.add_cookie_str("prec=alive; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600; Path=/", &root_https);
    assert_eq!(jar.cookie_header_for_url(&root_https).as_deref(), Some("shared=2; prec=alive"));

    // Max-Age <= 0 takes precedence over future Expires and removes existing cookie
    jar.add_cookie_str("prec=dead; Expires=Wed, 09 Jun 2099 10:18:14 GMT; Max-Age=-1; Path=/", &root_https);
    assert_eq!(jar.cookie_header_for_url(&root_https).as_deref(), Some("shared=2"));
  }

  #[test]
  fn cookie_jar_rejects_single_label_tld_domain_and_plaintext_secure_bypass() {
    let jar = CookieJar::new();
    let api_https = Url::parse("https://api.example.com/v1").unwrap();
    let api_http = Url::parse("http://api.example.com/v1").unwrap();
    let other_com = Url::parse("https://other.com/v1").unwrap();

    // 1. Single-label / TLD Domain= attributes must be rejected.
    jar.add_cookie_str("tld1=bad; Domain=com; Path=/", &api_https);
    jar.add_cookie_str("tld2=bad; Domain=.com; Path=/", &api_https);
    jar.add_cookie_str("tld3=bad; Domain=.com.; Path=/", &api_https);
    assert!(jar.is_empty(), "single-label TLD cookies must not be stored");
    assert_eq!(jar.cookie_header_for_url(&other_com), None);

    // 2. Plaintext http:// must NOT be allowed to set a Secure cookie.
    jar.add_cookie_str("plain_sec=bad; Path=/; Secure", &api_http);
    assert!(jar.is_empty(), "http:// must not store a Secure cookie");

    // 3. https:// can set Secure cookies (with HttpOnly / SameSite still parsed and ignored cleanly).
    jar.add_cookie_str("sid=secret1; Path=/; Secure; HttpOnly; SameSite=Strict", &api_https);
    jar.add_cookie_str("dom=secret2; Domain=.example.com; Path=/; Secure; SameSite=Lax", &api_https);
    assert_eq!(jar.cookie_header_for_url(&api_https).as_deref(), Some("sid=secret1; dom=secret2"));

    // 4. Plaintext http:// must NOT overwrite or delete existing Secure cookies.
    jar.add_cookie_str("sid=hijacked; Path=/", &api_http);
    jar.add_cookie_str("sid=hijacked; Path=/; Secure", &api_http);
    jar.add_cookie_str("sid=gone; Path=/; Max-Age=0", &api_http);
    jar.add_cookie_str("sid=gone; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", &api_http);
    jar.add_cookie_str("dom=hijacked; Domain=.example.com; Path=/", &api_http);
    jar.add_cookie_str("dom=gone; Domain=.example.com; Path=/; Max-Age=0", &api_http);
    assert_eq!(jar.cookie_header_for_url(&api_https).as_deref(), Some("sid=secret1; dom=secret2"));

    // 5. https:// CAN overwrite and delete Secure cookies.
    jar.add_cookie_str("sid=rotated; Path=/; Secure", &api_https);
    jar.add_cookie_str("dom=gone; Domain=.example.com; Path=/; Max-Age=0", &api_https);
    assert_eq!(jar.cookie_header_for_url(&api_https).as_deref(), Some("sid=rotated"));
  }

  #[test]
  fn cookie_jar_domain_indexed_lookup_ip_hosts_and_lazy_expiry_pruning() {
    let jar = CookieJar::new();
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    // Populate 100 unrelated domain buckets to exercise indexed isolation.
    for i in 0..100 {
      let u = Url::parse(&format!("https://d{i}.unrelated.example/")).unwrap();
      jar.store_response_cookies_at(&u, &[format!("k{i}=v{i}; Path=/")], t0);
    }
    assert_eq!(jar.raw_stored_count(), 100);

    // Target hierarchy: example.test -> api.example.test -> v2.api.example.test
    let api_https = Url::parse("https://api.example.test/v1/items").unwrap();
    let api_http = Url::parse("http://api.example.test/v1/items").unwrap();
    let sub_https = Url::parse("https://v2.api.example.test/v1/items").unwrap();
    let sibling_https = Url::parse("https://other.example.test/v1/items").unwrap();

    jar.store_response_cookies_at(
      &api_https,
      &[
        "root_dom=r1; Domain=.example.test; Path=/".to_owned(),
        "api_dom=a1; Domain=api.example.test; Path=/v1; Secure".to_owned(),
        "host_deep=h1; Path=/v1/items".to_owned(),
        "short_lived=s1; Path=/; Max-Age=60".to_owned(),
        "long_lived=l1; Path=/; Max-Age=3600".to_owned(),
      ],
      t0,
    );
    assert_eq!(jar.raw_stored_count(), 105);

    // Path ordering: /v1/items -> /v1 -> / (creation order tie-break: root_dom, short_lived, long_lived)
    assert_eq!(jar.cookie_header_for_url_at(&api_https, t0 + Duration::from_secs(30)).as_deref(), Some("host_deep=h1; api_dom=a1; root_dom=r1; short_lived=s1; long_lived=l1"));
    // HTTP omits Secure cookie (api_dom)
    assert_eq!(jar.cookie_header_for_url_at(&api_http, t0 + Duration::from_secs(30)).as_deref(), Some("host_deep=h1; root_dom=r1; short_lived=s1; long_lived=l1"));
    // Subdomain receives domain-scoped cookies only, never host-only cookies
    assert_eq!(jar.cookie_header_for_url_at(&sub_https, t0 + Duration::from_secs(30)).as_deref(), Some("api_dom=a1; root_dom=r1"));
    // Sibling domain receives only .example.test cookie
    assert_eq!(jar.cookie_header_for_url_at(&sibling_https, t0 + Duration::from_secs(30)).as_deref(), Some("root_dom=r1"));

    // Overwriting existing cookie preserves created_seq order and does not increase stored count.
    jar.store_response_cookies_at(&api_https, &["root_dom=r2; Domain=.example.test; Path=/".to_owned()], t0 + Duration::from_secs(30));
    assert_eq!(jar.raw_stored_count(), 105);
    assert_eq!(jar.cookie_header_for_url_at(&api_https, t0 + Duration::from_secs(30)).as_deref(), Some("host_deep=h1; api_dom=a1; root_dom=r2; short_lived=s1; long_lived=l1"));

    // Expired skipping + lazy pruning at t0 + 61s (short_lived expired, long_lived alive).
    assert_eq!(jar.cookie_header_for_url_at(&api_https, t0 + Duration::from_secs(61)).as_deref(), Some("host_deep=h1; api_dom=a1; root_dom=r2; long_lived=l1"));
    assert_eq!(jar.raw_stored_count(), 104, "expired short_lived cookie must be lazily pruned on read");

    // IPv4 and IPv6 hosts: host-only cookies match exact IP bucket only; Domain= attributes rejected.
    let v4 = Url::parse("http://127.0.0.1:8080/a/b").unwrap();
    let v6 = Url::parse("http://[::1]:8080/a/b").unwrap();
    jar.store_response_cookies_at(&v4, &["v4c=1; Path=/a".to_owned(), "v4bad=x; Domain=127.0.0.1".to_owned()], t0);
    jar.store_response_cookies_at(&v6, &["v6c=2; Path=/a".to_owned(), "v6bad=y; Domain=::1".to_owned()], t0);
    assert_eq!(jar.cookie_header_for_url_at(&v4, t0).as_deref(), Some("v4c=1"));
    assert_eq!(jar.cookie_header_for_url_at(&v6, t0).as_deref(), Some("v6c=2"));
    assert_eq!(jar.raw_stored_count(), 106);

    // Expiring all cookies in a bucket removes the bucket cleanly.
    let v4_exp = Url::parse("http://127.0.0.1:8080/a/b").unwrap();
    jar.store_response_cookies_at(&v4_exp, &["v4c=gone; Path=/a; Max-Age=0".to_owned()], t0 + Duration::from_secs(61));
    assert_eq!(jar.cookie_header_for_url_at(&v4_exp, t0 + Duration::from_secs(61)), None);
    assert_eq!(jar.raw_stored_count(), 105);
  }

  #[test]
  fn cookie_jar_concurrent_read_path_returns_consistent_headers() {
    let jar = Arc::new(CookieJar::new());
    for i in 0..64 {
      let u = Url::parse(&format!("https://svc-{i}.corp.example/api/v1")).unwrap();
      jar.add_cookie_str(&format!("host_{i}=h{i}; Path=/api"), &u);
    }
    let shared_url = Url::parse("https://svc-0.corp.example/api/v1").unwrap();
    jar.add_cookie_str("corp=shared; Domain=.corp.example; Path=/; Secure", &shared_url);

    const THREADS: usize = 8;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut joins = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
      let jar = Arc::clone(&jar);
      let barrier = Arc::clone(&barrier);
      joins.push(std::thread::spawn(move || {
        barrier.wait();
        for round in 0..200 {
          let idx = (t + round) % 64;
          let url = Url::parse(&format!("https://svc-{idx}.corp.example/api/v1/items")).unwrap();
          let got = jar.cookie_header_for_url(&url);
          assert_eq!(got.as_deref(), Some(format!("host_{idx}=h{idx}; corp=shared").as_str()));
        }
      }));
    }
    for j in joins {
      j.join().unwrap();
    }
  }

  #[test]
  fn cookie_jar_rejects_public_suffix_and_malformed_domains_while_preserving_valid_hosts() {
    let jar = CookieJar::new();

    // Single-label and malformed Domain attributes must be rejected.
    let evil_com = Url::parse("https://evil.com/").unwrap();
    let victim_com = Url::parse("https://victim.com/").unwrap();
    let example_url = Url::parse("https://sub.example/").unwrap();
    let localhost_url = Url::parse("http://localhost:3000/app").unwrap();

    for raw in [
      "tld1=1; Domain=com; Path=/", "tld2=1; Domain=.com; Path=/", "tld3=1; Domain=.; Path=/", "tld4=1; Domain=..; Path=/", "empty_lbl=1; Domain=a..evil.com; Path=/",
      "ws=1; Domain=evil .com; Path=/", "ctl=1; Domain=evil.com\r\n; Path=/", "nul=1; Domain=evil\0.com; Path=/",
    ] {
      jar.add_cookie_str(raw, &evil_com);
    }
    jar.add_cookie_str("single=1; Domain=.example; Path=/", &example_url);
    jar.add_cookie_str("local_dom=1; Domain=localhost; Path=/", &localhost_url);
    assert_eq!(jar.cookie_header_for_url(&victim_com), None);
    assert!(jar.is_empty());

    // Common multi-label public suffixes must be rejected when set via Domain=.
    for suffix in
      ["co.uk", "com.au", "org.uk", "gov.uk", "ac.uk", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "co.nz", "github.io", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "appspot.com"]
    {
      let attacker = Url::parse(&format!("https://evil.{suffix}/")).unwrap();
      let victim = Url::parse(&format!("https://victim.{suffix}/")).unwrap();
      jar.add_cookie_str(&format!("ps1=1; Domain={suffix}; Path=/"), &attacker);
      jar.add_cookie_str(&format!("ps2=1; Domain=.{suffix}.; Path=/"), &attacker);
      assert_eq!(jar.cookie_header_for_url(&victim), None, "public suffix {suffix} must be rejected");
    }
    assert!(jar.is_empty());

    // Host-only cookies on localhost and valid registrable domains under public suffixes still work.
    jar.add_cookie_str("local_sid=ok; Path=/", &localhost_url);
    assert_eq!(jar.cookie_header_for_url(&localhost_url).as_deref(), Some("local_sid=ok"));

    let uk_app = Url::parse("https://api.shop.co.uk/").unwrap();
    let uk_sub = Url::parse("https://www.shop.co.uk/").unwrap();
    jar.add_cookie_str("uk_sid=ok; Domain=.shop.co.uk; Path=/", &uk_app);
    assert_eq!(jar.cookie_header_for_url(&uk_sub).as_deref(), Some("uk_sid=ok"));

    let gh_site = Url::parse("https://sub.myorg.github.io/").unwrap();
    let gh_root = Url::parse("https://myorg.github.io/").unwrap();
    jar.add_cookie_str("gh_sid=ok; Domain=myorg.github.io; Path=/", &gh_site);
    assert_eq!(jar.cookie_header_for_url(&gh_root).as_deref(), Some("gh_sid=ok"));
  }

  #[test]
  fn cookie_jar_rejects_control_bytes_and_invalid_tokens_but_accepts_quoted_and_jwt_values() {
    let jar = CookieJar::new();
    let url = Url::parse("https://attacker.test/").unwrap();

    for bad in [
      "probe_ctl=ok\r\nX-Injected: 1; Path=/", "ctl_lf=ok\n; Path=/", "ctl_cr=ok\r; Path=/", "ctl_nul=ok\0val; Path=/", "ctl_del=ok\x7fval; Path=/", "ctl_tab=ok\tval; Path=/",
      "ctl_path=ok; Path=/app\r\n", "ctl_path_nul=ok; Path=/app\0", "bad name=1; Path=/", "bad\tname=1; Path=/", "bad\r\nname=1; Path=/", "\r\nleading=1; Path=/", "bad,name=1; Path=/",
      "bad(name)=1; Path=/", "bad/name=1; Path=/", "bad\"name=1; Path=/", "=noname; Path=/",
    ] {
      jar.add_cookie_str(bad, &url);
    }
    assert_eq!(jar.cookie_header_for_url(&url), None);
    assert!(jar.is_empty());

    // Quoted values, base64, and JWT tokens must remain accepted.
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    jar.add_cookie_str("quoted=\"abc\"; Path=/", &url);
    jar.add_cookie_str("b64=aGVsbG8+d29ybGQ/==; Path=/", &url);
    jar.add_cookie_str(&format!("jwt={jwt}; Path=/"), &url);
    assert_eq!(jar.cookie_header_for_url(&url).as_deref(), Some(format!("quoted=\"abc\"; b64=aGVsbG8+d29ybGQ/==; jwt={jwt}").as_str()));
  }

  #[test]
  fn cookie_jar_enforces_per_cookie_size_cap() {
    let jar = CookieJar::new();
    let url = Url::parse("https://flood.test/").unwrap();

    // 64 KiB cookie rejected.
    let big = format!("big={}; Path=/", "A".repeat(65_536));
    jar.store_response_cookies(&url, &[big]);
    assert_eq!(jar.len(), 0);

    // 4,097 bytes (name + value) rejected.
    let over = format!("k={}; Path=/", "B".repeat(4_096));
    jar.store_response_cookies(&url, &[over]);
    assert_eq!(jar.len(), 0);

    // Exactly 4,096 bytes (name + value) accepted.
    let exact_val = "C".repeat(4_095);
    let exact = format!("k={exact_val}; Path=/");
    jar.store_response_cookies(&url, &[exact]);
    assert_eq!(jar.len(), 1);
    assert_eq!(jar.cookie_header_for_url(&url).as_deref(), Some(format!("k={exact_val}").as_str()));
  }

  #[test]
  fn cookie_jar_enforces_per_domain_cap_with_expired_first_and_oldest_eviction() {
    let jar = CookieJar::new();
    let url = Url::parse("https://cap.example.test/").unwrap();
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    // Fill domain to exact cap (50).
    for i in 0..50 {
      jar.store_response_cookies_at(&url, &[format!("c{i}=v{i}; Path=/")], t0);
    }
    assert_eq!(jar.raw_stored_count(), 50);

    // In-place update at cap must NOT evict any cookie.
    jar.store_response_cookies_at(&url, &["c0=updated; Path=/".to_owned()], t0);
    assert_eq!(jar.raw_stored_count(), 50);
    let hdr = jar.cookie_header_for_url_at(&url, t0).unwrap();
    assert!(hdr.starts_with("c0=updated; c1=v1;"));

    // Inserting 51st live cookie deterministically evicts oldest (c0).
    jar.store_response_cookies_at(&url, &["c50=v50; Path=/".to_owned()], t0);
    assert_eq!(jar.raw_stored_count(), 50);
    let hdr = jar.cookie_header_for_url_at(&url, t0).unwrap();
    assert!(!hdr.contains("c0="));
    assert!(hdr.starts_with("c1=v1;"));
    assert!(hdr.ends_with("; c50=v50"));

    // Expired entries are pruned before evicting live entries when cap is reached.
    jar.clear();
    for i in 0..10 {
      jar.store_response_cookies_at(&url, &[format!("exp{i}=1; Path=/; Max-Age=10")], t0);
    }
    for i in 0..40 {
      jar.store_response_cookies_at(&url, &[format!("live{i}=1; Path=/; Max-Age=3600")], t0);
    }
    assert_eq!(jar.raw_stored_count(), 50);

    let t1 = t0 + Duration::from_secs(20);
    jar.store_response_cookies_at(&url, &["fresh=1; Path=/; Max-Age=3600".to_owned()], t1);
    assert_eq!(jar.raw_stored_count(), 41, "10 expired cookies should be pruned, keeping all 40 live + 1 fresh");
    let hdr = jar.cookie_header_for_url_at(&url, t1).unwrap();
    assert!(hdr.contains("live0=1"));
    assert!(hdr.contains("live39=1"));
    assert!(hdr.contains("fresh=1"));
    assert!(!hdr.contains("exp0="));
  }

  #[test]
  fn cookie_jar_enforces_global_cap_with_expired_first_and_oldest_eviction() {
    let jar = CookieJar::new();
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    // Fill jar to global cap (3,000) across 100 domains x 30 cookies each.
    for d in 0..100 {
      let url = Url::parse(&format!("https://d{d}.flood.test/")).unwrap();
      let batch: Vec<String> = (0..30).map(|i| format!("k{i}=v{i}; Path=/")).collect();
      jar.store_response_cookies_at(&url, &batch, t0);
    }
    assert_eq!(jar.raw_stored_count(), 3_000);

    // Inserting 5 more cookies on a new domain evicts the 5 oldest cookies (d0 k0..k4).
    let extra = Url::parse("https://overflow.flood.test/").unwrap();
    let batch: Vec<String> = (0..5).map(|i| format!("n{i}=1; Path=/")).collect();
    jar.store_response_cookies_at(&extra, &batch, t0);
    assert_eq!(jar.raw_stored_count(), 3_000);

    let d0 = Url::parse("https://d0.flood.test/").unwrap();
    let d0_hdr = jar.cookie_header_for_url_at(&d0, t0).unwrap();
    for i in 0..5 {
      assert!(!d0_hdr.contains(&format!("k{i}=")), "oldest cookie k{i} should have been evicted");
    }
    assert!(d0_hdr.starts_with("k5=v5;"));
    assert_eq!(jar.cookie_header_for_url_at(&extra, t0).as_deref(), Some("n0=1; n1=1; n2=1; n3=1; n4=1"));

    // Expired cookies are pruned globally before evicting live cookies at global cap.
    jar.clear();
    for d in 0..4 {
      let url = Url::parse(&format!("https://exp{d}.flood.test/")).unwrap();
      let batch: Vec<String> = (0..25).map(|i| format!("e{i}=1; Path=/; Max-Age=10")).collect();
      jar.store_response_cookies_at(&url, &batch, t0);
    }
    for d in 0..100 {
      let url = Url::parse(&format!("https://live{d}.flood.test/")).unwrap();
      let batch: Vec<String> = (0..29).map(|i| format!("l{i}=1; Path=/; Max-Age=3600")).collect();
      jar.store_response_cookies_at(&url, &batch, t0);
    }
    assert_eq!(jar.raw_stored_count(), 3_000);

    let t1 = t0 + Duration::from_secs(20);
    let fresh = Url::parse("https://fresh.flood.test/").unwrap();
    jar.store_response_cookies_at(&fresh, &["ok=1; Path=/; Max-Age=3600".to_owned()], t1);
    assert_eq!(jar.raw_stored_count(), 2_901);
    let live0 = Url::parse("https://live0.flood.test/").unwrap();
    assert!(jar.cookie_header_for_url_at(&live0, t1).unwrap().starts_with("l0=1;"));
    assert_eq!(jar.cookie_header_for_url_at(&fresh, t1).as_deref(), Some("ok=1"));
  }
}

mod delta_config_compile {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::Context;
  use cordis_http::{ClientIdentity, HeaderPatch, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NoProxy, ProxyConfig, RequestConfig, RetryConfig, validate_http_config};

  use crate::common::{spawn_http_server, tls_cache_read_guard};

  #[cfg(feature = "tls")]
  mod tls_delta_tests {
    use std::sync::Arc;

    use cordis_core::{Context, EventOptions};
    use cordis_fs::Fs;
    use cordis_http::{
      HeaderPatch, Http, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RequestConfig, cached_http_rustls_client_config, validated_tls_cache_builds,
      validated_tls_cache_hits,
    };

    use crate::common::tls_cache_write_guard;
    use crate::tls_and_h2::propagation_server::{ServerKexMode, mtls_config_a, mtls_config_b, spawn_tls_server};

    #[tokio::test]
    async fn overridden_requests_inheriting_custom_tls_trigger_zero_tls_cache_hits() {
      let _tls_guard = tls_cache_write_guard().await;
      let (server, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
      let url = format!("https://localhost:{}/delta-tls", server.port());

      let unique_tls = mtls_config_a().with_session_cache_capacity(811);
      let ctx = Context::new();
      let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
      let base_cfg = HttpConfig { headers: HeaderPatch::new().set("x-base", "base-val"), tls: Some(unique_tls.clone()), ..HttpConfig::default() };
      let http = Http::register_with(&ctx, base_cfg, Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

      // Baseline request with no overrides: 0 new TLS cache hits/builds after client registration.
      let hits_before = validated_tls_cache_hits();
      let builds_before = validated_tls_cache_builds();

      let resp_base = http.request(&url, RequestConfig::new()).await.expect("baseline custom-TLS request must succeed");
      assert_eq!(resp_base.status, 200);
      assert!(resp_base.text().await.unwrap().contains("client=client-a"));
      assert_eq!(validated_tls_cache_hits(), hits_before, "baseline request must not lock validated_tls_cache");
      assert_eq!(validated_tls_cache_builds(), builds_before, "baseline request must not rebuild TLS config");

      // Per-request header override inheriting custom TLS: 0 new TLS cache hits/builds.
      let resp_hdr = http.request(&url, RequestConfig::new().header("x-request-id", "req-1")).await.expect("header-overridden custom-TLS request must succeed");
      assert_eq!(resp_hdr.status, 200);
      assert!(resp_hdr.text().await.unwrap().contains("client=client-a"));
      assert_eq!(validated_tls_cache_hits(), hits_before, "header override must not lock validated_tls_cache");
      assert_eq!(validated_tls_cache_builds(), builds_before, "header override must not rebuild TLS config");

      // Per-request timeout override inheriting custom TLS: 0 new TLS cache hits/builds.
      let resp_timeout = http.request(&url, RequestConfig::new().timeout(5_000)).await.expect("timeout-overridden custom-TLS request must succeed");
      assert_eq!(resp_timeout.status, 200);
      assert!(resp_timeout.text().await.unwrap().contains("client=client-a"));
      assert_eq!(validated_tls_cache_hits(), hits_before, "timeout override must not lock validated_tls_cache");
      assert_eq!(validated_tls_cache_builds(), builds_before, "timeout override must not rebuild TLS config");

      // Per-request TLS override with identical digest: 0 new TLS cache hits/builds.
      let same_tls_req = RequestConfig { config: HttpConfig::default().with_tls(unique_tls), ..RequestConfig::new() };
      let resp_same_tls = http.request(&url, same_tls_req).await.expect("same-digest TLS override must succeed");
      assert_eq!(resp_same_tls.status, 200);
      assert!(resp_same_tls.text().await.unwrap().contains("client=client-a"));
      assert_eq!(validated_tls_cache_hits(), hits_before, "same-digest TLS override must reuse pre-resolved handle");
      assert_eq!(validated_tls_cache_builds(), builds_before, "same-digest TLS override must not rebuild TLS config");

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn http_fetch_interceptor_replacing_init_tls_falls_back_to_cache_instead_of_stale_handle() {
      let _tls_guard = tls_cache_write_guard().await;
      let (server, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
      let url = format!("https://localhost:{}/intercept-tls", server.port());

      let tls_a = mtls_config_a().with_session_cache_capacity(812);
      let tls_b = mtls_config_b().with_session_cache_capacity(813);
      // Warm tls_b in the global cache so we can observe an exact cache hit on fallback.
      let _ = cached_http_rustls_client_config(&tls_b).unwrap();

      let ctx = Context::new();
      let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
      let http = Http::register_with(&ctx, HttpConfig::default().with_tls(tls_a), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

      // Without interceptor, server sees client-a.
      let before = http.request(&url, RequestConfig::new().header("x-phase", "before")).await.unwrap().text().await.unwrap();
      assert!(before.contains("client=client-a"), "expected client-a before interceptor, got: {before}");

      // Attach HttpFetchEvent interceptor that replaces init.tls with tls_b.
      let tls_b_for_hook = Arc::new(tls_b);
      let hook = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
          move |payload, next| {
            let replacement = Arc::clone(&tls_b_for_hook);
            Box::pin(async move {
              if let Ok(mut guard) = payload.init.lock() {
                guard.tls = Some(replacement);
              }
              next().await
            })
          },
          EventOptions::prepend(),
        )
        .unwrap();

      let hits_before_swap = validated_tls_cache_hits();
      let after = http.request(&url, RequestConfig::new().header("x-phase", "after")).await.unwrap().text().await.unwrap();
      assert!(after.contains("client=client-b"), "interceptor-swapped init.tls must present client-b, got: {after}");
      assert!(validated_tls_cache_hits() > hits_before_swap, "replacing init.tls with a different digest must fall back to cached_http_rustls_client_config");

      // Also verify replacing init.tls with an invalid HttpTlsConfig fails closed instead of using stale tls_a.
      hook.dispose().await.unwrap();
      let bad_tls = Arc::new(HttpTlsConfig::new().with_custom_ca_pem(b"not-valid-pem".to_vec()));
      let _bad_hook = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
          move |payload, next| {
            let bad = Arc::clone(&bad_tls);
            Box::pin(async move {
              if let Ok(mut guard) = payload.init.lock() {
                guard.tls = Some(bad);
              }
              next().await
            })
          },
          EventOptions::prepend(),
        )
        .unwrap();

      let err = http.request(&url, RequestConfig::new()).await.expect_err("invalid interceptor-swapped init.tls must fail closed");
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[tokio::test]
  async fn invalid_per_request_overrides_match_full_validation_errors_exactly() {
    let _tls_guard = tls_cache_read_guard().await;
    let ctx = Context::new();
    let base_cfg = HttpConfig {
      base_url: Some("http://127.0.0.1:9".into()),
      headers: HeaderPatch::new().set("x-base", "ok"),
      retry: Some(RetryConfig { max_retries: Some(1), delay: Some(10), max_delay: Some(100), ..RetryConfig::default() }),
      proxy: Some(ProxyConfig::http("http://127.0.0.1:8080")),
      ..HttpConfig::default()
    };
    let http = Http::register(&ctx, base_cfg.clone()).unwrap();

    let invalid_overrides: Vec<(&str, HttpConfig)> = vec![
      ("invalid base_url scheme", HttpConfig { base_url: Some("ftp://example.com".into()), ..HttpConfig::default() }),
      ("invalid header name", HttpConfig { headers: HeaderPatch::new().set("bad header", "val"), ..HttpConfig::default() }),
      ("invalid header value", HttpConfig { headers: HeaderPatch::new().set("x-ok", "bad\r\nvalue"), ..HttpConfig::default() }),
      ("invalid retry backoff_factor", HttpConfig { retry: Some(RetryConfig { backoff_factor: Some(0.5), ..RetryConfig::default() }), ..HttpConfig::default() }),
      ("invalid retry backoff_factor NaN", HttpConfig { retry: Some(RetryConfig { backoff_factor: Some(f64::NAN), ..RetryConfig::default() }), ..HttpConfig::default() }),
      ("invalid retry max_delay < delay", HttpConfig { retry: Some(RetryConfig { delay: Some(500), max_delay: Some(100), ..RetryConfig::default() }), ..HttpConfig::default() }),
      ("invalid proxy scheme", HttpConfig { proxy: Some(ProxyConfig::http("socks5://127.0.0.1:1080")), ..HttpConfig::default() }),
      ("invalid proxy no_proxy rule", HttpConfig { proxy: Some(ProxyConfig::http("http://127.0.0.1:8080").with_no_proxy(NoProxy::from_rules(["bad host"]))), ..HttpConfig::default() }),
      ("empty tls client identity", HttpConfig { tls: Some(HttpTlsConfig::new().with_client_identity(ClientIdentity::from_pem(Vec::new(), b"key".to_vec()))), ..HttpConfig::default() }),
      ("invalid tls PEM", HttpConfig { tls: Some(HttpTlsConfig::new().with_custom_ca_pem(b"not-a-cert".to_vec())), ..HttpConfig::default() }),
    ];

    for (label, ov) in invalid_overrides {
      let expected = validate_http_config(&base_cfg.merge(&ov)).expect_err(&format!("full validation must reject {label}"));
      let actual = http.request("/test", RequestConfig { config: ov, ..RequestConfig::new() }).await.expect_err(&format!("delta validation must reject {label}"));
      assert_eq!(actual.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for {label}");
      assert_eq!(actual.message(), expected.to_string(), "error message mismatch for {label}");
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn inherited_headers_proxy_retry_and_intercepts_are_preserved_under_overrides() {
    let _tls_guard = tls_cache_read_guard().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let origin = spawn_http_server(move |req| {
      let attempts = Arc::clone(&attempts_srv);
      async move {
        let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if req.path == "/flaky" && n == 1 {
          return (503, vec![], b"retry-me".to_vec());
        }
        let summary = format!(
          "path={}|base={}|override={}|omitted={}|req={}|intercept={}",
          req.path,
          req.header("x-base").unwrap_or(""),
          req.header("x-override").unwrap_or(""),
          req.header("x-omit").unwrap_or(""),
          req.header("x-req").unwrap_or(""),
          req.header("x-intercept").unwrap_or(""),
        );
        (200, vec![("content-type".into(), "text/plain".into())], summary.into_bytes())
      }
    })
    .await;

    // Local HTTP forward proxy that records proxied requests and forwards to origin.
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy = spawn_http_server(move |req| {
      let hits = Arc::clone(&proxy_hits_srv);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        let summary = format!("proxied={}|base={}|req={}", req.path, req.header("x-base").unwrap_or(""), req.header("x-req").unwrap_or(""));
        (200, vec![("content-type".into(), "text/plain".into())], summary.into_bytes())
      }
    })
    .await;

    let ctx = Context::new();
    let base_cfg = HttpConfig {
      base_url: Some(origin.url()),
      headers: HeaderPatch::new().set("x-base", "from-base").set("x-override", "base-val").set("x-omit", "remove-me"),
      retry: Some(RetryConfig { max_retries: Some(2), delay: Some(5), max_delay: Some(20), jitter: Some(false), ..RetryConfig::default() }),
      proxy: Some(ProxyConfig::http(proxy.url()).with_no_proxy(NoProxy::from_rules(["127.0.0.1"]))),
      ..HttpConfig::default()
    };
    let root = Http::register(&ctx, base_cfg).unwrap();

    // 1. Per-request header overrides preserve inherited base headers and retry policy.
    let flaky_body = root
      .request("/flaky", RequestConfig::new().header("x-override", "req-val").omit_header("x-omit").header("x-req", "trace-1").timeout(5_000))
      .await
      .expect("overridden request should inherit retry policy and succeed on retry")
      .text()
      .await
      .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 2, "inherited retry policy must retry 503 once");
    assert_eq!(flaky_body, "path=/flaky|base=from-base|override=req-val|omitted=|req=trace-1|intercept=");

    // 2. Per-request timeout/header override preserves inherited compiled proxy for non-bypassed host.
    let proxied_body = root
      .request("http://example.invalid/via-proxy", RequestConfig::new().header("x-req", "proxy-trace").timeout(5_000))
      .await
      .expect("overridden request should inherit compiled proxy")
      .text()
      .await
      .unwrap();
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "inherited proxy must be used for non-bypassed host");
    assert!(proxied_body.contains("proxied=http://example.invalid/via-proxy"), "unexpected proxy body: {proxied_body}");
    assert!(proxied_body.contains("base=from-base"), "unexpected proxy body: {proxied_body}");
    assert!(proxied_body.contains("req=proxy-trace"), "unexpected proxy body: {proxied_body}");

    // 3. Context intercept + per-request override preserves intercepted headers while applying per-request override.
    let intercepted_ctx = ctx.extend().intercept::<Http>(HttpConfig { headers: HeaderPatch::new().set("x-intercept", "from-ctx"), ..HttpConfig::default() });
    let intercepted_http = root.for_context(&intercepted_ctx);
    let ic_body = intercepted_http.request("/ctx-check", RequestConfig::new().header("x-req", "trace-2")).await.unwrap().text().await.unwrap();
    assert_eq!(ic_body, "path=/ctx-check|base=from-base|override=base-val|omitted=remove-me|req=trace-2|intercept=from-ctx");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn cookie_store_partial_eq_and_late_bound_context_intercepts() {
    let _tls_guard = tls_cache_read_guard().await;
    let jar_a: Arc<dyn cordis_http::CookieStore> = Arc::new(cordis_http::CookieJar::new());
    let jar_b: Arc<dyn cordis_http::CookieStore> = Arc::new(cordis_http::CookieJar::new());

    // 1. HttpConfig::PartialEq must compare cookie_store identity.
    let cfg_none = HttpConfig::default();
    let cfg_a1 = HttpConfig { cookie_store: Some(Arc::clone(&jar_a)), ..HttpConfig::default() };
    let cfg_a2 = HttpConfig { cookie_store: Some(Arc::clone(&jar_a)), ..HttpConfig::default() };
    let cfg_b = HttpConfig { cookie_store: Some(Arc::clone(&jar_b)), ..HttpConfig::default() };
    assert_ne!(cfg_none, cfg_a1);
    assert_eq!(cfg_a1, cfg_a2);
    assert_ne!(cfg_a1, cfg_b);

    let srv = spawn_http_server(|req| async move {
      let cookie = req.header("cookie").unwrap_or_default();
      let late = req.header("x-late").unwrap_or_default();
      if req.path == "/set" {
        (200, vec![("Set-Cookie".into(), "tok=v1; Path=/".into())], b"ok".to_vec())
      } else {
        (200, vec![("Content-Type".into(), "text/plain".into())], format!("cookie={cookie}|late={late}").into_bytes())
      }
    })
    .await;

    // 2. Intercept-only cookie store present at registration time must take effect.
    let ctx_with_jar = Context::new().intercept::<Http>(HttpConfig { cookie_store: Some(Arc::clone(&jar_a)), ..HttpConfig::default() });
    let http_reg = Http::register(&ctx_with_jar, HttpConfig { base_url: Some(srv.url()), ..HttpConfig::default() }).unwrap();
    assert_eq!(http_reg.get("/set").send().await.unwrap().status, 200);
    let body_reg = http_reg.get("/check").send().await.unwrap().text().await.unwrap();
    assert_eq!(body_reg, "cookie=tok=v1|late=");
    ctx_with_jar.fiber().dispose().await.unwrap();

    // 3. Intercepts added after Http registration (both cookie store and header override) take effect.
    let root_ctx = Context::new();
    let root_http = Http::register(&root_ctx, HttpConfig { base_url: Some(srv.url()), ..HttpConfig::default() }).unwrap();
    let late_ctx =
      root_ctx.extend().intercept::<Http>(HttpConfig { cookie_store: Some(Arc::clone(&jar_b)), headers: HeaderPatch::new().set("x-late", "from-late-intercept"), ..HttpConfig::default() });
    let late_http = root_http.for_context(&late_ctx);
    assert_eq!(late_http.get("/set").send().await.unwrap().status, 200);
    let body_late = late_http.get("/check").send().await.unwrap().text().await.unwrap();
    assert_eq!(body_late, "cookie=tok=v1|late=from-late-intercept");

    root_ctx.fiber().dispose().await.unwrap();
  }
}

mod enhancements {
  use std::collections::BTreeMap;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::Context;
  use cordis_http::{
    CookieStore, DEFAULT_MAX_BODY_BYTES, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, RequestBody, RequestConfig, RetryConfig, from_postcard_bytes, to_postcard_bytes, validate_http_config,
  };
  use serde::Serialize;
  use tokio::io::AsyncWriteExt;
  use url::Url;

  use crate::common::{read_http_request_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};

  #[tokio::test]
  async fn custom_cookie_store_and_postcard_skip() {
    let _tls_guard = tls_cache_read_guard().await;
    let server_a = spawn_http_server(|req| async move {
      let cookie = req.header("cookie").unwrap_or_default();
      let body = serde_json::json!({ "cookie": cookie });
      (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&body).unwrap())
    })
    .await;

    struct StaticCookieStore;
    impl CookieStore for StaticCookieStore {
      fn cookie_header_for_url(&self, _url: &Url) -> Option<String> {
        Some("custom_store=42".to_string())
      }
      fn store_response_cookies(&self, _url: &Url, _set_cookie_headers: &[String]) {}
    }

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let resp: serde_json::Value = http.request(&server_a.url_for("/final"), RequestConfig::new().cookie_store(Arc::new(StaticCookieStore))).await.unwrap().json().await.unwrap();
    assert_eq!(resp["cookie"].as_str().unwrap(), "custom_store=42");

    // postcard round-trip of HttpConfig ignores #[serde(skip)] cookie_store
    let cfg = HttpConfig { base_url: Some(server_a.url()), cookie_store: Some(Arc::new(StaticCookieStore)), ..Default::default() };
    let encoded = to_postcard_bytes(&cfg).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded.base_url, cfg.base_url);
    assert!(decoded.cookie_store.is_none());
  }

  #[tokio::test]
  async fn http_config_tls_validation_merge_postcard_and_register() {
    let _tls_guard = tls_cache_read_guard().await;
    let tls_a =
      HttpTlsConfig::new().with_require_pq_kex(false).with_webpki_roots(true).with_custom_ca_pem("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----").with_session_cache_capacity(128);
    let tls_b = HttpTlsConfig::new().with_require_pq_kex(true).with_webpki_roots(false).with_custom_ca_der(vec![0x30, 0x82]).with_session_cache_capacity(256);

    // PartialEq & merge_all
    assert_ne!(tls_a, tls_b);
    let merged = HttpConfig::merge_all(&[HttpConfig { tls: Some(tls_a.clone()), ..Default::default() }, HttpConfig { tls: Some(tls_b.clone()), ..Default::default() }]);
    assert_eq!(merged.tls, Some(tls_b.clone()));

    // postcard round-trip
    let encoded = to_postcard_bytes(&merged).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded.tls, Some(tls_b));

    let valid_cfg = HttpConfig { tls: Some(HttpTlsConfig::default()), ..Default::default() };

    #[cfg(feature = "tls")]
    {
      // validate_http_config accepts valid TLS config
      assert!(validate_http_config(&valid_cfg).is_ok());

      // validate_http_config rejects invalid PEM
      let bad_pem_cfg = HttpConfig { tls: Some(HttpTlsConfig::new().with_custom_ca_pem("not-a-pem")), ..Default::default() };
      assert!(validate_http_config(&bad_pem_cfg).is_err());

      // validate_http_config rejects empty DER
      let bad_der_cfg = HttpConfig { tls: Some(HttpTlsConfig::new().with_custom_ca_der(vec![])), ..Default::default() };
      assert!(validate_http_config(&bad_der_cfg).is_err());

      // Http::register succeeds with valid HttpTlsConfig
      let ctx = Context::new();
      let http = Http::register(&ctx, valid_cfg);
      assert!(http.is_ok());

      // Http::register fails with invalid custom CA PEM
      let ctx2 = Context::new();
      assert!(Http::register(&ctx2, bad_pem_cfg).is_err());
    }

    #[cfg(not(feature = "tls"))]
    {
      assert!(validate_http_config(&valid_cfg).is_err());
      let ctx = Context::new();
      assert!(Http::register(&ctx, valid_cfg).is_err());
    }
  }

  #[derive(Serialize)]
  struct LoginForm {
    username: String,
    count: u32,
    remember: bool,
    optional_none: Option<String>,
    optional_some: Option<String>,
  }

  #[test]
  fn request_body_form_encodes_structs_maps_and_pairs() {
    let body = RequestBody::form(&LoginForm { username: "alice smith".into(), count: 42, remember: true, optional_none: None, optional_some: Some("a&b=c".into()) }).unwrap();
    assert_eq!(body.default_content_type(), Some("application/x-www-form-urlencoded"));
    let extract_form = |b: RequestBody| match b {
      RequestBody::Bytes { data, .. } => String::from_utf8(data.to_vec()).unwrap(),
      other => panic!("expected RequestBody::Bytes, got {other:?}"),
    };

    assert_eq!(extract_form(body), "username=alice+smith&count=42&remember=true&optional_some=a%26b%3Dc");

    let mut map = BTreeMap::new();
    map.insert("alpha", "1");
    map.insert("beta", "two words");
    let map_body = RequestBody::form(&map).unwrap();
    assert_eq!(extract_form(map_body), "alpha=1&beta=two+words");

    let pairs_body = RequestBody::form(&[("k", "v1"), ("k", "v2")]).unwrap();
    assert_eq!(extract_form(pairs_body), "k=v1&k=v2");

    let pairs_helper = RequestBody::form_pairs([("x", "hello world"), ("y", "1+2")]);
    assert_eq!(extract_form(pairs_helper), "x=hello+world&y=1%2B2");
  }

  #[tokio::test]
  async fn form_preserves_explicit_content_type_header() {
    let _tls_guard = tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      let ct = req.header("content-type").unwrap_or_default();
      let resp = serde_json::json!({
          "content_type": ct,
          "body_text": String::from_utf8_lossy(&req.body),
      });
      (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&resp).unwrap())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..Default::default() }).unwrap();

    let resp: serde_json::Value =
      http.request("/form", RequestConfig::new().method("POST").header("Content-Type", "application/x-custom-form").form(&[("a", "1")]).unwrap()).await.unwrap().json().await.unwrap();
    assert_eq!(resp["content_type"].as_str().unwrap(), "application/x-custom-form");
    assert_eq!(resp["body_text"].as_str().unwrap(), "a=1");
  }

  #[test]
  fn config_limits_defaults_merge_and_disable() {
    let default_cfg = HttpConfig::default();
    assert_eq!(default_cfg.effective_max_body_bytes(), Some(DEFAULT_MAX_BODY_BYTES));

    let merged = HttpConfig::merge_all(&[
      HttpConfig { max_body_bytes: Some(1024), ..Default::default() },
      HttpConfig {
        max_body_bytes: Some(0), // disable body limit
        ..Default::default()
      },
    ]);
    assert_eq!(merged.max_body_bytes, Some(0));
    assert_eq!(merged.effective_max_body_bytes(), None);
  }

  #[tokio::test]
  async fn consumer_body_limit_rejects_oversized_content_length_and_chunked_without_retrying() {
    let _tls_guard = tls_cache_read_guard().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let server = spawn_raw_server(move |mut socket| {
      let attempts_srv = Arc::clone(&attempts_srv);
      async move {
        let Some(head) = read_http_request_head(&mut socket).await else {
          return;
        };
        attempts_srv.fetch_add(1, Ordering::SeqCst);
        if head.starts_with("GET /cl ") {
          let payload = vec![b'a'; 256];
          let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
          let _ = socket.write_all(resp.as_bytes()).await;
          let _ = socket.write_all(&payload).await;
        } else {
          // Chunked response with no Content-Length, streaming chunks exceeding 64 bytes
          let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
          let _ = socket.write_all(resp.as_bytes()).await;
          for _ in 0..10 {
            let _ = socket.write_all(b"20\r\n0123456789abcdef0123456789abcdef\r\n").await;
          }
          let _ = socket.write_all(b"0\r\n\r\n").await;
        }
        let _ = socket.shutdown().await;
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
      &ctx,
      HttpConfig { base_url: Some(server.url()), max_body_bytes: Some(64), retry: Some(RetryConfig { max_retries: Some(3), delay: Some(1), ..Default::default() }), ..Default::default() },
    )
    .unwrap();

    // 1. Content-Length oversized rejected via bytes(), text(), json(), json_bytes()
    let err = http.request("/cl", RequestConfig::default()).await.unwrap().bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let err = http.request("/cl", RequestConfig::default()).await.unwrap().text().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let err = http.request("/cl", RequestConfig::default()).await.unwrap().json::<serde_json::Value>().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let err = http.request("/cl", RequestConfig::default()).await.unwrap().json_bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // 2. Chunked response without Content-Length rejected mid-stream
    let err = http.request("/chunked", RequestConfig::default()).await.unwrap().text().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // Exactly 5 requests total (zero retries triggered)
    assert_eq!(attempts.load(Ordering::SeqCst), 5);

    // 3. Per-request override Some(0) disables the limit and succeeds
    let full = http.request("/cl", RequestConfig::new().max_body_bytes(0)).await.unwrap().bytes().await.unwrap();
    assert_eq!(full.len(), 256);

    // 4. Http::extend overrides the limit
    let extended = http.extend(HttpConfig { max_body_bytes: Some(512), ..Default::default() });
    let full = extended.request("/cl", RequestConfig::default()).await.unwrap().bytes().await.unwrap();
    assert_eq!(full.len(), 256);
  }
}
