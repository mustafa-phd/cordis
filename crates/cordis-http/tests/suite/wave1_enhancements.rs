mod cookies_tls {
  use std::sync::Arc;

  use cordis_core::Context;
  use cordis_http::{CookieStore, Http, HttpConfig, HttpTlsConfig, RequestConfig, from_postcard_bytes, to_postcard_bytes, validate_http_config};
  use url::Url;

  use crate::common::spawn_http_server;

  // ============================================================================
  // 3. Custom CookieStore trait hook
  // ============================================================================

  #[tokio::test]
  async fn custom_cookie_store_and_postcard_skip() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (origin_a, server_a) = spawn_http_server(|_method, _path, headers, _body| async move {
      let cookie = headers.get("cookie").cloned().unwrap_or_default();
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
    let resp: serde_json::Value = http.request(&format!("{origin_a}/final"), RequestConfig::new().cookie_store(Arc::new(StaticCookieStore))).await.unwrap().json().await.unwrap();
    assert_eq!(resp["cookie"].as_str().unwrap(), "custom_store=42");

    // postcard round-trip of HttpConfig ignores #[serde(skip)] cookie_store
    let cfg = HttpConfig { base_url: Some(origin_a), cookie_store: Some(Arc::new(StaticCookieStore)), ..Default::default() };
    let encoded = to_postcard_bytes(&cfg).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded.base_url, cfg.base_url);
    assert!(decoded.cookie_store.is_none());

    server_a.abort();
  }

  // ============================================================================
  // 4. Outbound TLS Config Support in HttpConfig & Http::register
  // ============================================================================

  #[tokio::test]
  async fn http_config_tls_validation_merge_postcard_and_register() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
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
}

mod forms {
  use std::collections::BTreeMap;

  use cordis_core::Context;
  use cordis_http::{Http, HttpConfig, RequestBody, RequestConfig};
  use serde::Serialize;

  use crate::common::spawn_http_server;

  // ============================================================================
  // 2. URL-Encoded RequestBody::form Builders
  // ============================================================================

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
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (base, server) = spawn_http_server(|_method, _path, headers, body| async move {
      let ct = headers.get("content-type").cloned().unwrap_or_default();
      let resp = serde_json::json!({
          "content_type": ct,
          "body_text": String::from_utf8_lossy(&body),
      });
      (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&resp).unwrap())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig { base_url: Some(base), ..Default::default() }).unwrap();

    let resp: serde_json::Value =
      http.request("/form", RequestConfig::new().method("POST").header("Content-Type", "application/x-custom-form").form(&[("a", "1")]).unwrap()).await.unwrap().json().await.unwrap();
    assert_eq!(resp["content_type"].as_str().unwrap(), "application/x-custom-form");
    assert_eq!(resp["body_text"].as_str().unwrap(), "a=1");

    server.abort();
  }
}

mod limits {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cordis_core::Context;
  use cordis_http::{DEFAULT_MAX_BODY_BYTES, Http, HttpConfig, HttpErrorCode, RequestConfig, RetryConfig};
  use tokio::io::AsyncWriteExt;

  use crate::common::{read_http_request_head, spawn_raw_server};

  // ============================================================================
  // 1. Consumer-Layer Body & SSE Limits
  // ============================================================================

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
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let (base, server) = spawn_raw_server(move |mut socket| {
      let attempts_srv = Arc::clone(&attempts_srv);
      async move {
        let head = read_http_request_head(&mut socket).await;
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
      HttpConfig { base_url: Some(base), max_body_bytes: Some(64), retry: Some(RetryConfig { max_retries: Some(3), delay: Some(1), ..Default::default() }), ..Default::default() },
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

    server.abort();
  }
}
