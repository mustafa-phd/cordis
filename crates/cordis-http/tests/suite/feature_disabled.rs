#[cfg(not(feature = "tls"))]
mod tls_disabled {
  use std::sync::Arc;

  use cordis_core::Context;
  use cordis_http::{FetchInit, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, HttpTransport, NtexHttpTransport, NtexTransportConfig, RequestConfig, validate_http_config};
  use url::Url;

  use crate::common::spawn_http_server;

  #[test]
  fn with_tls_config_returns_config_error() {
    let err = match NtexHttpTransport::with_config(NtexTransportConfig::new().tls(HttpTlsConfig::default())) {
      Ok(_) => panic!("expected config error when tls feature is disabled"),
      Err(e) => e,
    };
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains("tls"));
  }

  #[test]
  fn validate_http_config_rejects_tls_when_disabled() {
    let cfg = HttpConfig::default().with_tls(HttpTlsConfig::default());
    let err = validate_http_config(&cfg).expect_err("expected validation error");
    assert_eq!(err.path, "tls");
    assert!(err.message.contains("tls"));
  }

  #[tokio::test]
  async fn https_request_and_custom_tls_return_config_error() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
    let err = transport.fetch(Url::parse("https://example.com/").unwrap(), FetchInit::default()).await.expect_err("HTTPS must fail when tls feature is disabled");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    let init_with_tls = FetchInit { tls: Some(Arc::new(HttpTlsConfig::default())), ..FetchInit::default() };
    let err = transport.fetch(Url::parse("http://127.0.0.1:9/").unwrap(), init_with_tls).await.expect_err("custom TLS config must fail when tls feature is disabled");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).expect("register plain http");
    let err = http.get("https://example.com/").send().await.expect_err("Http::get(https://...) must fail when tls feature is disabled");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    let err = http
      .request("http://127.0.0.1:9/", RequestConfig { config: HttpConfig::default().with_tls(HttpTlsConfig::default()), ..RequestConfig::new() })
      .await
      .expect_err("Http::request with custom tls must fail when tls feature is disabled");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  }

  #[tokio::test]
  async fn plain_http_still_succeeds_without_tls_feature() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let server = spawn_http_server(|_req| async { (200, Vec::new(), b"plain-ok".to_vec()) }).await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let resp = http.get(server.url_for("/hello")).send().await.expect("plain HTTP must succeed without tls");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "plain-ok");
  }
}

#[cfg(not(feature = "compression"))]
mod compression_disabled {
  use cordis_core::Context;
  use cordis_http::{Http, HttpConfig, HttpErrorCode};

  use crate::common::spawn_http_server;

  #[tokio::test]
  async fn compressed_response_returns_decode_error_when_compression_disabled() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    for encoding in ["gzip", "deflate", "br"] {
      let server = spawn_http_server(move |_req| async move { (200, vec![("Content-Encoding".into(), encoding.into())], b"fake-compressed-bytes".to_vec()) }).await;
      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig::default()).unwrap();
      let err = http.get(server.url_for("/compressed")).send().await.expect_err("compressed response must fail with decode_error");
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError), "expected DecodeError for Content-Encoding: {encoding}");
      assert!(err.message().contains("compression"));
    }
  }

  #[tokio::test]
  async fn identity_and_uncompressed_and_opt_out_pass_through_without_compression_feature() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let server = spawn_http_server(|req| async move {
      match req.path.as_str() {
        "/identity" => (200, vec![("Content-Encoding".into(), "identity".into())], b"plain-identity".to_vec()),
        "/raw" => (200, vec![("Content-Encoding".into(), "gzip".into())], b"raw-gzip-payload".to_vec()),
        _ => (404, Vec::new(), Vec::new()),
      }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let resp = http.get(server.url_for("/identity")).send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "plain-identity");

    let resp2 = http.get(server.url_for("/raw")).auto_decompress(false).send().await.unwrap();
    assert_eq!(resp2.bytes().await.unwrap().as_ref(), b"raw-gzip-payload");
  }
}

#[cfg(not(feature = "file-url"))]
mod file_url_disabled {
  use cordis_core::Context;
  use cordis_http::{Http, HttpConfig, HttpErrorCode};

  use crate::common::assert_ssrf_blocked;

  #[tokio::test]
  async fn file_url_returns_config_error_when_feature_disabled() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let err = http.get("file:///etc/hosts").send().await.expect_err("file:// must fail when file-url feature is disabled");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains("file-url"), "expected file-url hint, got: {}", err.message());

    let ssrf_err = http.get("file:///etc/hosts").block_private_ips(true).send().await.expect_err("file:// with block_private_ips must still fail closed with SSRF");
    assert_ssrf_blocked(&ssrf_err);
  }
}
