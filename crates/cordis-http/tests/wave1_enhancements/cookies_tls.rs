use std::sync::Arc;

use cordis_core::Context;
use cordis_http::{CookieStore, Http, HttpConfig, HttpTlsConfig, RequestConfig, from_postcard_bytes, to_postcard_bytes, validate_http_config};
use url::Url;

use crate::harness::spawn_http_server;

// ============================================================================
// 3. Custom CookieStore trait hook
// ============================================================================

#[tokio::test]
async fn custom_cookie_store_and_postcard_skip() {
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
