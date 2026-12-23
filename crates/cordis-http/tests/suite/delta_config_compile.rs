use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_http::{ClientIdentity, HeaderPatch, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NoProxy, ProxyConfig, RequestConfig, RetryConfig, validate_http_config};

use crate::common::spawn_http_server;

#[cfg(feature = "tls")]
mod tls_delta_tests {
  use std::sync::Arc;

  use cordis_core::{Context, EventOptions};
  use cordis_fs::Fs;
  use cordis_http::{
    HeaderPatch, Http, HttpConfig, HttpFetchEvent, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RequestConfig, cached_http_rustls_client_config, validated_tls_cache_builds,
    validated_tls_cache_hits,
  };

  use crate::tls_propagation::server::{ServerKexMode, mtls_config_a, mtls_config_b, spawn_tls_server};

  #[tokio::test]
  async fn overridden_requests_inheriting_custom_tls_trigger_zero_tls_cache_hits() {
    let _tls_guard = crate::common::tls_cache_write_guard().await;
    let (addr, _conns, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let url = format!("https://localhost:{}/delta-tls", addr.port());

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
    server_task.abort();
  }

  #[tokio::test]
  async fn http_fetch_interceptor_replacing_init_tls_falls_back_to_cache_instead_of_stale_handle() {
    let _tls_guard = crate::common::tls_cache_write_guard().await;
    let (addr, _conns, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let url = format!("https://localhost:{}/intercept-tls", addr.port());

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
    assert_eq!(err.code(), Some(cordis_http::HttpErrorCode::ConfigError));

    ctx.fiber().dispose().await.unwrap();
    server_task.abort();
  }
}

#[tokio::test]
async fn invalid_per_request_overrides_match_full_validation_errors_exactly() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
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
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);
  let (origin_url, origin_task) = spawn_http_server(move |_method, path, headers, _body| {
    let attempts = Arc::clone(&attempts_srv);
    async move {
      let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
      if path == "/flaky" && n == 1 {
        return (503, vec![], b"retry-me".to_vec());
      }
      let summary = format!(
        "path={path}|base={}|override={}|omitted={}|req={}|intercept={}",
        headers.get("x-base").map_or("", String::as_str),
        headers.get("x-override").map_or("", String::as_str),
        headers.get("x-omit").map_or("", String::as_str),
        headers.get("x-req").map_or("", String::as_str),
        headers.get("x-intercept").map_or("", String::as_str),
      );
      (200, vec![("content-type".into(), "text/plain".into())], summary.into_bytes())
    }
  })
  .await;

  // Local HTTP forward proxy that records proxied requests and forwards to origin.
  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let proxy_hits_srv = Arc::clone(&proxy_hits);
  let (proxy_url, proxy_task) = spawn_http_server(move |_method, path, headers, _body| {
    let hits = Arc::clone(&proxy_hits_srv);
    async move {
      hits.fetch_add(1, Ordering::SeqCst);
      let summary = format!("proxied={path}|base={}|req={}", headers.get("x-base").map_or("", String::as_str), headers.get("x-req").map_or("", String::as_str),);
      (200, vec![("content-type".into(), "text/plain".into())], summary.into_bytes())
    }
  })
  .await;

  let ctx = Context::new();
  let base_cfg = HttpConfig {
    base_url: Some(origin_url.clone()),
    headers: HeaderPatch::new().set("x-base", "from-base").set("x-override", "base-val").set("x-omit", "remove-me"),
    retry: Some(RetryConfig { max_retries: Some(2), delay: Some(5), max_delay: Some(20), jitter: Some(false), ..RetryConfig::default() }),
    proxy: Some(ProxyConfig::http(proxy_url.clone()).with_no_proxy(NoProxy::from_rules(["127.0.0.1"]))),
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
  origin_task.abort();
  proxy_task.abort();
}

#[tokio::test]
async fn cookie_store_partial_eq_and_late_bound_context_intercepts() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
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

  let (base, srv) = spawn_http_server(|_method, path, headers, _body| async move {
    let cookie = headers.get("cookie").cloned().unwrap_or_default();
    let late = headers.get("x-late").cloned().unwrap_or_default();
    if path == "/set" {
      (200, vec![("Set-Cookie".into(), "tok=v1; Path=/".into())], b"ok".to_vec())
    } else {
      (200, vec![("Content-Type".into(), "text/plain".into())], format!("cookie={cookie}|late={late}").into_bytes())
    }
  })
  .await;

  // 2. Intercept-only cookie store present at registration time must take effect.
  let ctx_with_jar = Context::new().intercept::<Http>(HttpConfig { cookie_store: Some(Arc::clone(&jar_a)), ..HttpConfig::default() });
  let http_reg = Http::register(&ctx_with_jar, HttpConfig { base_url: Some(base.clone()), ..HttpConfig::default() }).unwrap();
  assert_eq!(http_reg.get("/set").send().await.unwrap().status, 200);
  let body_reg = http_reg.get("/check").send().await.unwrap().text().await.unwrap();
  assert_eq!(body_reg, "cookie=tok=v1|late=");
  ctx_with_jar.fiber().dispose().await.unwrap();

  // 3. Intercepts added after Http registration (both cookie store and header override) take effect.
  let root_ctx = Context::new();
  let root_http = Http::register(&root_ctx, HttpConfig { base_url: Some(base), ..HttpConfig::default() }).unwrap();
  let late_ctx = root_ctx.extend().intercept::<Http>(HttpConfig { cookie_store: Some(Arc::clone(&jar_b)), headers: HeaderPatch::new().set("x-late", "from-late-intercept"), ..HttpConfig::default() });
  let late_http = root_http.for_context(&late_ctx);
  assert_eq!(late_http.get("/set").send().await.unwrap().status, 200);
  let body_late = late_http.get("/check").send().await.unwrap().text().await.unwrap();
  assert_eq!(body_late, "cookie=tok=v1|late=from-late-intercept");

  root_ctx.fiber().dispose().await.unwrap();
  srv.abort();
}
