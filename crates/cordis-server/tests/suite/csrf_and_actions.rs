use cordis_core::Context;
use cordis_server::http::cookie::{decrypt_cookie_value, encrypt_cookie_value};
use cordis_server::middleware::csrf::{CsrfConfig, CsrfToken, generate_token, verify_double_submit, verify_token};
use cordis_server::{CookieKey, CookieKeyRing, PrivateCookieJar, PrivateCookieKeyRing, Request, Response, Server, ServerConfig};
use std::sync::Arc;

fn setup() -> (Context, Server) {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  (ctx, srv)
}

fn extract_cookie_value(set_cookie: &str, name: &str) -> Option<String> {
  let prefix = format!("{name}=");
  set_cookie.strip_prefix(&prefix).and_then(|rest| rest.split(';').next()).map(str::to_owned)
}

#[tokio::test]
async fn csrf_middleware_safe_bypass_signed_double_submit_and_form_preservation() {
  let (ctx, srv) = setup();
  let keys = Arc::new(CookieKeyRing::new(CookieKey::from_bytes([0x5a; 32])));
  cordis_server::middleware::csrf::register_with_keys(&ctx, CsrfConfig::default(), Arc::clone(&keys)).unwrap();

  srv.get_handler(&ctx, "/form", |CsrfToken(tok): CsrfToken| async move { format!("token={tok}") }).unwrap();
  srv
    .post_async(&ctx, "/submit", |req: Request, res: Response| async move {
      let body = req.text().await?;
      res.text(format!("received:{body}"));
      Ok(())
    })
    .unwrap();

  // 1. Safe GET issues cookie and injects CsrfToken extractor
  let r_get = srv.inject(Request::get("/form")).await;
  assert_eq!(r_get.status, 200);
  let set_cookie = r_get.headers.get("set-cookie").expect("csrf set-cookie").to_owned();
  let token = extract_cookie_value(&set_cookie, "cordis_csrf").expect("csrf cookie value");
  assert_eq!(r_get.into_text().await.unwrap(), format!("token={token}"));
  assert!(verify_token(&token, &keys));

  // 2. POST without cookie/token -> 403 CSRF_FORBIDDEN
  let r_missing = srv.inject(Request::post("/submit").with_header("host", "example.com").with_header("origin", "https://example.com").with_body("msg=hi")).await;
  assert_eq!(r_missing.status, 403);

  // 3. Cross-site Sec-Fetch-Site -> 403
  let r_cross = srv
    .inject(
      Request::post("/submit").with_header("host", "example.com").with_header("sec-fetch-site", "cross-site").with_header("cookie", format!("cordis_csrf={token}")).with_header("x-csrf-token", &token),
    )
    .await;
  assert_eq!(r_cross.status, 403);

  // 4. Valid POST via x-csrf-token header -> 200
  let r_hdr = srv
    .inject(
      Request::post("/submit")
        .with_tls(true)
        .with_header("host", "example.com")
        .with_header("origin", "https://example.com")
        .with_header("sec-fetch-site", "same-origin")
        .with_header("cookie", format!("cordis_csrf={token}"))
        .with_header("x-csrf-token", &token)
        .with_body("hello"),
    )
    .await;
  assert_eq!(r_hdr.status, 200);
  assert_eq!(r_hdr.into_text().await.unwrap(), "received:hello");

  // 5. Valid POST via form field _csrf -> 200 AND body preserved for downstream handler
  let form_body = format!("_csrf={token}&name=cordis");
  let r_form = srv
    .inject(
      Request::post("/submit")
        .with_tls(true)
        .with_header("host", "example.com")
        .with_header("origin", "https://example.com")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("cookie", format!("cordis_csrf={token}"))
        .with_body(form_body.clone()),
    )
    .await;
  assert_eq!(r_form.status, 200);
  assert_eq!(r_form.into_text().await.unwrap(), format!("received:{form_body}"));

  // 6. Tampered token rejected
  let r_bad = srv
    .inject(
      Request::post("/submit")
        .with_header("host", "example.com")
        .with_header("origin", "https://example.com")
        .with_header("cookie", format!("cordis_csrf={token}"))
        .with_header("x-csrf-token", "tampered.token"),
    )
    .await;
  assert_eq!(r_bad.status, 403);
}

#[tokio::test]
async fn csrf_middleware_exempt_paths_and_trusted_origins() {
  let (ctx, srv) = setup();
  let cfg = CsrfConfig::default().with_exempt_paths(["/webhooks"]).with_trusted_origins(["https://trusted.example"]);
  cordis_server::middleware::csrf::register(&ctx, cfg).unwrap();

  srv
    .post_async(&ctx, "/webhooks/stripe", |_req: Request, res: Response| async move {
      res.text("webhook-ok");
      Ok(())
    })
    .unwrap();
  srv
    .post_async(&ctx, "/api/mutate", |_req: Request, res: Response| async move {
      res.text("mutated");
      Ok(())
    })
    .unwrap();

  // Exempt path bypasses CSRF completely
  let r_hook = srv.inject(Request::post("/webhooks/stripe").with_header("sec-fetch-site", "cross-site")).await;
  assert_eq!(r_hook.status, 200);
  assert_eq!(r_hook.into_text().await.unwrap(), "webhook-ok");

  // Trusted origin allowed with matching unsigned double-submit token
  let tok = "abcdef0123456789abcdef0123456789";
  let r_trusted = srv
    .inject(
      Request::post("/api/mutate")
        .with_header("host", "app.local")
        .with_header("origin", "https://trusted.example")
        .with_header("sec-fetch-site", "cross-site")
        .with_header("cookie", format!("cordis_csrf={tok}"))
        .with_header("x-csrf-token", tok),
    )
    .await;
  assert_eq!(r_trusted.status, 200);
  assert_eq!(r_trusted.into_text().await.unwrap(), "mutated");
}

#[test]
fn csrf_token_key_rotation_and_double_submit() {
  let k1 = CookieKey::from_bytes([0x11; 32]);
  let k2 = CookieKey::from_bytes([0x22; 32]);
  let r1 = CookieKeyRing::new(k1.clone());
  let r2 = CookieKeyRing::new(k2).with_fallback(k1);

  let tok = generate_token(&r1).unwrap();
  assert!(verify_double_submit(&tok, &tok, Some(&r1)));
  assert!(verify_double_submit(&tok, &tok, Some(&r2)));
  assert!(!verify_double_submit(&tok, "different", Some(&r2)));
}

#[tokio::test]
async fn private_cookie_key_ring_wire_compatibility_rotation_and_extractor() {
  let k1 = CookieKey::from_bytes([0x31; 32]);
  let k2 = CookieKey::from_bytes([0x32; 32]);
  let ring1 = CookieKeyRing::new(k1.clone());
  let ring2 = CookieKeyRing::new(k2).with_fallback(k1);

  let priv1 = PrivateCookieKeyRing::from_key_ring(&ring1);
  let priv2 = PrivateCookieKeyRing::from_key_ring(&ring2);

  // Wire compatibility with standalone encrypt/decrypt + long name (>216B heap AAD)
  let long_name = "c".repeat(260);
  let ct_ring = priv1.encrypt(&long_name, "secret-val").unwrap();
  assert_eq!(decrypt_cookie_value(&long_name, &ct_ring, &ring1).unwrap().value, "secret-val");

  let ct_fn = encrypt_cookie_value("sid", "abc-123", &ring1).unwrap();
  let dec = priv2.decrypt("sid", &ct_fn).unwrap();
  assert_eq!(dec.value, "abc-123");
  assert!(dec.rotated);

  // Extractor prefers PrivateCookieKeyRing from app state
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  srv.set_state(priv2);
  srv.get_handler(&ctx, "/me", |jar: PrivateCookieJar| async move { jar.get("sid").unwrap_or_default() }).unwrap();
  let res = srv.inject(Request::get("/me").with_header("cookie", format!("sid={ct_fn}"))).await;
  assert_eq!(res.status, 200);
  assert_eq!(res.into_text().await.unwrap(), "abc-123");
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_server_actions_progressive_enhancement_streaming_json_and_csrf() {
  use cordis_server::ServerActionOptions;
  use cordis_ssr::{ActionError, ActionRegistry, ActionResponse, h, suspense};

  let (ctx, srv) = setup();
  let keys = Arc::new(CookieKeyRing::new(CookieKey::from_bytes([0x77; 32])));
  let token = generate_token(&keys).unwrap();

  let registry = ActionRegistry::new()
    .register_form("create_item", |form| async move {
      let name = form.get("name").unwrap_or("").trim().to_owned();
      if name.is_empty() {
        return Err(ActionError::validation("name is required", vec![("name".into(), "empty".into())]));
      }
      ActionResponse::redirect(format!("/items/{name}"))
    })
    .unwrap()
    .register_form("render_fragment", |form| async move {
      let who = form.get("who").unwrap_or("world").to_owned();
      let html = h("section").child(suspense(h("span").text("loading"), async move { h("strong").text(format!("Hello {who}")) }));
      Ok(ActionResponse::html(html).with_nonce_policy(cordis_ssr::NoncePolicy::Disabled))
    })
    .unwrap();

  srv.mount_server_actions_with_options(&ctx, "/_actions", registry, ServerActionOptions::new().with_csrf_keys(Arc::clone(&keys))).unwrap();

  // 1. GET rejected with 405
  let r_get = srv.inject(Request::get("/_actions/create_item")).await;
  assert_eq!(r_get.status, 405);

  // 2. Missing CSRF rejected with 403
  let r_no_csrf = srv.inject(Request::post("/_actions/create_item").with_header("host", "example.com").with_header("content-type", "application/x-www-form-urlencoded").with_body("name=alpha")).await;
  assert_eq!(r_no_csrf.status, 403);

  // 3. Progressive-enhancement form POST -> 303 See Other
  let r_redirect = srv
    .inject(
      Request::post("/_actions/create_item")
        .with_tls(true)
        .with_header("host", "example.com")
        .with_header("origin", "https://example.com")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("cookie", format!("cordis_csrf={token}"))
        .with_body(format!("_csrf={token}&name=alpha")),
    )
    .await;
  assert_eq!(r_redirect.status, 303);
  assert_eq!(r_redirect.headers.get("location"), Some("/items/alpha"));

  // 4. Enhanced fetch POST -> 200 JSON redirect + x-cordis-action-redirect
  let r_json_redir = srv
    .inject(
      Request::post("/_actions/create_item")
        .with_tls(true)
        .with_header("host", "example.com")
        .with_header("origin", "https://example.com")
        .with_header("x-cordis-action", "1")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("cookie", format!("cordis_csrf={token}"))
        .with_header("x-csrf-token", &token)
        .with_body("name=beta"),
    )
    .await;
  assert_eq!(r_json_redir.status, 200);
  assert_eq!(r_json_redir.headers.get("x-cordis-action-redirect"), Some("/items/beta"));
  assert!(r_json_redir.into_text().await.unwrap().contains(r#""redirect":"/items/beta""#));

  // 5. Validation error in enhanced JSON mode -> 422 structured JSON
  let r_err = srv
    .inject(
      Request::post("/_actions/create_item")
        .with_tls(true)
        .with_header("host", "example.com")
        .with_header("origin", "https://example.com")
        .with_header("accept", "application/json")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("cookie", format!("cordis_csrf={token}"))
        .with_header("x-csrf-token", &token)
        .with_body("name="),
    )
    .await;
  assert_eq!(r_err.status, 422);
  let err_body = r_err.into_text().await.unwrap();
  assert!(err_body.contains(r#""ok":false"#));
  assert!(err_body.contains(r#""code":"VALIDATION_ERROR""#));
  assert!(err_body.contains(r#""field":"name""#));

  // 6. Streaming HTML Suspense outcome
  let r_html = srv
    .inject(
      Request::post("/_actions/render_fragment")
        .with_tls(true)
        .with_header("host", "example.com")
        .with_header("origin", "https://example.com")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("cookie", format!("cordis_csrf={token}"))
        .with_header("x-csrf-token", &token)
        .with_body("who=Cordis"),
    )
    .await;
  assert_eq!(r_html.status, 200);
  assert_eq!(r_html.headers.get("cache-control"), Some("private, no-store"));
  assert!(r_html.into_text().await.unwrap().contains("<strong>Hello Cordis</strong>"));
}

#[tokio::test]
async fn csrf_fetch_metadata_fail_closed_rfc6454_scheme_and_proxy_aware_origin() {
  use cordis_server::middleware::forwarded::TrustProxyConfig;
  use std::net::IpAddr;

  // 1. Fetch-Metadata-only mode (require_token = false, check_fetch_metadata = true) MUST fail closed
  //    when both Origin and Sec-Fetch-Site are omitted on unsafe requests.
  let (ctx, srv) = setup();
  let cfg = CsrfConfig { require_token: false, check_fetch_metadata: true, ..Default::default() };
  cordis_server::middleware::csrf::register(&ctx, cfg).unwrap();
  srv
    .post_async(&ctx, "/mutate", |_req: Request, res: Response| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();

  let r_empty = srv.inject(Request::post("/mutate").with_header("host", "example.com")).await;
  assert_eq!(r_empty.status, 403, "Fetch-Metadata-only mode must fail closed when Origin and Sec-Fetch-Site are both absent");

  let r_same = srv.inject(Request::post("/mutate").with_header("host", "example.com").with_header("sec-fetch-site", "same-origin")).await;
  assert_eq!(r_same.status, 200);

  let r_http_ok = srv.inject(Request::post("/mutate").with_header("host", "example.com").with_header("origin", "http://example.com")).await;
  assert_eq!(r_http_ok.status, 200);

  // 2. RFC 6454 exact scheme match: http request with https:// origin -> 403; https request with http:// origin -> 403.
  let r_http_vs_https = srv.inject(Request::post("/mutate").with_header("host", "example.com").with_header("origin", "https://example.com")).await;
  assert_eq!(r_http_vs_https.status, 403, "HTTP request must reject https:// Origin");

  let r_https_vs_http = srv.inject(Request::post("/mutate").with_tls(true).with_header("host", "example.com").with_header("origin", "http://example.com")).await;
  assert_eq!(r_https_vs_http.status, 403, "HTTPS request must reject http:// Origin");

  let r_https_ok = srv.inject(Request::post("/mutate").with_tls(true).with_header("host", "example.com").with_header("origin", "https://example.com")).await;
  assert_eq!(r_https_ok.status, 200);

  // 3. Proxy-aware scheme & host matching via X-Forwarded-Proto + X-Forwarded-Host when trusted.
  let ctx_p = Context::new();
  let scfg = ServerConfig { trust_proxy: TrustProxyConfig::Ranges(vec!["loopback".into()]), ..Default::default() };
  let srv_p = Server::new_in_memory(&ctx_p, scfg).unwrap();
  let pcfg = CsrfConfig { require_token: false, check_fetch_metadata: true, ..Default::default() };
  cordis_server::middleware::csrf::register(&ctx_p, pcfg).unwrap();
  srv_p
    .post_async(&ctx_p, "/p", |_req: Request, res: Response| async move {
      res.text("proxied");
      Ok(())
    })
    .unwrap();

  let loopback: IpAddr = "127.0.0.1".parse().unwrap();
  let r_proxy_ok = srv_p
    .inject(
      Request::post("/p")
        .with_remote_ip(loopback)
        .with_header("host", "internal.local:8080")
        .with_header("x-forwarded-proto", "https")
        .with_header("x-forwarded-host", "public.example")
        .with_header("origin", "https://public.example"),
    )
    .await;
  assert_eq!(r_proxy_ok.status, 200);

  let r_proxy_bad_scheme = srv_p
    .inject(
      Request::post("/p")
        .with_remote_ip(loopback)
        .with_header("host", "internal.local:8080")
        .with_header("x-forwarded-proto", "https")
        .with_header("x-forwarded-host", "public.example")
        .with_header("origin", "http://public.example"),
    )
    .await;
  assert_eq!(r_proxy_bad_scheme.status, 403);

  let r_proxy_bad_host = srv_p
    .inject(
      Request::post("/p")
        .with_remote_ip(loopback)
        .with_header("host", "internal.local:8080")
        .with_header("x-forwarded-proto", "https")
        .with_header("x-forwarded-host", "public.example")
        .with_header("origin", "https://internal.local:8080"),
    )
    .await;
  assert_eq!(r_proxy_bad_host.status, 403);
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn server_actions_pre_body_guards_meta_forwarding_custom_redirect_status_and_binary_content_type() {
  use cordis_server::ServerActionOptions;
  use cordis_ssr::{ActionRegistry, ActionResponse};

  let (ctx, srv) = setup();
  let keys = Arc::new(CookieKeyRing::new(CookieKey::from_bytes([0x88; 32])));
  let token = generate_token(&keys).unwrap();

  let registry = ActionRegistry::new()
    .with_max_body_bytes(64)
    .register_form("redir_meta", |_form| async move {
      let r = ActionResponse::redirect_with_status(307, "/after")?;
      r.meta.insert_header("x-action-meta", "redir");
      r.meta.append_header("set-cookie", "flash=ok; Path=/");
      Ok(r)
    })
    .unwrap()
    .register_form("bin_meta", |_form| async move {
      let r = ActionResponse::data(vec![0x00, 0x01, 0x02, 0x03]);
      r.meta.insert_header("content-type", "application/octet-stream");
      r.meta.insert_header("x-action-meta", "binary");
      Ok(r)
    })
    .unwrap()
    .register_form("empty_meta", |_form| async move {
      let r = ActionResponse::empty();
      r.meta.insert_header("x-action-meta", "empty");
      r.meta.append_header("set-cookie", "cleared=1; Path=/");
      Ok(r)
    })
    .unwrap();

  srv.mount_server_actions_with_options(&ctx, "/_actions", registry.clone(), ServerActionOptions::new().with_csrf_keys(Arc::clone(&keys))).unwrap();

  let base_post = |path: &str| {
    Request::post(path)
      .with_tls(true)
      .with_header("host", "example.com")
      .with_header("origin", "https://example.com")
      .with_header("cookie", format!("cordis_csrf={token}"))
      .with_header("x-csrf-token", &token)
  };

  // 1. text/plain rejected with 415 by default.
  let r_plain = srv.inject(base_post("/_actions/empty_meta").with_header("content-type", "text/plain").with_body("a=1")).await;
  assert_eq!(r_plain.status, 415);

  // 2. Oversized Content-Length rejected pre-body with 413.
  let r_big = srv.inject(base_post("/_actions/empty_meta").with_header("content-type", "application/x-www-form-urlencoded").with_header("content-length", "99999").with_body("a=1")).await;
  assert_eq!(r_big.status, 413);

  // 3. Redirect forwards meta headers/cookies on both form redirect and enhanced JSON redirect,
  //    and preserves custom status (307) in JSON redirect payload.
  let r_redir = srv.inject(base_post("/_actions/redir_meta").with_header("content-type", "application/x-www-form-urlencoded").with_body("a=1")).await;
  assert_eq!(r_redir.status, 307);
  assert_eq!(r_redir.headers.get("location"), Some("/after"));
  assert_eq!(r_redir.headers.get("x-action-meta"), Some("redir"));
  assert_eq!(r_redir.headers.get("set-cookie"), Some("flash=ok; Path=/"));

  let r_json_redir = srv.inject(base_post("/_actions/redir_meta").with_header("x-cordis-action", "1").with_header("content-type", "application/x-www-form-urlencoded").with_body("a=1")).await;
  assert_eq!(r_json_redir.status, 200);
  assert_eq!(r_json_redir.headers.get("x-cordis-action-redirect"), Some("/after"));
  assert_eq!(r_json_redir.headers.get("x-action-meta"), Some("redir"));
  assert_eq!(r_json_redir.headers.get("set-cookie"), Some("flash=ok; Path=/"));
  let json_redir_body = r_json_redir.into_text().await.unwrap();
  assert!(json_redir_body.contains(r#""status":307"#), "JSON redirect must preserve custom status 307: {json_redir_body}");

  // 4. Binary ActionOutcome::Data preserves custom Content-Type (not overwritten with application/json) and forwards meta.
  let r_bin = srv.inject(base_post("/_actions/bin_meta").with_header("content-type", "application/x-www-form-urlencoded").with_body("a=1")).await;
  assert_eq!(r_bin.status, 200);
  assert_eq!(r_bin.headers.get("content-type"), Some("application/octet-stream"));
  assert_eq!(r_bin.headers.get("x-action-meta"), Some("binary"));
  assert_eq!(r_bin.body.into_bytes().await.unwrap().as_ref(), &[0x00, 0x01, 0x02, 0x03]);

  // 5. Empty outcome forwards meta headers/cookies.
  let r_empty = srv.inject(base_post("/_actions/empty_meta").with_header("content-type", "application/x-www-form-urlencoded").with_body("a=1")).await;
  assert_eq!(r_empty.status, 204);
  assert_eq!(r_empty.headers.get("x-action-meta"), Some("empty"));
  assert_eq!(r_empty.headers.get("set-cookie"), Some("cleared=1; Path=/"));

  // 6. allow_text_plain(true) opts in to text/plain bodies.
  let (ctx2, srv2) = setup();
  srv2.mount_server_actions_with_options(&ctx2, "/_actions", registry, ServerActionOptions::new().with_csrf_keys(Arc::clone(&keys)).with_allow_text_plain(true)).unwrap();
  let r_plain_ok = srv2.inject(base_post("/_actions/empty_meta").with_header("content-type", "text/plain").with_body("a=1")).await;
  assert_eq!(r_plain_ok.status, 204);
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn live_http_csrf_middleware_and_server_actions_integration() {
  use crate::common::{connect_loopback, dispose, start_with, timed};
  use cordis_server::ServerActionOptions;
  use cordis_ssr::{ActionRegistry, ActionResponse};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  async fn raw_http(port: u16, req: &str) -> String {
    let mut stream = connect_loopback(port).await;
    timed(stream.write_all(req.as_bytes()), "write").await.unwrap();
    let mut buf = Vec::new();
    timed(stream.read_to_end(&mut buf), "read").await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
  }

  let (ctx, srv) = start_with(|c| c.compression.enabled = false).await;
  let keys = Arc::new(CookieKeyRing::new(CookieKey::from_bytes([0x99; 32])));
  cordis_server::middleware::csrf::register_with_keys(&ctx, CsrfConfig::default().with_exempt_paths(["/_actions"]), Arc::clone(&keys)).unwrap();

  srv.get_handler(&ctx, "/form", |CsrfToken(tok): CsrfToken| async move { format!("tok={tok}") }).unwrap();
  srv
    .post_async(&ctx, "/submit", |req: Request, res: Response| async move {
      let body = req.text().await?;
      res.text(format!("ok:{body}"));
      Ok(())
    })
    .unwrap();

  #[derive(serde::Deserialize)]
  struct EchoIn {
    msg: String,
  }
  let registry = ActionRegistry::new()
    .register_json::<EchoIn, _, _, _>("echo", |p| async move {
      let r = ActionResponse::data(format!(r#"{{"echo":"{}"}}"#, p.msg).into_bytes());
      r.meta.insert_header("x-live-action", "yes");
      Ok(r)
    })
    .unwrap();
  srv.mount_server_actions_with_options(&ctx, "/_actions", registry, ServerActionOptions::new().with_csrf_keys(Arc::clone(&keys))).unwrap();

  let port = srv.port();

  // 1. Live GET /form issues signed CSRF cookie.
  let get_res = raw_http(port, &format!("GET /form HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
  assert!(get_res.starts_with("HTTP/1.1 200 OK\r\n"), "GET /form failed: {get_res:?}");
  let token = get_res
    .lines()
    .find_map(|l| l.strip_prefix("set-cookie: ").or_else(|| l.strip_prefix("Set-Cookie: ")).and_then(|v| extract_cookie_value(v.trim(), "cordis_csrf")))
    .expect("csrf set-cookie header");

  // 2. Live POST /submit with mismatched scheme Origin (https on http listener) -> 403.
  let bad_scheme = raw_http(
    port,
    &format!(
      "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\nCookie: cordis_csrf={token}\r\nX-CSRF-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
    ),
  )
  .await;
  assert!(bad_scheme.starts_with("HTTP/1.1 403 "), "scheme mismatch must be 403: {bad_scheme:?}");

  // 3. Live POST /submit with matching http Origin + cookie + header -> 200.
  let good_post = raw_http(
    port,
    &format!(
      "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: cordis_csrf={token}\r\nX-CSRF-Token: {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
    ),
  )
  .await;
  assert!(good_post.starts_with("HTTP/1.1 200 OK\r\n") && good_post.ends_with("ok:hi"), "valid live CSRF POST failed: {good_post:?}");

  // 4. Live Server Action: missing CSRF -> 403; text/plain -> 415; valid JSON + CSRF -> 200 + meta header.
  let act_no_csrf =
    raw_http(port, &format!("POST /_actions/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{{\"msg\":\"hi\"}}")).await;
  assert!(act_no_csrf.starts_with("HTTP/1.1 403 "), "action without CSRF must be 403: {act_no_csrf:?}");

  let act_plain = raw_http(
    port,
    &format!(
      "POST /_actions/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: cordis_csrf={token}\r\nX-CSRF-Token: {token}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
    ),
  )
  .await;
  assert!(act_plain.starts_with("HTTP/1.1 415 "), "action text/plain must be 415: {act_plain:?}");

  let act_ok = raw_http(
    port,
    &format!(
      "POST /_actions/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: cordis_csrf={token}\r\nX-CSRF-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{{\"msg\":\"hi\"}}"
    ),
  )
  .await;
  assert!(act_ok.starts_with("HTTP/1.1 200 OK\r\n"), "valid live action failed: {act_ok:?}");
  assert!(act_ok.to_ascii_lowercase().contains("x-live-action: yes"), "missing forwarded meta header: {act_ok:?}");
  assert!(act_ok.ends_with(r#"{"echo":"hi"}"#), "unexpected action body: {act_ok:?}");

  dispose(&ctx).await;
}
