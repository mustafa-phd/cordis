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
