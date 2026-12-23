use std::sync::Arc;

use cordis_core::Context;
use cordis_http::{CookieJar, CookieStore, Http, HttpConfig, RedirectMode};
use url::Url;

use crate::common::spawn_http_server;

#[tokio::test]
async fn cookie_jar_persists_overwrites_and_evicts_across_real_http_redirects() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (base, srv) = spawn_http_server(|_method, path, headers, _body| async move {
    let cookie = headers.get("cookie").cloned().unwrap_or_default();
    match path.as_str() {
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
      "/app/dashboard" => {
        (200, vec![("Content-Type".into(), "application/json".into()), ("Set-Cookie".into(), "session=rotated; Path=/".into())], serde_json::to_vec(&serde_json::json!({ "cookie": cookie })).unwrap())
      }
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
  let http = Http::register(&ctx, HttpConfig { base_url: Some(base), cookie_store: Some(Arc::new(jar.clone())), ..Default::default() }).unwrap();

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

  srv.abort();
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
