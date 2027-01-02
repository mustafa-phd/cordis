use crate::common::{connect_loopback, dispose, start_with, timed};
use cordis_core::Context;
use cordis_server::{Headers, Request, Server, ServerConfig};
use cordis_ssr::{
  DEFAULT_SERVER_ISLAND_BASE_PATH, NoncePolicy, RenderOptions, SERVER_ISLAND_PROPS_HEADER, ServerIslandKey, ServerIslandKeyRing, ServerIslandRegistry, encrypt_server_island_props, h,
  render_to_string_with_options, try_server_island,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn island_post_headers() -> Headers {
  let mut h = Headers::new();
  h.set_str("content-type", "application/x-cordis-island");
  h
}

#[derive(Debug, Serialize, Deserialize)]
struct CardProps {
  user: String,
}

fn extract_attr<'a>(html: &'a str, attr: &str) -> &'a str {
  let needle = format!("{attr}=\"");
  let start = html.find(&needle).unwrap_or_else(|| panic!("missing {attr} in {html:?}")) + needle.len();
  let end = html[start..].find('"').expect("closing quote");
  &html[start..start + end]
}

#[tokio::test]
async fn mount_server_islands_handles_encrypted_post_header_get_slots_meta_and_errors() {
  let key = ServerIslandKey::from_bytes([0x42; 32]);
  let ring = ServerIslandKeyRing::new(key.clone());

  let mut reg = ServerIslandRegistry::new().with_keys(ring).with_max_props_bytes(128);
  reg
    .register_with_slots("user-card", |props: CardProps, slots, meta| async move {
      meta.insert_header("x-island", "user-card");
      let badge = slots.default_slot().unwrap_or_else(|| "".into());
      Ok(h("div").attr("class", "card").child(h("strong").text(props.user)).child(h("span").child(badge)))
    })
    .unwrap();

  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let _route = srv.mount_server_islands(&ctx, reg).unwrap();

  // Render a parent shell containing a server island with encrypted props + authenticated default slot.
  let shell_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key.clone());
  let shell_html =
    render_to_string_with_options(try_server_island("user-card", &CardProps { user: "Ada".into() }, h("span").text("Loading")).unwrap().slot_default(h("em").text("VIP")), &shell_opts).await.unwrap();
  let url = extract_attr(&shell_html, "data-cordis-url");
  let token = extract_attr(&shell_html, "data-cordis-props");
  assert_eq!(url, format!("{DEFAULT_SERVER_ISLAND_BASE_PATH}/user-card"));

  // 1. POST with encrypted props in body (island_runtime.js wire protocol).
  let post_res = srv.inject(Request::post(url).with_headers(island_post_headers()).with_body(token.as_bytes().to_vec())).await;
  assert_eq!(post_res.status, 200);
  assert_eq!(post_res.headers.get("content-type"), Some("text/html; charset=utf-8"));
  assert_eq!(post_res.headers.get("x-content-type-options"), Some("nosniff"));
  assert_eq!(post_res.headers.get("cache-control"), Some("private, no-store"));
  assert_eq!(post_res.headers.get("vary"), Some(SERVER_ISLAND_PROPS_HEADER));
  assert_eq!(post_res.headers.get("x-island"), Some("user-card"));
  let post_body = post_res.into_text().await.unwrap();
  assert!(post_body.contains("<strong>Ada</strong>"), "unexpected POST island HTML: {post_body:?}");
  assert!(post_body.contains("<span><em>VIP</em></span>"), "missing authenticated slot content: {post_body:?}");

  // 2. GET with encrypted props in x-cordis-island-props header.
  let mut hdrs = Headers::new();
  hdrs.set_str(SERVER_ISLAND_PROPS_HEADER, token);
  let get_res = srv.inject(Request::get(url).with_headers(hdrs)).await;
  assert_eq!(get_res.status, 200);
  assert_eq!(get_res.headers.get("cache-control"), Some("private, no-store"));
  assert_eq!(get_res.headers.get("vary"), Some(SERVER_ISLAND_PROPS_HEADER));
  assert_eq!(get_res.headers.get("x-island"), Some("user-card"));
  let get_body = get_res.into_text().await.unwrap();
  assert!(get_body.contains("<strong>Ada</strong>"), "unexpected GET island HTML: {get_body:?}");

  // 3. Unknown island -> 404.
  let missing = srv.inject(Request::get("/_server-islands/does-not-exist")).await;
  assert_eq!(missing.status, 404);

  // 4. Missing or tampered capability token -> 400.
  let no_tok = srv.inject(Request::get(url)).await;
  assert_eq!(no_tok.status, 400);
  let bad_tok = srv.inject(Request::post(url).with_headers(island_post_headers()).with_body(b"tampered-token".to_vec())).await;
  assert_eq!(bad_tok.status, 400);

  // 5. Oversized props exceeding registry max_props_bytes -> 413.
  let big_raw = vec![0x61u8; 256];
  let big_tok = encrypt_server_island_props(&key, "user-card", &big_raw).unwrap();
  let too_big = srv.inject(Request::post(url).with_headers(island_post_headers()).with_body(big_tok.into_bytes())).await;
  assert_eq!(too_big.status, 413);

  // 6. Disallowed HTTP method -> 405 with Allow header.
  let del = srv.inject(Request::delete(url)).await;
  assert_eq!(del.status, 405);
  assert_eq!(del.headers.get("allow"), Some("GET, HEAD, POST"));

  dispose(&ctx).await;
}

#[tokio::test]
async fn mount_server_islands_at_and_route_group_support_keyless_get_head_and_custom_meta() {
  let mut reg = ServerIslandRegistry::new();
  reg
    .register("ping", |(): (), meta| async move {
      meta.set_status(201);
      meta.insert_header("cache-control", "public, max-age=60");
      meta.insert_header("x-ping", "pong");
      Ok(h("p").text("island-pong"))
    })
    .unwrap();

  let (ctx, srv) = start_with(|_| {}).await;
  let _custom = srv.mount_server_islands_at(&ctx, "/custom-islands/", reg.clone()).unwrap();
  let _grouped = srv.group(&ctx, "/app").mount_server_islands(reg).unwrap();

  // Custom base path GET + custom ResponseMeta status & headers.
  let res = srv.inject(Request::get("/custom-islands/ping")).await;
  assert_eq!(res.status, 201);
  assert_eq!(res.headers.get("cache-control"), Some("public, max-age=60"));
  assert_eq!(res.headers.get("vary"), Some(SERVER_ISLAND_PROPS_HEADER));
  assert_eq!(res.headers.get("x-ping"), Some("pong"));
  assert_eq!(res.into_text().await.unwrap(), "<p>island-pong</p>");

  // RouteGroup mounted at /app/_server-islands/ping with HEAD strips body while preserving status/headers.
  let head_res = srv.inject(Request::head("/app/_server-islands/ping")).await;
  assert_eq!(head_res.status, 201);
  assert_eq!(head_res.headers.get("cache-control"), Some("public, max-age=60"));
  assert_eq!(head_res.headers.get("vary"), Some(SERVER_ISLAND_PROPS_HEADER));
  assert_eq!(head_res.headers.get("x-ping"), Some("pong"));
  assert_eq!(head_res.into_text().await.unwrap(), "");

  dispose(&ctx).await;
}

#[tokio::test]
async fn mount_server_islands_enforces_pre_body_404_body_limit_413_csrf_403_and_vary_merge() {
  let key = ServerIslandKey::from_bytes([0x77; 32]);
  let ring = ServerIslandKeyRing::new(key.clone());

  let mut reg = ServerIslandRegistry::new().with_keys(ring).with_max_props_bytes(128);
  let max_token_bytes = reg.max_token_bytes();
  reg
    .register("user-card", |props: CardProps, meta| async move {
      meta.insert_header("vary", "Accept-Language");
      Ok(h("div").text(props.user))
    })
    .unwrap();
  reg
    .register("public-card", |props: CardProps, meta| async move {
      meta.insert_header("cache-control", "public, max-age=60");
      Ok(h("div").text(props.user))
    })
    .unwrap();

  let (ctx, srv) = start_with(|c| c.compression.enabled = false).await;
  let _route = srv.mount_server_islands(&ctx, reg).unwrap();
  let port = srv.port();

  let shell_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key.clone());
  let shell_user = render_to_string_with_options(try_server_island("user-card", &CardProps { user: "Grace".into() }, h("span")).unwrap(), &shell_opts).await.unwrap();
  let token = extract_attr(&shell_user, "data-cordis-props").to_owned();
  let shell_pub = render_to_string_with_options(try_server_island("public-card", &CardProps { user: "Pub".into() }, h("span")).unwrap(), &shell_opts).await.unwrap();
  let pub_token = extract_attr(&shell_pub, "data-cordis-props").to_owned();

  async fn raw_exchange(port: u16, req_bytes: &[u8]) -> String {
    let mut tcp = connect_loopback(port).await;
    tcp.write_all(req_bytes).await.unwrap();
    let mut resp = Vec::new();
    timed(tcp.read_to_end(&mut resp), "read raw island response").await.unwrap();
    String::from_utf8(resp).expect("utf8 http response")
  }

  // 1. Unknown island with large Content-Length and NO body sent returns 404 immediately (pre-body).
  let r404 = raw_exchange(
    port,
    format!("POST /_server-islands/does-not-exist HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n").as_bytes(),
  )
  .await;
  assert!(r404.starts_with("HTTP/1.1 404 "), "expected pre-body 404, got: {r404:?}");

  // 2. CSRF rejections return 403 immediately before reading body (large Content-Length, no body bytes sent).
  let bad_csrf_requests = [
    format!("POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"),
    format!("POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"),
    format!(
      "POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
    ),
    format!(
      "POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nSec-Fetch-Site: same-site\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
    ),
    format!(
      "POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nOrigin: https://evil.example\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
    ),
    format!("POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nOrigin: null\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"),
  ];
  for req in &bad_csrf_requests {
    let resp = raw_exchange(port, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 403 "), "expected pre-body 403 for {req:?}, got: {resp:?}");
  }

  // 3. Body exceeding registry.max_token_bytes() returns 413 Payload Too Large at route body-limit boundary.
  let over_body = "A".repeat(max_token_bytes + 1);
  let req_413 = format!(
    "POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nSec-Fetch-Site: same-origin\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{over_body}",
    over_body.len()
  );
  let r413 = raw_exchange(port, req_413.as_bytes()).await;
  assert!(r413.starts_with("HTTP/1.1 413 "), "expected 413 at route body-limit boundary, got: {r413:?}");

  // 4. Valid same-origin POST succeeds, defaults Cache-Control: private, no-store, and merges Vary.
  let req_ok = format!(
    "POST /_server-islands/user-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nSec-Fetch-Site: same-origin\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{token}",
    token.len()
  );
  let r_ok = raw_exchange(port, req_ok.as_bytes()).await;
  assert!(r_ok.starts_with("HTTP/1.1 200 OK\r\n"), "expected 200 OK, got: {r_ok:?}");
  let r_ok_lower = r_ok.to_ascii_lowercase();
  assert!(r_ok_lower.contains("cache-control: private, no-store\r\n"), "missing default private cache-control: {r_ok:?}");
  assert!(r_ok_lower.contains("vary: accept-language, x-cordis-island-props\r\n"), "missing merged vary header: {r_ok:?}");
  assert!(r_ok.ends_with("<div>Grace</div>"), "unexpected body: {r_ok:?}");

  // 5. Explicit Cache-Control via ResponseMeta is preserved while still emitting Vary: x-cordis-island-props.
  let req_pub = format!("GET /_server-islands/public-card HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{SERVER_ISLAND_PROPS_HEADER}: {pub_token}\r\nConnection: close\r\n\r\n");
  let r_pub = raw_exchange(port, req_pub.as_bytes()).await;
  assert!(r_pub.starts_with("HTTP/1.1 200 OK\r\n"), "expected 200 OK, got: {r_pub:?}");
  let r_pub_lower = r_pub.to_ascii_lowercase();
  assert!(r_pub_lower.contains("cache-control: public, max-age=60\r\n"), "explicit cache-control must be preserved: {r_pub:?}");
  assert!(r_pub_lower.contains("vary: x-cordis-island-props\r\n"), "missing vary header on public island: {r_pub:?}");

  dispose(&ctx).await;
}

#[tokio::test]
async fn mount_server_islands_emits_per_request_nonce_and_csp_header() {
  let mut reg = ServerIslandRegistry::new().with_render_options(RenderOptions::new());
  reg.register("scripted", |(): (), _| async move { Ok(h("div").child(h("script").text("window.__ok = 1;")).child(h("p").text("hi"))) }).unwrap();

  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let _route = srv.mount_server_islands(&ctx, reg).unwrap();

  let r1 = srv.inject(Request::get("/_server-islands/scripted")).await;
  assert_eq!(r1.status, 200);
  let csp1 = r1.headers.get("content-security-policy").expect("CSP header must be present").to_owned();
  let nonce1 = csp1.split("'nonce-").nth(1).and_then(|s| s.split('\'').next()).expect("nonce in CSP").to_owned();
  assert!(!nonce1.is_empty());
  let body1 = r1.into_text().await.unwrap();
  assert!(body1.contains(&format!("<script nonce=\"{nonce1}\">")), "body1 missing matching script nonce: {body1}");

  let r2 = srv.inject(Request::get("/_server-islands/scripted")).await;
  assert_eq!(r2.status, 200);
  let csp2 = r2.headers.get("content-security-policy").expect("second CSP header").to_owned();
  let nonce2 = csp2.split("'nonce-").nth(1).and_then(|s| s.split('\'').next()).expect("second nonce").to_owned();
  assert_ne!(nonce1, nonce2, "PerRequest must generate a fresh nonce on each island request");

  dispose(&ctx).await;
}
