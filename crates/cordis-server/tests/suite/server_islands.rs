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

fn b64url_decode_nopad(input: &str) -> Vec<u8> {
  fn val(b: u8) -> u8 {
    match b {
      b'A'..=b'Z' => b - b'A',
      b'a'..=b'z' => b - b'a' + 26,
      b'0'..=b'9' => b - b'0' + 52,
      b'-' => 62,
      b'_' => 63,
      _ => panic!("invalid base64url byte: {b}"),
    }
  }
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
  let mut i = 0;
  while i < bytes.len() {
    let rem = bytes.len() - i;
    let a = u32::from(val(bytes[i]));
    let b = u32::from(val(bytes[i + 1]));
    if rem == 2 {
      out.push(((a << 2) | (b >> 4)) as u8);
      break;
    }
    let c = u32::from(val(bytes[i + 2]));
    if rem == 3 {
      out.push(((a << 2) | (b >> 4)) as u8);
      out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
      break;
    }
    let d = u32::from(val(bytes[i + 3]));
    out.push(((a << 2) | (b >> 4)) as u8);
    out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
    out.push((((c & 0x03) << 6) | d) as u8);
    i += 4;
  }
  out
}

fn b64url_encode_nopad(data: &[u8]) -> String {
  const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
  let mut i = 0;
  while i < data.len() {
    let rem = data.len() - i;
    let b0 = data[i];
    out.push(TBL[(b0 >> 2) as usize] as char);
    if rem == 1 {
      out.push(TBL[((b0 & 0x03) << 4) as usize] as char);
      break;
    }
    let b1 = data[i + 1];
    out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
    if rem == 2 {
      out.push(TBL[((b1 & 0x0f) << 2) as usize] as char);
      break;
    }
    let b2 = data[i + 2];
    out.push(TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
    out.push(TBL[(b2 & 0x3f) as usize] as char);
    i += 3;
  }
  out
}

async fn raw_http_exchange(port: u16, req_bytes: &[u8]) -> String {
  let mut tcp = connect_loopback(port).await;
  tcp.write_all(req_bytes).await.unwrap();
  let mut resp = Vec::new();
  timed(tcp.read_to_end(&mut resp), "read raw island security response").await.unwrap();
  String::from_utf8(resp).expect("utf8 http response")
}

#[tokio::test]
async fn live_http_server_islands_enforce_aead_tag_aad_expiry_key_rotation_get_csrf_and_dual_source() {
  use cordis_ssr::{decrypt_server_island_props, encrypt_server_island_props_with_expiry};

  let primary_key = ServerIslandKey::from_bytes([0xA1; 32]);
  let fallback_key = ServerIslandKey::from_bytes([0xB2; 32]);
  let revoked_key = ServerIslandKey::from_bytes([0xC3; 32]);
  let ring = ServerIslandKeyRing::new(primary_key.clone()).with_fallback(fallback_key.clone());

  let mut reg = ServerIslandRegistry::new().with_keys(ring.clone()).with_max_props_bytes(256);
  reg.register("island-a", |props: CardProps, _| async move { Ok(h("div").text(format!("A:{}", props.user))) }).unwrap();
  reg.register("island-b", |props: CardProps, _| async move { Ok(h("div").text(format!("B:{}", props.user))) }).unwrap();

  let (ctx, srv) = start_with(|c| c.compression.enabled = false).await;
  let _route = srv.mount_server_islands(&ctx, reg).unwrap();
  let port = srv.port();

  async fn mint_token(key: &ServerIslandKey, island: &'static str, user: &str) -> String {
    let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key.clone());
    let html = render_to_string_with_options(try_server_island(island, &CardProps { user: user.into() }, h("span")).unwrap(), &opts).await.unwrap();
    extract_attr(&html, "data-cordis-props").to_owned()
  }

  let valid_tok_a = mint_token(&primary_key, "island-a", "Ada").await;
  let fallback_tok_a = mint_token(&fallback_key, "island-a", "Ada").await;
  let revoked_tok_a = mint_token(&revoked_key, "island-a", "Ada").await;
  let props_ada = decrypt_server_island_props(&ring, "island-a", &valid_tok_a, 256).unwrap();
  let expired_tok_a = encrypt_server_island_props_with_expiry(&primary_key, "island-a", &props_ada, Some(1)).unwrap();
  let future_tok_a = encrypt_server_island_props_with_expiry(&primary_key, "island-a", &props_ada, Some(u64::MAX / 2)).unwrap();
  let tok_body = mint_token(&primary_key, "island-a", "FromBody").await;
  let tok_hdr = mint_token(&primary_key, "island-a", "FromHeader").await;

  // 1. Single-bit AEAD Poly1305 tag flip must be rejected with 400 on both POST and GET.
  let mut raw_env = b64url_decode_nopad(&valid_tok_a);
  let last = raw_env.last_mut().expect("non-empty envelope");
  *last ^= 0x01;
  let flipped_tok = b64url_encode_nopad(&raw_env);
  assert_ne!(flipped_tok, valid_tok_a);

  let flipped_post = format!(
    "POST /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nSec-Fetch-Site: same-origin\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{flipped_tok}",
    flipped_tok.len()
  );
  let r_flip_post = raw_http_exchange(port, flipped_post.as_bytes()).await;
  assert!(r_flip_post.starts_with("HTTP/1.1 400 "), "single-bit AEAD tag flip on POST must return 400: {r_flip_post:?}");

  let flipped_get = format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{SERVER_ISLAND_PROPS_HEADER}: {flipped_tok}\r\nConnection: close\r\n\r\n");
  let r_flip_get = raw_http_exchange(port, flipped_get.as_bytes()).await;
  assert!(r_flip_get.starts_with("HTTP/1.1 400 "), "single-bit AEAD tag flip on GET must return 400: {r_flip_get:?}");

  // 2. Cross-island AAD substitution (island-a token submitted to island-b) must return 400 on POST and GET.
  let aad_post = format!(
    "POST /_server-islands/island-b HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nSec-Fetch-Site: same-origin\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{valid_tok_a}",
    valid_tok_a.len()
  );
  let r_aad_post = raw_http_exchange(port, aad_post.as_bytes()).await;
  assert!(r_aad_post.starts_with("HTTP/1.1 400 "), "cross-island AAD substitution on POST must return 400: {r_aad_post:?}");

  let aad_get = format!("GET /_server-islands/island-b HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n");
  let r_aad_get = raw_http_exchange(port, aad_get.as_bytes()).await;
  assert!(r_aad_get.starts_with("HTTP/1.1 400 "), "cross-island AAD substitution on GET must return 400: {r_aad_get:?}");

  // 3. Expired token replay returns 400 while valid future-expiry token succeeds with 200.
  let exp_post = format!(
    "POST /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{expired_tok_a}",
    expired_tok_a.len()
  );
  let r_exp = raw_http_exchange(port, exp_post.as_bytes()).await;
  assert!(r_exp.starts_with("HTTP/1.1 400 "), "expired token replay must return 400: {r_exp:?}");

  let fut_post = format!(
    "POST /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{future_tok_a}",
    future_tok_a.len()
  );
  let r_fut = raw_http_exchange(port, fut_post.as_bytes()).await;
  assert!(r_fut.starts_with("HTTP/1.1 200 OK\r\n") && r_fut.ends_with("<div>A:Ada</div>"), "future-expiry token must succeed: {r_fut:?}");

  // 4. ServerIslandKeyRing rotation: primary & fallback succeed, revoked key rejected with 400.
  let fb_get = format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{SERVER_ISLAND_PROPS_HEADER}: {fallback_tok_a}\r\nConnection: close\r\n\r\n");
  let r_fb = raw_http_exchange(port, fb_get.as_bytes()).await;
  assert!(r_fb.starts_with("HTTP/1.1 200 OK\r\n") && r_fb.ends_with("<div>A:Ada</div>"), "fallback key in ring must decrypt: {r_fb:?}");

  let rev_get = format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{SERVER_ISLAND_PROPS_HEADER}: {revoked_tok_a}\r\nConnection: close\r\n\r\n");
  let r_rev = raw_http_exchange(port, rev_get.as_bytes()).await;
  assert!(r_rev.starts_with("HTTP/1.1 400 "), "revoked key not in ring must return 400: {r_rev:?}");

  // 5. GET and HEAD cross-site Sec-Fetch-Site and Origin headers must return 403; same-origin succeeds.
  let bad_get_head = [
    format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"),
    format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-site\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"),
    format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"),
    format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"),
    format!("HEAD /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"),
    format!("HEAD /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"),
  ];
  for req in &bad_get_head {
    let resp = raw_http_exchange(port, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 403 "), "cross-site GET/HEAD must return 403 for {req:?}, got: {resp:?}");
  }

  let ok_get = format!(
    "GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nOrigin: http://127.0.0.1:{port}\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"
  );
  let r_ok_get = raw_http_exchange(port, ok_get.as_bytes()).await;
  assert!(r_ok_get.starts_with("HTTP/1.1 200 OK\r\n") && r_ok_get.ends_with("<div>A:Ada</div>"), "same-origin GET must succeed: {r_ok_get:?}");

  let ok_head = format!(
    "HEAD /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nOrigin: http://127.0.0.1:{port}\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n"
  );
  let r_ok_head = raw_http_exchange(port, ok_head.as_bytes()).await;
  assert!(r_ok_head.starts_with("HTTP/1.1 200 OK\r\n") && r_ok_head.ends_with("\r\n\r\n"), "same-origin HEAD must return 200 with empty body: {r_ok_head:?}");

  // 6. Dual-source POST precedence: body wins over x-cordis-island-props header; empty body falls back to header;
  //    tampered body fails with 400 instead of silently falling back to a valid header.
  let dual_both = format!(
    "POST /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\n{SERVER_ISLAND_PROPS_HEADER}: {tok_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tok_body}",
    tok_body.len()
  );
  let r_dual_both = raw_http_exchange(port, dual_both.as_bytes()).await;
  assert!(r_dual_both.starts_with("HTTP/1.1 200 OK\r\n") && r_dual_both.ends_with("<div>A:FromBody</div>"), "POST body must take precedence over header: {r_dual_both:?}");

  let dual_empty_body = format!(
    "POST /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\n{SERVER_ISLAND_PROPS_HEADER}: {tok_hdr}\r\nContent-Length: 3\r\nConnection: close\r\n\r\n   "
  );
  let r_dual_fb = raw_http_exchange(port, dual_empty_body.as_bytes()).await;
  assert!(r_dual_fb.starts_with("HTTP/1.1 200 OK\r\n") && r_dual_fb.ends_with("<div>A:FromHeader</div>"), "whitespace POST body must fall back to header: {r_dual_fb:?}");

  let dual_bad_body = format!(
    "POST /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-cordis-island\r\n{SERVER_ISLAND_PROPS_HEADER}: {tok_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{flipped_tok}",
    flipped_tok.len()
  );
  let r_dual_bad = raw_http_exchange(port, dual_bad_body.as_bytes()).await;
  assert!(r_dual_bad.starts_with("HTTP/1.1 400 "), "tampered POST body must fail with 400 even when header is valid: {r_dual_bad:?}");

  dispose(&ctx).await;

  // 7. Key revocation: once fallback_key is removed from the ring, old fallback tokens are rejected while primary still works.
  let mut reg_rotated = ServerIslandRegistry::new().with_keys(ServerIslandKeyRing::new(primary_key)).with_max_props_bytes(256);
  reg_rotated.register("island-a", |props: CardProps, _| async move { Ok(h("div").text(format!("A:{}", props.user))) }).unwrap();
  let (ctx2, srv2) = start_with(|c| c.compression.enabled = false).await;
  let _route2 = srv2.mount_server_islands(&ctx2, reg_rotated).unwrap();
  let port2 = srv2.port();

  let r_old_rejected =
    raw_http_exchange(port2, format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\n{SERVER_ISLAND_PROPS_HEADER}: {fallback_tok_a}\r\nConnection: close\r\n\r\n").as_bytes())
      .await;
  assert!(r_old_rejected.starts_with("HTTP/1.1 400 "), "revoked fallback key must be rejected with 400: {r_old_rejected:?}");

  let r_new_ok =
    raw_http_exchange(port2, format!("GET /_server-islands/island-a HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\n{SERVER_ISLAND_PROPS_HEADER}: {valid_tok_a}\r\nConnection: close\r\n\r\n").as_bytes()).await;
  assert!(r_new_ok.starts_with("HTTP/1.1 200 OK\r\n") && r_new_ok.ends_with("<div>A:Ada</div>"), "primary key must still succeed after fallback revocation: {r_new_ok:?}");

  dispose(&ctx2).await;
}

#[tokio::test]
async fn server_islands_enforce_rfc6454_scheme_and_proxy_aware_origin() {
  use cordis_server::middleware::forwarded::TrustProxyConfig;
  use std::net::IpAddr;

  let mut reg = ServerIslandRegistry::new();
  reg.register("ping", |(): (), _| async move { Ok(h("p").text("pong")) }).unwrap();

  let ctx = Context::new();
  let cfg = ServerConfig { trust_proxy: TrustProxyConfig::Ranges(vec!["loopback".into()]), ..Default::default() };
  let srv = Server::new_in_memory(&ctx, cfg).unwrap();
  let _route = srv.mount_server_islands(&ctx, reg).unwrap();

  // 1. HTTP request with https:// Origin must be rejected (403).
  let r_mismatch = srv.inject(Request::post("/_server-islands/ping").with_headers(island_post_headers()).with_header("host", "app.example").with_header("origin", "https://app.example")).await;
  assert_eq!(r_mismatch.status, 403);

  // 2. HTTPS request with matching https:// Origin succeeds (200).
  let r_tls_ok =
    srv.inject(Request::post("/_server-islands/ping").with_tls(true).with_headers(island_post_headers()).with_header("host", "app.example").with_header("origin", "https://app.example")).await;
  assert_eq!(r_tls_ok.status, 200);

  // 3. Trusted proxy X-Forwarded-Proto + X-Forwarded-Host governs same-origin comparison.
  let loopback: IpAddr = "127.0.0.1".parse().unwrap();
  let r_proxy_ok = srv
    .inject(
      Request::post("/_server-islands/ping")
        .with_remote_ip(loopback)
        .with_headers(island_post_headers())
        .with_header("host", "internal.local:8080")
        .with_header("x-forwarded-proto", "https")
        .with_header("x-forwarded-host", "public.example")
        .with_header("origin", "https://public.example"),
    )
    .await;
  assert_eq!(r_proxy_ok.status, 200);

  let r_proxy_bad = srv
    .inject(
      Request::post("/_server-islands/ping")
        .with_remote_ip(loopback)
        .with_headers(island_post_headers())
        .with_header("host", "internal.local:8080")
        .with_header("x-forwarded-proto", "https")
        .with_header("x-forwarded-host", "public.example")
        .with_header("origin", "http://public.example"),
    )
    .await;
  assert_eq!(r_proxy_bad.status, 403);

  dispose(&ctx).await;
}
