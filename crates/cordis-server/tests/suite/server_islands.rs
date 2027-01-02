use crate::common::{dispose, start_with};
use cordis_core::Context;
use cordis_server::{Headers, Request, Server, ServerConfig};
use cordis_ssr::{
  DEFAULT_SERVER_ISLAND_BASE_PATH, NoncePolicy, RenderOptions, SERVER_ISLAND_PROPS_HEADER, ServerIslandKey, ServerIslandKeyRing, ServerIslandRegistry, encrypt_server_island_props, h,
  render_to_string_with_options, try_server_island,
};
use serde::{Deserialize, Serialize};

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
  let post_res = srv.inject(Request::post(url).with_body(token.as_bytes().to_vec())).await;
  assert_eq!(post_res.status, 200);
  assert_eq!(post_res.headers.get("content-type"), Some("text/html; charset=utf-8"));
  assert_eq!(post_res.headers.get("x-content-type-options"), Some("nosniff"));
  assert_eq!(post_res.headers.get("cache-control"), Some("no-store"));
  assert_eq!(post_res.headers.get("x-island"), Some("user-card"));
  let post_body = post_res.into_text().await.unwrap();
  assert!(post_body.contains("<strong>Ada</strong>"), "unexpected POST island HTML: {post_body:?}");
  assert!(post_body.contains("<span><em>VIP</em></span>"), "missing authenticated slot content: {post_body:?}");

  // 2. GET with encrypted props in x-cordis-island-props header.
  let mut hdrs = Headers::new();
  hdrs.set_str(SERVER_ISLAND_PROPS_HEADER, token);
  let get_res = srv.inject(Request::get(url).with_headers(hdrs)).await;
  assert_eq!(get_res.status, 200);
  assert_eq!(get_res.headers.get("x-island"), Some("user-card"));
  let get_body = get_res.into_text().await.unwrap();
  assert!(get_body.contains("<strong>Ada</strong>"), "unexpected GET island HTML: {get_body:?}");

  // 3. Unknown island -> 404.
  let missing = srv.inject(Request::get("/_server-islands/does-not-exist")).await;
  assert_eq!(missing.status, 404);

  // 4. Missing or tampered capability token -> 400.
  let no_tok = srv.inject(Request::get(url)).await;
  assert_eq!(no_tok.status, 400);
  let bad_tok = srv.inject(Request::post(url).with_body(b"tampered-token".to_vec())).await;
  assert_eq!(bad_tok.status, 400);

  // 5. Oversized props exceeding registry max_props_bytes -> 413.
  let big_raw = vec![0x61u8; 256];
  let big_tok = encrypt_server_island_props(&key, "user-card", &big_raw).unwrap();
  let too_big = srv.inject(Request::post(url).with_body(big_tok.into_bytes())).await;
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
  assert_eq!(res.headers.get("x-ping"), Some("pong"));
  assert_eq!(res.into_text().await.unwrap(), "<p>island-pong</p>");

  // RouteGroup mounted at /app/_server-islands/ping with HEAD strips body while preserving status/headers.
  let head_res = srv.inject(Request::head("/app/_server-islands/ping")).await;
  assert_eq!(head_res.status, 201);
  assert_eq!(head_res.headers.get("x-ping"), Some("pong"));
  assert_eq!(head_res.into_text().await.unwrap(), "");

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
