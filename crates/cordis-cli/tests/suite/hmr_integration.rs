use crate::common;

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cordis_cli::builder::hmr::{
  HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrConfig, HmrError, HmrHttpControl, HmrReloadRequest, HmrReloadResponse, JS_CONTENT_TYPE, POSTCARD_CONTENT_TYPE,
  ReloadError, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr, decode_postcard, encode_postcard, is_css_path, is_forbidden_native_extension, is_wasm_path, loopback_bind_addr,
};
use cordis_core::{Component, Context, FiberOptions, FiberSnapshot};
use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmTrustPolicy};
use ntex::http::body::{Body, ResponseBody};
use ntex::util::Bytes;
use ntex::web::test::TestRequest;

use common::{PluginVersion, TempDir, build_static_plugin_wasm, build_trapping_init_plugin_wasm, extract_body_bytes, setup_local_fs, wait_watcher_ready};

fn test_loader() -> WasmPluginLoader {
  WasmPluginLoader::with_defaults().expect("create WasmPluginLoader").with_trust_policy(WasmTrustPolicy::AllowUnsigned)
}

fn write_wasm_atomic(path: &Path, bytes: &[u8]) {
  #[cfg(feature = "builder")]
  {
    cordis_cli::builder::atomic_write_wasm(path, bytes).expect("atomic_write_wasm");
  }
  #[cfg(not(feature = "builder"))]
  {
    let tmp = path.with_extension("wasm.tmp");
    std::fs::write(&tmp, bytes).expect("write temp wasm");
    std::fs::rename(&tmp, path).expect("rename temp wasm");
  }
}

async fn load_comp(loader: &WasmPluginLoader, path: &Path, man: &WasmPluginManifest, obs: Option<WasmPluginObserver>) -> Component {
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(path)),
      cordis_package_wasm::CompileOptions { manifest: Some((man).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("compile wasm");
  loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some((man).clone()), observer: obs }).expect("into_component")
}

async fn mount_comp(ctx: &Context, comp: Component) {
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount component");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
}

#[test]
fn path_helpers_and_protocol_roundtrip() {
  assert!(is_css_path("app.css"));
  assert!(is_css_path("/styles/main.CSS?t=123#top"));
  assert!(!is_css_path(".css"));
  assert!(!is_css_path("/styles/"));
  assert!(!is_css_path("plugin.wasm"));
  assert!(is_wasm_path("plugin.wasm"));
  assert!(is_forbidden_native_extension("native.so"));
  assert!(is_forbidden_native_extension("native.dll"));
  assert!(is_forbidden_native_extension("native.dylib"));
  assert!(is_forbidden_native_extension("native.node"));

  let addr = loopback_bind_addr(4321);
  assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
  assert_eq!(addr.port(), 4321);

  let err = ReloadError { phase: ReloadErrorPhase::SettleRollback, plugin_name: "demo".into(), path: "/tmp/demo.wasm".into(), message: "trapped".into(), fiber_ids: vec![7] };
  assert!(err.to_string().contains("demo"));
  assert!(err.to_string().contains("trapped"));

  let req = HmrReloadRequest { paths: vec!["/a.wasm".into()] };
  let encoded = encode_postcard(&req).expect("encode req");
  let decoded: HmrReloadRequest = decode_postcard(&encoded).expect("decode req");
  assert_eq!(decoded, req);

  let resp = HmrReloadResponse {
    results: vec![
      ReloadEvent::Connected { latest_seq: 1 },
      ReloadEvent::FullReload { reason: "lagged".into() },
      ReloadEvent::Reloaded { path: "/a.wasm".into(), plugin_name: "a".into(), replaced_fibers: 1 },
      ReloadEvent::Failed { path: "/a.wasm".into(), error: err },
      ReloadEvent::Skipped { path: "/b.wasm".into(), reason: "duplicate".into() },
      ReloadEvent::Custom { event: "app:ping".into(), payload: "ok".into() },
      ReloadEvent::CssUpdated { path: "/a.css".into(), href: "/a.css".into(), timestamp_ms: 42 },
    ],
  };
  let expected_types = ["connected", "full-reload", "reloaded", "failed", "skipped", "custom", "css-update"];
  for (ev, ty) in resp.results.iter().zip(expected_types) {
    assert_eq!(ev.event_type(), ty);
  }
  let resp_bytes = encode_postcard(&resp).expect("encode resp");
  let resp_dec: HmrReloadResponse = decode_postcard(&resp_bytes).expect("decode resp");
  assert_eq!(resp_dec, resp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_reload_compile_failure_and_settle_rollback() {
  let dir = TempDir::new("lifecycle");
  let wasm_path = dir.path().join("counter.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let v2 = encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"ev1")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  let man = WasmPluginManifest::new("counter");

  // Forbidden native extensions & non-.wasm paths are rejected on register.
  let dummy_comp = load_comp(&loader, &wasm_path, &man, None).await;
  assert!(matches!(hmr.register(dir.path().join("bad.so"), dummy_comp.clone(), man.clone(), None), Err(HmrError::ForbiddenNativeExtension(_))));
  assert!(matches!(hmr.register(dir.path().join("bad.js"), dummy_comp, man.clone(), None), Err(HmrError::Invalid(_))));

  // Register real plugin with observer and boot fiber.
  let obs1 = WasmPluginObserver::new();
  let comp1 = load_comp(&loader, &wasm_path, &man, Some(obs1.clone())).await;
  hmr.register(&wasm_path, comp1.clone(), man, Some(obs1)).unwrap();
  mount_comp(&ctx, comp1.clone()).await;
  assert_eq!(hmr.get_component(&wasm_path).unwrap().id(), comp1.id());
  let init1 = hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap();
  assert_eq!(init1.build, 1);

  // 1. Live reload to v2 succeeds and updates component + observer.
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v2, b"ev2")).unwrap();
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(
      ev,
      ReloadEvent::Reloaded {
          ref plugin_name,
          replaced_fibers: 1,
          ..
      } if plugin_name == "counter"
  ));
  let comp2 = hmr.get_component(&wasm_path).unwrap();
  assert_ne!(comp2.id(), comp1.id());
  let init2 = hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap();
  assert_eq!(init2.build, 2);

  // 2. Corrupt bytes fail in Compile phase and keep comp2 active.
  std::fs::write(&wasm_path, b"not-valid-wasm").unwrap();
  let fail_compile = hmr.reload_path(&wasm_path).await;
  assert!(matches!(fail_compile, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.get_component(&wasm_path).unwrap().id(), comp2.id());

  // 3. Trapping init() fails in SettleRollback and restores comp2.
  std::fs::write(&wasm_path, build_trapping_init_plugin_wasm()).unwrap();
  let fail_settle = hmr.reload_path(&wasm_path).await;
  assert!(matches!(
      fail_settle,
      ReloadEvent::Failed {
          error: ReloadError {
              phase: ReloadErrorPhase::SettleRollback,
              ref fiber_ids,
              ..
          },
          ..
      } if !fiber_ids.is_empty()
  ));
  assert_eq!(hmr.get_component(&wasm_path).unwrap().id(), comp2.id());

  // 4. Duplicate coalescing and unregister.
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v2, b"ev2")).unwrap();
  let pstr = wasm_path.to_string_lossy().into_owned();
  let batch = hmr.reload_paths(&[pstr.clone(), pstr]).await;
  assert_eq!(batch.len(), 2);
  assert!(matches!(batch[0], ReloadEvent::Reloaded { .. }));
  assert!(matches!(
      batch[1],
      ReloadEvent::Skipped { ref reason, .. } if reason == "duplicate"
  ));

  assert!(hmr.unregister(&wasm_path));
  assert!(!hmr.unregister(&wasm_path));
  assert!(matches!(
      hmr.reload_path(&wasm_path).await,
      ReloadEvent::Skipped { ref reason, .. } if reason == "not registered"
  ));
  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_debounces_wasm_digest_skip_and_css_updates() {
  let dir = TempDir::new("watch");
  let styles_dir = dir.path().join("styles");
  std::fs::create_dir_all(&styles_dir).unwrap();
  let wasm_path = dir.path().join("mod.wasm");
  let css_path = styles_dir.join("app.css");

  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let v2 = encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap();
  let wasm_v1 = build_static_plugin_wasm(&v1, b"e1");
  let wasm_v2 = build_static_plugin_wasm(&v2, b"e2");
  std::fs::write(&wasm_path, &wasm_v1).unwrap();
  std::fs::write(&css_path, "body { color: black; }").unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let man = WasmPluginManifest::new("watched");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).expect("dir file:// URL");
  let watcher = hmr.watch_dir(&fs, dir_url).expect("watch_dir");
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let ready_tx = std::sync::Mutex::new(Some(ready_tx));
  let _ready_unsub = watcher.on_ready(move || {
    if let Some(tx) = ready_tx.lock().unwrap().take() {
      let _ = tx.send(());
    }
  });
  tokio::time::timeout(Duration::from_secs(4), ready_rx).await.expect("watcher ready timeout").expect("watcher ready signal");

  // Modify wasm -> debounced Reloaded event.
  write_wasm_atomic(&wasm_path, &wasm_v2);
  let ev1 = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::Reloaded { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive debounced Reloaded");
  assert!(matches!(
      ev1,
      ReloadEvent::Reloaded {
          ref plugin_name,
          ..
      } if plugin_name == "watched"
  ));

  // Re-write identical bytes -> digest-unchanged Skipped event.
  write_wasm_atomic(&wasm_path, &wasm_v2);
  let ev2 = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::Skipped { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive digest-unchanged Skipped");
  assert!(matches!(
      ev2,
      ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")
  ));

  // Modify CSS -> CssUpdated event with normalized href.
  std::fs::write(&css_path, "body { color: green; }").unwrap();
  let ev3 = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::CssUpdated { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive CssUpdated");
  assert!(matches!(
      ev3,
      ReloadEvent::CssUpdated { ref href, .. } if href == "/styles/app.css"
  ));

  // Custom event validation and broadcast.
  assert!(hmr.publish_custom_event("", "x").is_err());
  assert!(hmr.publish_custom_event("bad event!", "x").is_err());
  let custom = hmr.publish_custom_event("app:ready", "ok").unwrap();
  assert!(matches!(
      custom.event,
      ReloadEvent::Custom {
          ref event,
          ref payload
      } if event == "app:ready" && payload == "ok"
  ));

  hmr.dispose();
}

async fn next_sse_chunk(resp: &mut ntex::web::HttpResponse) -> String {
  let body = resp.take_body();
  let mut stream = match body {
    ResponseBody::Body(Body::Message(b)) | ResponseBody::Other(Body::Message(b)) => b,
    other => panic!("expected streaming SSE body, got {other:?}"),
  };
  let chunk = tokio::time::timeout(Duration::from_secs(2), async {
    let mut pinned = std::pin::Pin::new(&mut stream);
    std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)).await
  })
  .await
  .expect("SSE chunk timeout")
  .expect("SSE stream ended")
  .expect("SSE chunk ok");
  String::from_utf8(chunk.to_vec()).expect("UTF-8 SSE")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_control_security_auth_client_js_reload_and_sse() {
  let dir = TempDir::new("http");
  let wasm_path = dir.path().join("svc.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"e1")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  let man = WasmPluginManifest::new("svc");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();
  assert_eq!(token.len(), 64);

  // 1. Loopback Host / Origin / Referer / Sec-Fetch-Site guards.
  for bad_host in ["evil.com:3000", "127.0.0.2:3000", "localhost@evil.com", "0.0.0.0:3000"] {
    let req = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", bad_host).to_http_request();
    assert_eq!(ctrl.handle_ntex_request(&req, Bytes::new()).await.status(), 403, "host {bad_host} must be forbidden");
  }
  let no_host = TestRequest::get().uri(HMR_CLIENT_ROUTE).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&no_host, Bytes::new()).await.status(), 403);

  let cross_site = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").header("sec-fetch-site", "cross-site").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&cross_site, Bytes::new()).await.status(), 403);

  let bad_origin = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "localhost:3000").header("origin", "https://evil.example").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&bad_origin, Bytes::new()).await.status(), 403);

  // same-site without Origin/Referer is rejected, and same-site on POST /hmr/reload is rejected.
  let ss_no_orig = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "localhost:3000").header("sec-fetch-site", "same-site").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&ss_no_orig, Bytes::new()).await.status(), 403);
  let ss_post = TestRequest::post()
    .uri(HMR_RELOAD_ROUTE)
    .header("host", "localhost:3000")
    .header("sec-fetch-site", "same-site")
    .header("origin", "http://localhost:5173")
    .header("authorization", format!("Bearer {token}"))
    .to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&ss_post, Bytes::new()).await.status(), 403);

  // 2. GET /hmr/client.js sets HttpOnly SameSite=Strict cookie with a separate read-only events token + no-store + safe client JS.
  let get_js = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "[::1]:3000").to_http_request();
  let resp_js = ctrl.handle_ntex_request(&get_js, Bytes::new()).await;
  assert_eq!(resp_js.status(), 200);
  assert_eq!(resp_js.headers().get("cache-control").unwrap(), "no-store");
  assert_eq!(resp_js.headers().get("content-type").unwrap(), JS_CONTENT_TYPE);
  let set_cookie = resp_js.headers().get("set-cookie").unwrap().to_str().unwrap();
  assert!(set_cookie.contains("HttpOnly"));
  assert!(set_cookie.contains("SameSite=Strict"));
  assert!(set_cookie.contains("Path=/hmr/events"));
  let cookie_pair = set_cookie.split(';').next().unwrap().trim();
  let events_cookie_token = cookie_pair.strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).expect("Set-Cookie must start with cordis_hmr_session=").to_owned();
  assert!(!events_cookie_token.is_empty());
  assert_ne!(events_cookie_token, token, "Set-Cookie on GET /hmr/client.js must never equal reload Bearer auth_token");
  assert!(!set_cookie.contains(&token), "Set-Cookie header must not contain reload Bearer auth_token");
  let js_body = String::from_utf8(extract_body_bytes(resp_js).to_vec()).unwrap();
  // Verify JS lexical/structural syntax: strict-mode IIFE wrapper, no unterminated strings/comments, and balanced (), {}, [].
  let trimmed_js = js_body.trim();
  assert!(trimmed_js.starts_with(";(function () {") && trimmed_js.ends_with("})()"), "client JS must be wrapped in an IIFE");
  assert!(trimmed_js.contains("'use strict'"), "client JS must enable strict mode");
  {
    let bytes = js_body.as_bytes();
    let mut stack: Vec<char> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
      match bytes[i] {
        b'\'' | b'"' | b'`' => {
          let quote = bytes[i];
          i += 1;
          let mut closed = false;
          while i < bytes.len() {
            if bytes[i] == b'\\' {
              i += 2;
              continue;
            }
            if bytes[i] == quote {
              closed = true;
              i += 1;
              break;
            }
            i += 1;
          }
          assert!(closed, "unterminated JS string literal starting with {}", quote as char);
        }
        b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
          i += 2;
          while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
          }
        }
        b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
          i += 2;
          let mut closed = false;
          while i + 1 < bytes.len() {
            if bytes[i] == b'*' && bytes[i + 1] == b'/' {
              closed = true;
              i += 2;
              break;
            }
            i += 1;
          }
          assert!(closed, "unterminated JS block comment");
        }
        b'(' | b'{' | b'[' => {
          stack.push(bytes[i] as char);
          i += 1;
        }
        b')' | b'}' | b']' => {
          let expected = match bytes[i] {
            b')' => '(',
            b'}' => '{',
            _ => '[',
          };
          assert_eq!(stack.pop(), Some(expected), "unbalanced JS delimiter `{}` at byte {i}", bytes[i] as char);
          i += 1;
        }
        _ => i += 1,
      }
    }
    assert!(stack.is_empty(), "unclosed JS delimiters remaining: {stack:?}");
  }
  // Verify public client API, custom elements, EventSource transport, reconnect backoff, SSE event handlers, full reload, and CSS swap.
  for required in [
    "window.__CORDIS_HMR_CLIENT__ = Object.freeze({ on, off, once })", "cordis-error-overlay", "cordis-hmr-status", "attachShadow({ mode: 'open' })", "customElements.define(OT, E)",
    "customElements.define(ST, S)", "reportError", "rr('/hmr/events')", "rr('/hmr/client.js')", "new EventSource(EU, { withCredentials: true })",
    "fetch(CU, { method: 'HEAD', credentials: 'include', cache: 'no-store' })", "HMR reconnecting...", "Math.min(rd * 2, 5000)", "src.onerror = function ()", "src.addEventListener('connected'",
    "src.addEventListener('failed'", "src.addEventListener('reloaded'", "src.addEventListener('skipped'", "src.addEventListener('full-reload'", "src.addEventListener('custom'",
    "src.addEventListener('css-update'", "window.location.reload()", "function swapCss(href, ts)", "link[rel=\"stylesheet\"]", "cloneNode(false)", "cordisHmrPending", "searchParams.set('t'",
    "insertBefore(nx, l.nextSibling)", "n.onload = function ()", "n.onerror = function ()",
  ] {
    assert!(js_body.contains(required), "client JS must contain `{required}`");
  }
  for forbidden in ["RegExp", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "console.", "eval(", "Function("] {
    assert!(!js_body.contains(forbidden), "client JS must not contain {forbidden}");
  }

  // 3. HEAD /hmr/client.js with loopback Origin sets CORS headers & 204, emitting only the events cookie token.
  let head_js = TestRequest::default()
    .method(ntex::http::Method::HEAD)
    .uri(HMR_CLIENT_ROUTE)
    .header("host", "127.0.0.1:3000")
    .header("origin", "http://localhost:5173")
    .header("sec-fetch-site", "same-site")
    .to_http_request();
  let resp_head = ctrl.handle_ntex_request(&head_js, Bytes::new()).await;
  assert_eq!(resp_head.status(), 204);
  assert_eq!(resp_head.headers().get("access-control-allow-origin").unwrap(), "http://localhost:5173");
  assert_eq!(resp_head.headers().get("access-control-allow-credentials").unwrap(), "true");
  let head_set_cookie = resp_head.headers().get("set-cookie").unwrap().to_str().unwrap();
  assert!(head_set_cookie.contains(&format!("{HMR_SESSION_COOKIE_NAME}={events_cookie_token}")));
  assert!(!head_set_cookie.contains(&token), "HEAD /hmr/client.js Set-Cookie must never emit reload Bearer auth_token");

  // 4. POST /hmr/reload auth, content-type, and postcard execution.
  let cookie_hdr = format!("{HMR_SESSION_COOKIE_NAME}={events_cookie_token}");
  let reload_cookie_only = TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("cookie", &cookie_hdr).header("content-type", POSTCARD_CONTENT_TYPE).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&reload_cookie_only, Bytes::new()).await.status(), 401);

  // Replaying the minted events cookie token as Authorization: Bearer on POST /hmr/reload must return 401.
  let reload_cookie_as_bearer = TestRequest::post()
    .uri(HMR_RELOAD_ROUTE)
    .header("host", "127.0.0.1:3000")
    .header("authorization", format!("Bearer {events_cookie_token}"))
    .header("content-type", POSTCARD_CONTENT_TYPE)
    .to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&reload_cookie_as_bearer, Bytes::new()).await.status(), 401);

  let reload_bad_ct =
    TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).header("content-type", "application/json").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&reload_bad_ct, Bytes::new()).await.status(), 415);

  let reload_req =
    TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).header("content-type", POSTCARD_CONTENT_TYPE).to_http_request();
  let reload_resp = ctrl.handle_ntex_request(&reload_req, Bytes::new()).await;
  assert_eq!(reload_resp.status(), 200);
  assert_eq!(reload_resp.headers().get("content-type").unwrap(), POSTCARD_CONTENT_TYPE);
  let parsed: HmrReloadResponse = decode_postcard(&extract_body_bytes(reload_resp)).unwrap();
  assert_eq!(parsed.results.len(), 1);
  assert!(matches!(parsed.results[0], ReloadEvent::Reloaded { .. }));

  // 5. GET /hmr/events requires bearer or minted events session cookie (not raw auth_token in cookie), and streams valid JSON SSE frames.
  let sse_unauth = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&sse_unauth, Bytes::new()).await.status(), 401);

  let sse_auth_token_in_cookie = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}={token}")).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&sse_auth_token_in_cookie, Bytes::new()).await.status(), 401);

  let sse_req = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", &cookie_hdr).to_http_request();
  let mut sse_resp = ctrl.handle_ntex_request(&sse_req, Bytes::new()).await;
  assert_eq!(sse_resp.status(), 200);
  assert_eq!(sse_resp.headers().get("content-type").unwrap(), SSE_CONTENT_TYPE);
  let first_frame = next_sse_chunk(&mut sse_resp).await;
  assert!(first_frame.contains("event: connected\n"));
  let data_line = first_frame.lines().find_map(|l| l.strip_prefix("data: ")).expect("SSE data line");
  let json: serde_json::Value = serde_json::from_str(data_line).expect("valid SSE JSON");
  assert_eq!(json.get("type").and_then(|v| v.as_str()), Some("connected"));
  assert!(json.get("event").and_then(|v| v.get("latest_seq")).is_some());

  // Also verify a live broadcast event (Failed with snake_case phase) serializes cleanly over SSE.
  let sse_req2 = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).to_http_request();
  let mut sse_resp2 = ctrl.handle_ntex_request(&sse_req2, Bytes::new()).await;
  let body = sse_resp2.take_body();
  let mut stream = match body {
    ResponseBody::Body(Body::Message(b)) | ResponseBody::Other(Body::Message(b)) => b,
    other => panic!("expected streaming SSE body, got {other:?}"),
  };
  let mut pinned = std::pin::Pin::new(&mut stream);
  // Drain initial connected frame.
  let _ = std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)).await;
  // Publish a compile failure event and verify SSE JSON wire format.
  hmr.publish_event(ReloadEvent::Failed {
    path: "/svc.wasm".into(),
    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: "svc".into(), path: "/svc.wasm".into(), message: "bad bytecode".into(), fiber_ids: vec![] },
  });
  let chunk = tokio::time::timeout(Duration::from_secs(2), std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx))).await.expect("failed SSE frame").expect("stream item").expect("chunk ok");
  let frame = String::from_utf8(chunk.to_vec()).unwrap();
  assert!(frame.contains("event: failed\n"));
  let data = frame.lines().find_map(|l| l.strip_prefix("data: ")).unwrap();
  let v: serde_json::Value = serde_json::from_str(data).unwrap();
  assert_eq!(v.get("type").and_then(|x| x.as_str()), Some("failed"));
  assert_eq!(v.get("event").and_then(|e| e.get("error")).and_then(|e| e.get("phase")).and_then(|x| x.as_str()), Some("compile"));
}

#[ntex::test]
async fn configure_ntex_mounts_routes_in_real_app() {
  let dir = TempDir::new("ntex-app");
  let wasm_path = dir.path().join("app.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"e1")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  let man = WasmPluginManifest::new("app");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();
  let app = ntex::web::test::init_service(ntex::web::App::new().configure(move |cfg| ctrl.clone().configure_ntex(cfg))).await;

  // GET /hmr/client.js
  let req_js = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").to_request();
  let resp_js = ntex::web::test::call_service(&app, req_js).await;
  assert_eq!(resp_js.status(), 200);
  assert_eq!(resp_js.headers().get("content-type").unwrap(), JS_CONTENT_TYPE);

  // HEAD /hmr/client.js
  let req_head = TestRequest::default().method(ntex::http::Method::HEAD).uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").to_request();
  let resp_head = ntex::web::test::call_service(&app, req_head).await;
  assert_eq!(resp_head.status(), 204);

  // GET /hmr/events
  let req_events = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).to_request();
  let resp_events = ntex::web::test::call_service(&app, req_events).await;
  assert_eq!(resp_events.status(), 200);
  assert_eq!(resp_events.headers().get("content-type").unwrap(), SSE_CONTENT_TYPE);

  // POST /hmr/reload
  let req_reload =
    TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).header("content-type", POSTCARD_CONTENT_TYPE).to_request();
  let resp_reload = ntex::web::test::call_service(&app, req_reload).await;
  assert_eq!(resp_reload.status(), 200);

  // Unknown route -> 404
  let req_unknown = TestRequest::get().uri("/hmr/does-not-exist").header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).to_request();
  let resp_unknown = ntex::web::test::call_service(&app, req_unknown).await;
  assert_eq!(resp_unknown.status(), 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_auth_headers_cookies_and_reload_status_codes() {
  let dir = TempDir::new("http-auth");
  let wasm_path = dir.path().join("auth.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"e1")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  let man = WasmPluginManifest::new("auth");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  // 1. Empty token control rejects client.js (GET/HEAD), events, and reload with 401.
  let empty_ctrl = HmrHttpControl::with_token(hmr.clone(), "");
  let req_js = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").to_http_request();
  assert_eq!(empty_ctrl.handle_ntex_request(&req_js, Bytes::new()).await.status(), 401);
  let req_js_head = TestRequest::default().method(ntex::http::Method::HEAD).uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").to_http_request();
  assert_eq!(empty_ctrl.handle_ntex_request(&req_js_head, Bytes::new()).await.status(), 401);
  let req_empty_events = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}=")).to_http_request();
  assert_eq!(empty_ctrl.handle_ntex_request(&req_empty_events, Bytes::new()).await.status(), 401);
  let req_empty_bearer = TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("authorization", "Bearer ").header("content-type", POSTCARD_CONTENT_TYPE).to_http_request();
  assert_eq!(empty_ctrl.handle_ntex_request(&req_empty_bearer, Bytes::new()).await.status(), 401);

  let ctrl = HmrHttpControl::with_token(hmr.clone(), "secret-token-123");
  let token = ctrl.auth_token();
  let resp_js = ctrl.handle_ntex_request(&req_js, Bytes::new()).await;
  assert_eq!(resp_js.status(), 200);
  let cookie_token = resp_js.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, token);

  // 2. Invalid Bearer tokens rejected (including replaying the events cookie token); case-insensitive ` bearer  ` prefix accepted.
  for bad_auth in ["Basic dXNlcjpwYXNz".to_owned(), "Bearer wrong-token".to_owned(), "Bearer".to_owned(), "Bearersecret-token-123".to_owned(), format!("Bearer {cookie_token}")] {
    let req = TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("authorization", bad_auth.as_str()).header("content-type", POSTCARD_CONTENT_TYPE).to_http_request();
    assert_eq!(ctrl.handle_ntex_request(&req, Bytes::new()).await.status(), 401, "bad auth {bad_auth:?} must return 401");
  }

  let req_ci_bearer = TestRequest::post()
    .uri(HMR_RELOAD_ROUTE)
    .header("host", "127.0.0.1:3000")
    .header("authorization", format!(" bearer  {token} "))
    .header("content-type", "application/x-postcard; charset=utf-8")
    .to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&req_ci_bearer, Bytes::new()).await.status(), 200);

  // 3. Invalid cookies (including reload Bearer token in cookie), quoted events cookie, >4096 bytes, >64 pairs.
  let req_bad_cookie = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}=wrong")).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&req_bad_cookie, Bytes::new()).await.status(), 401);

  let req_bearer_in_cookie = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}={token}")).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&req_bearer_in_cookie, Bytes::new()).await.status(), 401);

  let req_quoted_cookie = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}=\"{cookie_token}\"")).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&req_quoted_cookie, Bytes::new()).await.status(), 200);

  let overlong_cookie = format!("pad={}; {HMR_SESSION_COOKIE_NAME}={cookie_token}", "a".repeat(4100));
  let req_long_cookie = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", overlong_cookie).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&req_long_cookie, Bytes::new()).await.status(), 401);

  let mut many_pairs = (0..64).map(|i| format!("k{i}=v{i}")).collect::<Vec<_>>().join("; ");
  many_pairs.push_str(&format!("; {HMR_SESSION_COOKIE_NAME}={cookie_token}"));
  let req_many_pairs = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", many_pairs).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&req_many_pairs, Bytes::new()).await.status(), 401);

  // 4. Duplicate headers in single_hdr and per-header byte limits.
  let dup_auth = TestRequest::post()
    .uri(HMR_RELOAD_ROUTE)
    .header("host", "127.0.0.1:3000")
    .header("authorization", format!("Bearer {token}"))
    .header("authorization", format!("Bearer {token}"))
    .header("content-type", POSTCARD_CONTENT_TYPE)
    .to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&dup_auth, Bytes::new()).await.status(), 401);

  let dup_host = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").header("host", "localhost:3000").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&dup_host, Bytes::new()).await.status(), 403);

  let overlong_host = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", format!("localhost:{}", "3".repeat(130))).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&overlong_host, Bytes::new()).await.status(), 403);

  let overlong_ct = TestRequest::post()
    .uri(HMR_RELOAD_ROUTE)
    .header("host", "127.0.0.1:3000")
    .header("authorization", format!("Bearer {token}"))
    .header("content-type", format!("{POSTCARD_CONTENT_TYPE}; p={}", "x".repeat(260)))
    .to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&overlong_ct, Bytes::new()).await.status(), 415);

  // 5. POST /hmr/reload status codes: 400 invalid postcard, 404 unknown route with auth, 415 bad media type.
  let bad_postcard =
    TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).header("content-type", POSTCARD_CONTENT_TYPE).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&bad_postcard, Bytes::from_static(&[0xff, 0xff, 0xff])).await.status(), 400);

  let unknown_authed = TestRequest::post().uri("/hmr/unknown").header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&unknown_authed, Bytes::new()).await.status(), 404);

  let bad_media = TestRequest::post().uri(HMR_RELOAD_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).header("content-type", "text/plain").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&bad_media, Bytes::new()).await.status(), 415);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_security_obfuscated_ips_referer_and_sec_fetch_site() {
  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let ctrl = HmrHttpControl::new(hmr);

  // Obfuscated IPs, port 0, backslashes, userinfo prefixes in Host.
  for bad_host in ["2130706433", "0x7f000001", "[::ffff:127.0.0.1]", "[0:0:0:0:0:0:0:1]", "localhost:0", "localhost\\evil", "user@localhost:3000", "@localhost:3000"] {
    let req = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", bad_host).to_http_request();
    assert_eq!(ctrl.handle_ntex_request(&req, Bytes::new()).await.status(), 403, "host {bad_host:?} must be rejected");
  }

  // Obfuscated IPs, port 0, backslashes, userinfo, and trailing delimiters in Origin.
  for bad_origin in [
    "http://2130706433:3000", "http://0x7f000001:3000", "http://[::ffff:127.0.0.1]:3000", "http://[0:0:0:0:0:0:0:1]:3000", "http://localhost:0", "http://localhost\\evil.com",
    "http://user:pass@localhost:3000", "http://@localhost:3000", "http://localhost:3000/", "http://localhost:", "http://localhost?", "http://localhost#",
  ] {
    let req = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "localhost:3000").header("origin", bad_origin).to_http_request();
    assert_eq!(ctrl.handle_ntex_request(&req, Bytes::new()).await.status(), 403, "origin {bad_origin:?} must be rejected");
  }

  // Referer fallback accepted for sec-fetch-site: same-site when Origin is absent.
  let referer_ok =
    TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "localhost:3000").header("sec-fetch-site", "same-site").header("referer", "http://localhost:5173/app/index.html?x=1").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&referer_ok, Bytes::new()).await.status(), 200);

  // Duplicate or overlong sec-fetch-site headers rejected.
  let dup_sfs = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "localhost:3000").header("sec-fetch-site", "same-origin").header("sec-fetch-site", "same-origin").to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&dup_sfs, Bytes::new()).await.status(), 403);

  let overlong_sfs = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "localhost:3000").header("sec-fetch-site", "a".repeat(33)).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&overlong_sfs, Bytes::new()).await.status(), 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_ml_dsa_65_reload_strict_and_tamper_rejection() {
  use cordis_integrity::MlDsa65Keypair;
  use cordis_integrity::TrustStore;
  use cordis_package_wasm::{encode_wasm_envelope, sign_wasm_artifact};

  let dir = TempDir::new("signed-hmr");
  let wasm_path = dir.path().join("signed.wasm");
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);

  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let store = TrustStore::new().with_key(kp.public_key().clone());
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_store(store).with_trust_policy(WasmTrustPolicy::Strict);

  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let v2 = encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap();
  let v3 = encode_postcard(&PluginVersion { version: "v3".into(), build: 3 }).unwrap();
  let wasm_v1 = build_static_plugin_wasm(&v1, b"e1");
  let wasm_v2 = build_static_plugin_wasm(&v2, b"e2");
  let wasm_v3 = build_static_plugin_wasm(&v3, b"e3");

  let sign_to = |bytes: &[u8], out: &Path| {
    let env = sign_wasm_artifact(kp.secret_key(), bytes, Some("signed".into()), None).expect("sign wasm");
    std::fs::write(out, encode_wasm_envelope(&env).expect("encode sig")).unwrap();
  };

  std::fs::write(&wasm_path, &wasm_v1).unwrap();
  sign_to(&wasm_v1, &sig_path);

  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let man = WasmPluginManifest::new("signed");
  let obs1 = WasmPluginObserver::new();
  let compiled1 =
    loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).expect("compile signed wasm");
  let comp1 =
    loader.into_component(compiled1, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man.clone()), observer: Some(obs1.clone()) }).expect("into_component");
  hmr.register(&wasm_path, comp1.clone(), man, Some(obs1)).unwrap();
  mount_comp(&ctx, comp1.clone()).await;

  // 1. Valid signed reload (.wasm + .wasm.sig) succeeds.
  std::fs::write(&wasm_path, &wasm_v2).unwrap();
  sign_to(&wasm_v2, &sig_path);
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { replaced_fibers: 1, .. }));
  let comp2 = hmr.get_component(&wasm_path).unwrap();
  assert_ne!(comp2.id(), comp1.id());

  // 2. Tampered artifact (mismatched sig) fails in Compile phase and preserves comp2.
  std::fs::write(&wasm_path, &wasm_v3).unwrap();
  let tampered = hmr.reload_path(&wasm_path).await;
  assert!(matches!(tampered, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.get_component(&wasm_path).unwrap().id(), comp2.id());

  // 3. Uppercase .wasm.SIG sidecar change triggers watch_dir reload cleanly.
  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  // Update .wasm.sig for v3 AND touch an uppercase .wasm.SIG trigger file.
  sign_to(&wasm_v3, &sig_path);
  let upper_sig = dir.path().join("signed.wasm.SIG");
  sign_to(&wasm_v3, &upper_sig);
  let ev_sig = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::Reloaded { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive signed watch_dir reload");
  assert!(matches!(ev_sig, ReloadEvent::Reloaded { .. }));
  let comp3 = hmr.get_component(&wasm_path).unwrap();
  assert_ne!(comp3.id(), comp2.id());
  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_backpressure_lagged_and_closed() {
  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();

  let sse_req = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("authorization", format!("Bearer {token}")).to_http_request();
  let mut resp = ctrl.handle_ntex_request(&sse_req, Bytes::new()).await;
  assert_eq!(resp.status(), 200);

  let body = resp.take_body();
  let mut stream = match body {
    ResponseBody::Body(Body::Message(b)) | ResponseBody::Other(Body::Message(b)) => b,
    other => panic!("expected streaming SSE body, got {other:?}"),
  };
  let mut pinned = std::pin::Pin::new(&mut stream);

  // 1. Drain initial Connected frame.
  let first = std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)).await.expect("connected frame").expect("ok");
  assert!(String::from_utf8(first.to_vec()).unwrap().contains("event: connected\n"));

  // 2. Overflow the configured broadcast channel -> RecvError::Lagged emits FullReload.
  let burst_count = HmrConfig::default().channel_capacity + 16;
  for i in 0..burst_count {
    hmr.publish_event(ReloadEvent::Custom { event: "burst".into(), payload: i.to_string() });
  }
  let lagged_chunk = tokio::time::timeout(Duration::from_secs(2), std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)))
    .await
    .expect("lagged chunk timeout")
    .expect("lagged chunk present")
    .expect("lagged chunk ok");
  let lagged_str = String::from_utf8(lagged_chunk.to_vec()).unwrap();
  assert!(lagged_str.contains("event: full-reload\n"), "expected full-reload on lag, got: {lagged_str}");

  // 3. Drop WasmHmr & HmrHttpControl -> RecvError::Closed ends the stream.
  drop(ctrl);
  drop(hmr);
  let ended = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      match std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)).await {
        None => return true,
        Some(Ok(_)) => continue,
        Some(Err(_)) => return false,
      }
    }
  })
  .await
  .expect("stream close timeout");
  assert!(ended, "SSE stream must terminate when WasmHmr is dropped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_non_file_skip_custom_event_limits_concurrency_and_burst_debounce() {
  use cordis_fs::{Fs, FsProvider, MemoryFs};

  let dir = TempDir::new("concurrency");
  let wasm_path = dir.path().join("conc.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let v2 = encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"e1")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(80), ..Default::default() });
  let man = WasmPluginManifest::new("conc");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  // 1. publish_custom_event 128-byte name and 64 KiB payload limits.
  let max_name = "a".repeat(128);
  let over_name = "a".repeat(129);
  let max_payload = "p".repeat(64 * 1024);
  let over_payload = "p".repeat(64 * 1024 + 1);
  assert!(hmr.publish_custom_event(max_name, "ok").is_ok());
  assert!(hmr.publish_custom_event(over_name, "ok").is_err());
  assert!(hmr.publish_custom_event("app:max", max_payload).is_ok());
  assert!(hmr.publish_custom_event("app:over", over_payload).is_err());

  // 2. Non-file:// watcher emits Skipped("non-file:// URL").
  let mem_fs = Fs::new();
  let mem_provider = Arc::new(MemoryFs::new());
  let _guard = mem_fs.mount("mem:", mem_provider as Arc<dyn FsProvider>);
  let mut rx = hmr.subscribe();
  let mem_watcher = hmr.watch_dir(&mem_fs, url::Url::parse("mem:///").unwrap()).expect("watch mem://");
  wait_watcher_ready(&mem_watcher).await;
  mem_fs.write_file(url::Url::parse("mem:///plug.wasm").unwrap(), b"wasm".as_slice(), cordis_fs::WriteOptions::default()).await.expect("write mem file");
  let skipped = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let env = rx.recv().await.unwrap();
      if let ReloadEvent::Skipped { ref reason, .. } = env.event
        && reason == "non-file:// URL"
      {
        return env.event;
      }
    }
  })
  .await
  .expect("receive non-file:// skip event");
  assert!(matches!(skipped, ReloadEvent::Skipped { .. }));

  // 3. Concurrent reload_path serialization.
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v2, b"e2")).unwrap();
  let mut joins = Vec::new();
  for _ in 0..4 {
    let h = hmr.clone();
    let p = wasm_path.clone();
    joins.push(tokio::spawn(async move { h.reload_path(&p).await }));
  }
  for j in joins {
    let ev = j.await.unwrap();
    assert!(matches!(ev, ReloadEvent::Reloaded { .. }), "expected serialized Reloaded, got {ev:?}");
  }

  // 4. Burst-write debounce coalescing.
  let local_fs = setup_local_fs();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let local_watcher = hmr.watch_dir(&local_fs, dir_url).unwrap();
  wait_watcher_ready(&local_watcher).await;
  let mut burst_rx = hmr.subscribe();
  for build in 10..15u32 {
    let bytes = encode_postcard(&PluginVersion { version: format!("v{build}"), build }).unwrap();
    write_wasm_atomic(&wasm_path, &build_static_plugin_wasm(&bytes, b"eb"));
  }
  let first_reload = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = burst_rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::Reloaded { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("coalesced reload");
  assert!(matches!(first_reload, ReloadEvent::Reloaded { .. }));
  // No 5 separate reloads should fire; at most a single coalesced reload for the burst.
  let mut extra_reloads = 0usize;
  while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(200), burst_rx.recv()).await {
    if matches!(env.event, ReloadEvent::Reloaded { .. }) {
      extra_reloads += 1;
    }
  }
  assert!(extra_reloads <= 1, "burst writes should coalesce, saw {} extra reloads", extra_reloads);

  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_hmr_continuous_writes_reload_within_max_wait() {
  use std::sync::atomic::{AtomicBool, Ordering};

  let dir = TempDir::new("hmr-max-wait");
  let wasm_path = dir.path().join("plugin.wasm");
  let v0 = encode_postcard(&PluginVersion { version: "v0".into(), build: 0 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v0, b"e0")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(160), max_wait: Duration::from_millis(320), ..Default::default() });
  let man = WasmPluginManifest::new("starve-test");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  let fs = setup_local_fs();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;
  let mut rx = hmr.subscribe();

  let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
  let writer_done = Arc::new(AtomicBool::new(false));
  let writer_done_c = Arc::clone(&writer_done);
  let wasm_path_c = wasm_path.clone();
  let wasm_a = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "va".into(), build: 1 }).unwrap(), b"ea");
  let wasm_b = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "vb".into(), build: 2 }).unwrap(), b"eb");
  let writer = tokio::spawn(async move {
    // Fault-injection pacing: write every 75ms (< 160ms debounce) until max_wait (320ms)
    // triggers a reload, exiting immediately once stop_rx is signalled.
    for build in 1..=60u32 {
      if *stop_rx.borrow() {
        break;
      }
      let payload = if build % 2 == 1 { &wasm_a } else { &wasm_b };
      write_wasm_atomic(&wasm_path_c, payload);
      if tokio::time::timeout(Duration::from_millis(75), stop_rx.changed()).await.is_ok() {
        break;
      }
    }
    writer_done_c.store(true, Ordering::Release);
  });

  let reloaded_while_writing = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      match rx.recv().await {
        Ok(env) if matches!(env.event, ReloadEvent::Reloaded { .. }) => {
          return !writer_done.load(Ordering::Acquire);
        }
        Ok(_) => {}
        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
        Err(_) => return false,
      }
    }
  })
  .await
  .expect("continuous writes should trigger reload within max_wait");

  assert!(reloaded_while_writing, "expected reload to fire within max_wait while continuous writes were still active");

  let _ = stop_tx.send(true);
  writer.await.unwrap();
  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_hmr_burst_overflow_recovers_with_full_reload_and_plugin_sweep() {
  let dir = TempDir::new("hmr-overflow");
  let wasm_path = dir.path().join("plugin.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let v2 = encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"e1")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(80), max_wait: Duration::from_millis(250), max_pending: 2, channel_capacity: 4 });
  let man = WasmPluginManifest::new("overflow-test");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  let fs = setup_local_fs();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;
  let mut rx = hmr.subscribe();

  // Burst more distinct watched files than max_pending/channel_capacity and update plugin.wasm.
  for i in 0..10u32 {
    std::fs::write(dir.path().join(format!("style_{i}.css")), format!("body {{ z-index: {i}; }}")).unwrap();
  }
  write_wasm_atomic(&wasm_path, &build_static_plugin_wasm(&v2, b"e2"));

  let (saw_full_reload, saw_plugin_reloaded) = tokio::time::timeout(Duration::from_secs(5), async {
    let mut full = false;
    let mut reloaded = false;
    while !(full && reloaded) {
      match rx.recv().await {
        Ok(env) => match env.event {
          ReloadEvent::FullReload { .. } => full = true,
          ReloadEvent::Reloaded { .. } => reloaded = true,
          _ => {}
        },
        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
        Err(_) => break,
      }
    }
    (full, reloaded)
  })
  .await
  .expect("overflow recovery should complete within timeout");

  assert!(saw_full_reload, "expected ReloadEvent::FullReload on watch queue overflow");
  assert!(saw_plugin_reloaded, "expected registered .wasm plugin to reload during overflow recovery sweep");

  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_sig_sidecar_change_or_removal_forces_reverification_with_unchanged_wasm() {
  use cordis_integrity::MlDsa65Keypair;
  use cordis_integrity::TrustStore;
  use cordis_package_wasm::{encode_wasm_envelope, sign_wasm_artifact};

  let dir = TempDir::new("sig-only-reverify");
  let wasm_path = dir.path().join("plugin.wasm");
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);

  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let store = TrustStore::new().with_key(kp.public_key().clone());
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_store(store).with_trust_policy(WasmTrustPolicy::Strict);

  let payload = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let wasm_bytes = build_static_plugin_wasm(&payload, b"ev1");
  let valid_sig = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("plugin".into()), None).expect("sign wasm")).expect("encode sig");

  std::fs::write(&wasm_path, &wasm_bytes).unwrap();
  std::fs::write(&sig_path, &valid_sig).unwrap();

  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let man = WasmPluginManifest::new("plugin");
  let obs = WasmPluginObserver::new();
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).expect("compile signed wasm");
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man.clone()), observer: Some(obs.clone()) }).expect("into_component");
  hmr.register(&wasm_path, comp.clone(), man, Some(obs)).unwrap();
  mount_comp(&ctx, comp).await;

  // Seed stored digest via one explicit reload so skip_unchanged would normally skip unchanged .wasm.
  let seeded = hmr.reload_path(&wasm_path).await;
  assert!(matches!(seeded, ReloadEvent::Reloaded { .. }));

  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  // 1. Corrupting .wasm.sig while .wasm bytes remain identical must force re-verification and fail.
  let mut bad_sig = valid_sig.clone();
  if let Some(last) = bad_sig.last_mut() {
    *last ^= 0xff;
  }
  std::fs::write(&sig_path, &bad_sig).unwrap();
  let ev_corrupt = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      match env.event {
        ReloadEvent::Failed { .. } | ReloadEvent::Reloaded { .. } => return env.event,
        _ => {}
      }
    }
  })
  .await
  .expect("receive event after .wasm.sig corruption");
  assert!(matches!(ev_corrupt, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "corrupted .wasm.sig must trigger Compile failure, got: {ev_corrupt:?}");

  // 2. Removing .wasm.sig while .wasm bytes remain identical must force re-verification and fail.
  std::fs::remove_file(&sig_path).unwrap();
  let ev_removed = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      match env.event {
        ReloadEvent::Failed { .. } | ReloadEvent::Reloaded { .. } => return env.event,
        _ => {}
      }
    }
  })
  .await
  .expect("receive event after .wasm.sig removal");
  assert!(matches!(ev_removed, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "removed .wasm.sig must trigger Compile failure, got: {ev_removed:?}");

  // 3. Restoring valid .wasm.sig while .wasm bytes remain identical must bypass digest skip and reload.
  std::fs::write(&sig_path, &valid_sig).unwrap();
  let ev_restored = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      match env.event {
        ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. } => return env.event,
        _ => {}
      }
    }
  })
  .await
  .expect("receive event after restoring valid .wasm.sig");
  assert!(matches!(ev_restored, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "restoring valid .wasm.sig must force reload even with unchanged .wasm, got: {ev_restored:?}");

  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_hmr_reload_enforces_manifest_policy_overrides_digests_and_manifest_name() {
  use cordis_integrity::TrustStore;
  use cordis_integrity::{MlDsa65Keypair, blake3_hash};
  use cordis_package_wasm::{encode_wasm_envelope, sign_wasm_artifact};

  let dir = TempDir::new("strict-manifest-checks");
  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let store = TrustStore::new().with_key(kp.public_key().clone());
  let strict_loader = WasmPluginLoader::with_defaults().expect("strict loader").with_trust_store(store).with_trust_policy(WasmTrustPolicy::Strict);
  let permissive_loader = test_loader();

  let v1_bytes = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap(), b"ev1");
  let v2_bytes = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap(), b"ev2");

  // 1. Valid sidecar-signed plugin whose manifest.name differs from the .wasm filename reloads in Strict mode.
  let renamed_path = dir.path().join("artifact_file.wasm");
  let renamed_sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&renamed_path);
  let renamed_man = WasmPluginManifest::new("custom-manifest-name");
  let sig_v1 = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &v1_bytes, Some("custom-manifest-name".into()), None).expect("sign v1")).expect("encode sig v1");
  std::fs::write(&renamed_path, &v1_bytes).unwrap();
  std::fs::write(&renamed_sig_path, &sig_v1).unwrap();

  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), strict_loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let obs = WasmPluginObserver::new();
  let comp1 = load_comp(&strict_loader, &renamed_path, &renamed_man, Some(obs.clone())).await;
  hmr.register(&renamed_path, comp1.clone(), renamed_man, Some(obs)).unwrap();
  mount_comp(&ctx, comp1.clone()).await;

  let sig_v2 = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &v2_bytes, Some("custom-manifest-name".into()), None).expect("sign v2")).expect("encode sig v2");
  std::fs::write(&renamed_path, &v2_bytes).unwrap();
  std::fs::write(&renamed_sig_path, &sig_v2).unwrap();

  let reloaded = hmr.reload_path(&renamed_path).await;
  assert!(
    matches!(
        reloaded,
        ReloadEvent::Reloaded {
            ref plugin_name,
            replaced_fibers: 1,
            ..
        } if plugin_name == "custom-manifest-name"
    ),
    "strict reload with manifest.name != filename must succeed, got: {reloaded:?}"
  );
  let init2 = hmr.latest_observer(&renamed_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap();
  assert_eq!(init2.build, 2);

  // Unchanged digest via watcher must still yield ReloadEvent::Skipped in Strict mode.
  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;
  write_wasm_atomic(&renamed_path, &v2_bytes);
  let skipped = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::Skipped { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive digest-unchanged Skipped in strict mode");
  assert!(matches!(
      skipped,
      ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")
  ));
  watcher.dispose();

  // 2. Unsigned manifest with policy overrides must be rejected in Strict mode even with a valid sidecar.
  let override_path = dir.path().join("override_plugin.wasm");
  let override_sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&override_path);
  let override_sig = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &v1_bytes, Some("override_plugin".into()), None).expect("sign override")).expect("encode override sig");
  std::fs::write(&override_path, &v1_bytes).unwrap();
  std::fs::write(&override_sig_path, &override_sig).unwrap();

  let override_man = WasmPluginManifest::new("override_plugin").with_allowed_env(["CORDIS_DEMO"]);
  let override_comp = load_comp(&permissive_loader, &override_path, &override_man, None).await;
  hmr.register(&override_path, override_comp.clone(), override_man, None).unwrap();
  mount_comp(&ctx, override_comp.clone()).await;

  let override_ev = hmr.reload_path(&override_path).await;
  assert!(
    matches!(override_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }),
    "strict HMR must reject unsigned manifest with policy overrides, got: {override_ev:?}"
  );
  assert_eq!(hmr.get_component(&override_path).unwrap().id(), override_comp.id());

  // 3. expected_blake3 mismatch must be rejected on strict reload.
  let blake3_path = dir.path().join("pinned_blake3.wasm");
  let blake3_sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&blake3_path);
  let blake3_sig_v1 = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &v1_bytes, Some("pinned_blake3".into()), None).expect("sign blake3 v1")).expect("encode blake3 sig v1");
  std::fs::write(&blake3_path, &v1_bytes).unwrap();
  std::fs::write(&blake3_sig_path, &blake3_sig_v1).unwrap();

  let blake3_man = WasmPluginManifest::new("pinned_blake3").with_expected_blake3(blake3_hash(&v1_bytes).to_hex());
  let blake3_comp = load_comp(&strict_loader, &blake3_path, &blake3_man, None).await;
  hmr.register(&blake3_path, blake3_comp.clone(), blake3_man, None).unwrap();
  mount_comp(&ctx, blake3_comp.clone()).await;

  let blake3_sig_v2 = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &v2_bytes, Some("pinned_blake3".into()), None).expect("sign blake3 v2")).expect("encode blake3 sig v2");
  std::fs::write(&blake3_path, &v2_bytes).unwrap();
  std::fs::write(&blake3_sig_path, &blake3_sig_v2).unwrap();

  let blake3_ev = hmr.reload_path(&blake3_path).await;
  assert!(matches!(blake3_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "strict HMR must reject expected_blake3 mismatch, got: {blake3_ev:?}");
  assert_eq!(hmr.get_component(&blake3_path).unwrap().id(), blake3_comp.id());

  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_seeds_initial_digest_and_skips_unchanged_watch_event() {
  let dir = TempDir::new("initial-digest-skip");
  let wasm_path = dir.path().join("seeded.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let wasm_v1 = build_static_plugin_wasm(&v1, b"ev1");
  std::fs::write(&wasm_path, &wasm_v1).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let man = WasmPluginManifest::new("seeded");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  let initial_id = comp.id();
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  // Re-writing identical bytes immediately after register must skip without recompiling.
  write_wasm_atomic(&wasm_path, &wasm_v1);
  let ev = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      match env.event {
        ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. } => return env.event,
        _ => {}
      }
    }
  })
  .await
  .expect("receive event after no-op write");
  assert!(matches!(ev, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "expected digest-unchanged skip on first watch event after register, got: {ev:?}");
  assert_eq!(hmr.get_component(&wasm_path).unwrap().id(), initial_id);

  watcher.dispose();
  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_sig_unchanged_rewrite_skips_and_changed_sig_reloads() {
  use cordis_integrity::MlDsa65Keypair;
  use cordis_integrity::TrustStore;
  use cordis_package_wasm::{encode_wasm_envelope, sign_wasm_artifact};

  let dir = TempDir::new("sig-digest-dedup");
  let wasm_path = dir.path().join("signed.wasm");
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);

  let kp1 = MlDsa65Keypair::generate().expect("generate keypair 1");
  let kp2 = MlDsa65Keypair::generate().expect("generate keypair 2");
  let store = TrustStore::new().with_key(kp1.public_key().clone()).with_key(kp2.public_key().clone());
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_store(store).with_trust_policy(WasmTrustPolicy::Strict);

  let payload = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let wasm_bytes = build_static_plugin_wasm(&payload, b"ev1");
  let sig1 = encode_wasm_envelope(&sign_wasm_artifact(kp1.secret_key(), &wasm_bytes, Some("signed".into()), None).expect("sign 1")).expect("encode sig 1");
  let sig2 = encode_wasm_envelope(&sign_wasm_artifact(kp2.secret_key(), &wasm_bytes, Some("signed".into()), None).expect("sign 2")).expect("encode sig 2");
  assert_ne!(sig1, sig2);

  std::fs::write(&wasm_path, &wasm_bytes).unwrap();
  std::fs::write(&sig_path, &sig1).unwrap();

  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let man = WasmPluginManifest::new("signed");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  let initial_id = comp.id();
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  mount_comp(&ctx, comp).await;

  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  // 1. Re-writing identical .wasm.sig must skip with "digest unchanged".
  std::fs::write(&sig_path, &sig1).unwrap();
  let ev_skip = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      match env.event {
        ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. } => return env.event,
        _ => {}
      }
    }
  })
  .await
  .expect("receive event after no-op .wasm.sig write");
  assert!(matches!(ev_skip, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "unchanged .wasm.sig must skip reload, got: {ev_skip:?}");
  assert_eq!(hmr.get_component(&wasm_path).unwrap().id(), initial_id);

  // 2. Writing a different valid .wasm.sig must reload even though .wasm bytes are unchanged.
  std::fs::write(&sig_path, &sig2).unwrap();
  let ev_reload = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      match env.event {
        ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. } => return env.event,
        _ => {}
      }
    }
  })
  .await
  .expect("receive event after changed .wasm.sig write");
  assert!(matches!(ev_reload, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "changed .wasm.sig must trigger reload, got: {ev_reload:?}");
  assert_ne!(hmr.get_component(&wasm_path).unwrap().id(), initial_id);

  watcher.dispose();
  hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_skips_ignored_build_and_vcs_directories() {
  let dir = TempDir::new("watch-dir-ignores");
  std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
  std::fs::create_dir_all(dir.path().join(".git/objects")).unwrap();

  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx, loader, HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  std::fs::write(dir.path().join("target/debug/out.css"), "body { color: red; }\n").unwrap();
  std::fs::write(dir.path().join(".git/objects/out.css"), "body { color: blue; }\n").unwrap();
  std::fs::write(dir.path().join("real.css"), "body { color: green; }\n").unwrap();

  let ev = tokio::time::timeout(Duration::from_secs(4), async { rx.recv().await.unwrap().event }).await.expect("receive CssUpdated for non-ignored file");
  assert!(matches!(ev, ReloadEvent::CssUpdated { ref path, .. } if path.ends_with("real.css")), "changes under target/ and .git/ must not emit HMR events before real.css, got: {ev:?}");

  watcher.dispose();
  hmr.dispose();
}

#[cfg(feature = "template")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_reuses_primary_watcher_for_templates_without_skipped_or_ignored_dir_invalidation() {
  let dir = TempDir::new("watch-dir-template-reuse");
  let target_sub = dir.path().join("target/debug");
  std::fs::create_dir_all(&target_sub).unwrap();
  let tpl_path = dir.path().join("page.cordis");
  std::fs::write(&tpl_path, "<p>v1</p>").unwrap();

  let ctx = Context::new();
  let tpl_svc = Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()));
  tpl_svc.register_template(&tpl_path, "<p>v1</p>").expect("seed template cache");
  let _prov = ctx.provide(Arc::clone(&tpl_svc)).expect("provide TemplateService");

  let loader = test_loader();
  let hmr = WasmHmr::new(ctx, loader, HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  // 1. Changes and directory removals inside ignored target/ must not trigger template invalidation or FullReload.
  let ignored_tpl = target_sub.join("ignored.cordis");
  std::fs::write(&ignored_tpl, "<p>ignored</p>").unwrap();
  std::fs::remove_dir_all(&target_sub).unwrap();

  // 2. Editing a real .cordis template triggers FullReload and must NOT emit ReloadEvent::Skipped.
  std::fs::write(&tpl_path, "<p>v2</p>").unwrap();
  let first_ev = tokio::time::timeout(Duration::from_secs(4), async { rx.recv().await.unwrap().event }).await.expect("receive FullReload for template edit");
  assert!(matches!(first_ev, ReloadEvent::FullReload { ref reason } if reason.contains("page.cordis")), "expected FullReload for page.cordis (with target/ ignored and no Skipped), got: {first_ev:?}");

  // Confirm no trailing ReloadEvent::Skipped is emitted by the debouncer for page.cordis.
  while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await {
    assert!(!matches!(env.event, ReloadEvent::Skipped { .. }), "template edit must not emit ReloadEvent::Skipped, got: {:?}", env.event);
  }

  watcher.dispose();
  hmr.dispose();
}

#[cfg(feature = "template")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_coalesces_burst_edits_and_invalidates_deduplicated_child_realms() {
  use cordis_core::EffectOutput;
  use cordis_template::{TEMPLATE_SERVICE_NAME, TemplateConfig, TemplateService};

  let dir = TempDir::new("template-debounce-realms");
  let page_a = dir.path().join("a.cordis");
  let page_b = dir.path().join("b.cordis");
  let page_c = dir.path().join("c.cordis");
  std::fs::write(&page_a, "<p>a1</p>").unwrap();
  std::fs::write(&page_b, "<p>b1</p>").unwrap();
  std::fs::write(&page_c, "<p>c1</p>").unwrap();

  // Root context provides a TemplateService; child realms provide two distinct isolated services,
  // one duplicate sharing svc_b's cache, and one inheriting the root service.
  let root_ctx = Context::new();
  let root_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let _root_prov = root_ctx.provide(Arc::clone(&root_svc)).expect("provide root TemplateService");

  let svc_a = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let svc_b = Arc::new(TemplateService::with_config(TemplateConfig::default()));

  let realm_a_ctx = root_ctx.isolate::<TemplateService>(None);
  let svc_a_for_comp = Arc::clone(&svc_a);
  let fiber_a = realm_a_ctx
    .use_component(Component::new(move |c: Context| Ok(EffectOutput::children(vec![c.provide(Arc::clone(&svc_a_for_comp))?]))).with_provide([TEMPLATE_SERVICE_NAME]))
    .expect("mount realm A");
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);

  let realm_b_ctx = root_ctx.isolate::<TemplateService>(None);
  let svc_b_for_comp = Arc::clone(&svc_b);
  let fiber_b = realm_b_ctx
    .use_component(Component::new(move |c: Context| Ok(EffectOutput::children(vec![c.provide(Arc::clone(&svc_b_for_comp))?]))).with_provide([TEMPLATE_SERVICE_NAME]))
    .expect("mount realm B");
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let realm_b_dup_ctx = root_ctx.isolate::<TemplateService>(None);
  let svc_b_dup_for_comp = Arc::clone(&svc_b);
  let fiber_b_dup = realm_b_dup_ctx
    .use_component(Component::new(move |c: Context| Ok(EffectOutput::children(vec![c.provide(Arc::clone(&svc_b_dup_for_comp))?]))).with_provide([TEMPLATE_SERVICE_NAME]))
    .expect("mount duplicate realm B");
  assert_eq!(fiber_b_dup.settle().await, FiberSnapshot::Active);

  let fiber_inherit = root_ctx.use_component(Component::new(|_: Context| Ok(EffectOutput::children(vec![])))).expect("mount inheriting child");
  assert_eq!(fiber_inherit.settle().await, FiberSnapshot::Active);

  // Seed all three distinct caches with relative paths.
  for svc in [&root_svc, &svc_a, &svc_b] {
    svc.register_template("a.cordis", "<p>a1</p>").unwrap();
    svc.register_template("b.cordis", "<p>b1</p>").unwrap();
    svc.register_template("c.cordis", "<p>c1</p>").unwrap();
  }

  let loader = test_loader();
  let hmr = WasmHmr::new(root_ctx.clone(), loader, HmrConfig { debounce: Duration::from_millis(120), max_wait: Duration::from_millis(400), ..Default::default() });
  let fs = setup_local_fs();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();

  // Only the two distinct non-root child caches (svc_a, svc_b) should be attached;
  // fiber_b_dup (shared Arc) and fiber_inherit (root Arc) must be deduplicated.
  let attached = hmr.attach_child_template_watchers(&watcher, [fiber_a, fiber_b, fiber_b_dup, fiber_inherit]);
  assert_eq!(attached, 2, "expected exactly 2 distinct child TemplateService caches to attach");
  wait_watcher_ready(&watcher).await;

  let mut rx = hmr.subscribe();

  // Rapidly edit 3 distinct templates within the 120ms debounce window.
  std::fs::write(&page_a, "<p>a2</p>").unwrap();
  std::fs::write(&page_b, "<p>b2</p>").unwrap();
  std::fs::write(&page_c, "<p>c2</p>").unwrap();

  let first_ev = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive coalesced FullReload");
  assert!(matches!(first_ev, ReloadEvent::FullReload { .. }));

  // Coalescing check: all 3 rapid template edits across 3 attached caches must NOT emit 9 reloads;
  // drain any trailing events over 250ms and confirm at most 1 extra reload if OS split the burst.
  let mut extra_reloads = 0usize;
  while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await {
    if matches!(env.event, ReloadEvent::FullReload { .. }) {
      extra_reloads += 1;
    }
  }
  assert!(extra_reloads <= 1, "expected burst template edits across multi-realm caches to coalesce, saw {} extra FullReloads", extra_reloads);

  // Every distinct cache (root + child realm A + child realm B) must have been invalidated.
  for (label, svc) in [("root", &root_svc), ("realm_a", &svc_a), ("realm_b", &svc_b)] {
    for tpl in ["a.cordis", "b.cordis", "c.cordis"] {
      assert!(svc.get_by_path(tpl).is_none(), "expected {label} cache to invalidate {tpl}");
    }
  }

  watcher.dispose();
  hmr.dispose();
}

#[cfg(feature = "template")]
#[tokio::test]
async fn template_hmr_tracks_isolated_grouped_and_reloaded_services_via_registry() {
  use cordis_cli::runtime::config::{EnvLoadOptions, WorkerConfig};
  use cordis_cli::runtime::worker::NativeRuntime;
  use cordis_logger::LoggerService;

  let dir = TempDir::new("template-registry-hmr");
  let page = dir.path().join("page.cordis");
  std::fs::write(&page, "<p>v1</p>").unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path, r#"
- id: iso-tpl
  name: "@cordisjs/template"
  isolate:
    "std:template": true
- id: grp
  name: "@cordisjs/group"
  config:
    - id: grp-tpl
      name: "@cordisjs/template"
"#,
  )
  .unwrap();

  let logger_svc = LoggerService::new();
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    watch: true,
    env: EnvLoadOptions { no_env: true, ..Default::default() },
    ..Default::default()
  };
  let rt = NativeRuntime::boot_with_env(&cfg, &logger_svc.logger("test"), None).await.expect("boot runtime");

  let initial_svcs = rt.template_services().active_services();
  assert_eq!(initial_svcs.len(), 2, "expected both isolated and grouped TemplateService instances in registry");
  for svc in &initial_svcs {
    svc.register_template("page.cordis", "<p>v1</p>").unwrap();
  }

  let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: Duration::from_millis(60), max_wait: Duration::from_millis(200), ..Default::default() });
  hmr.bind_template_registry(rt.template_services());
  let fs = setup_local_fs();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  let mut rx = hmr.subscribe();
  std::fs::write(&page, "<p>v2</p>").unwrap();

  let ev = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive FullReload for isolated & grouped templates");
  assert!(matches!(ev, ReloadEvent::FullReload { .. }));
  for svc in &initial_svcs {
    assert!(svc.get_by_path("page.cordis").is_none(), "expected isolated/grouped cache invalidation");
  }

  // Hot-reload cordis.yml: remove old isolated + grouped template plugins and add a brand-new one.
  let old_svcs = initial_svcs;
  for svc in &old_svcs {
    svc.register_template("page.cordis", "<p>stale</p>").unwrap();
  }
  let tpl_changed = Arc::new(tokio::sync::Notify::new());
  let tpl_changed_cb = Arc::clone(&tpl_changed);
  let (_, unsub_tpl) = rt.template_services().subscribe(move |_| tpl_changed_cb.notify_waiters());
  std::fs::write(
    &cfg_path, r#"
- id: reloaded-tpl
  name: "@cordisjs/template"
  isolate:
    "std:template": reloaded
"#,
  )
  .unwrap();

  let new_svc = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let notified = tpl_changed.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      let active = rt.template_services().active_services();
      if active.len() == 1 && old_svcs.iter().all(|old| !Arc::ptr_eq(&old.cache(), &active[0].cache())) {
        return active.into_iter().next().unwrap();
      }
      notified.await;
    }
  })
  .await
  .expect("cordis.yml hot-reload must register new TemplateService and unregister old ones");
  unsub_tpl();

  new_svc.register_template("page.cordis", "<p>v2</p>").unwrap();
  while rx.try_recv().is_ok() {}

  std::fs::write(&page, "<p>v3</p>").unwrap();
  let ev2 = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("receive FullReload for newly hot-reloaded TemplateService");
  assert!(matches!(ev2, ReloadEvent::FullReload { .. }));
  assert!(new_svc.get_by_path("page.cordis").is_none(), "new TemplateService cache must invalidate");
  for old in &old_svcs {
    assert!(old.get_by_path("page.cordis").is_some(), "disposed old TemplateService cache must no longer have an active TemplateWatcher");
  }

  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}

#[cfg(feature = "template")]
#[tokio::test]
async fn template_hmr_allows_ancestor_build_and_out_dirs_while_ignoring_inner_dist() {
  use cordis_cli::runtime::config::{EnvLoadOptions, WorkerConfig};
  use cordis_cli::runtime::worker::NativeRuntime;
  use cordis_logger::LoggerService;

  let base = TempDir::new("ancestor-ignored");
  let project_dir = base.path().join("build/out/my-site");
  let pages_dir = project_dir.join("pages");
  let inner_dist = project_dir.join("dist");
  std::fs::create_dir_all(&pages_dir).unwrap();
  std::fs::create_dir_all(&inner_dist).unwrap();

  let home_tpl = pages_dir.join("home.cordis");
  let dist_tpl = inner_dist.join("generated.cordis");
  std::fs::write(&home_tpl, "<p>home1</p>").unwrap();
  std::fs::write(&dist_tpl, "<p>dist1</p>").unwrap();

  let cfg_path = project_dir.join("cordis.yml");
  std::fs::write(
    &cfg_path, r#"
- id: tpl
  name: "@cordisjs/template"
"#,
  )
  .unwrap();

  let logger_svc = LoggerService::new();
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    base_url: Some(project_dir.to_string_lossy().into_owned()),
    watch: false,
    env: EnvLoadOptions { no_env: true, ..Default::default() },
    ..Default::default()
  };
  let rt = NativeRuntime::boot_with_env(&cfg, &logger_svc.logger("test"), None).await.expect("boot runtime");
  let svc = rt.template_services().active_services().into_iter().next().expect("active template service");
  svc.register_template("pages/home.cordis", "<p>home1</p>").unwrap();

  let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: Duration::from_millis(60), max_wait: Duration::from_millis(200), ..Default::default() });
  hmr.bind_template_registry(rt.template_services());
  let fs = setup_local_fs();
  let dir_url = url::Url::from_directory_path(&project_dir).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  let mut rx = hmr.subscribe();

  // 1. Editing inside <project_root>/dist must remain ignored.
  std::fs::write(&dist_tpl, "<p>dist2</p>").unwrap();
  let dist_ev = tokio::time::timeout(Duration::from_millis(300), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return env.event;
      }
    }
  })
  .await;
  assert!(dist_ev.is_err(), "edits under <project_root>/dist must stay ignored, got {dist_ev:?}");

  // 2. Editing pages/home.cordis under ancestor build/out/my-site MUST emit FullReload.
  std::fs::write(&home_tpl, "<p>home2</p>").unwrap();
  let home_ev = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("template edit under ancestor build/out directories must emit FullReload");
  assert!(matches!(home_ev, ReloadEvent::FullReload { .. }));
  assert!(svc.get_by_path("pages/home.cordis").is_none());

  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}

#[cfg(feature = "template")]
#[tokio::test]
async fn native_runtime_ledger_out_collects_root_isolated_grouped_and_reloaded_template_ledgers() {
  use cordis_cli::runtime::config::{EnvLoadOptions, WorkerConfig};
  use cordis_cli::runtime::worker::NativeRuntime;
  use cordis_integrity::IntegrityLedger;
  use cordis_logger::LoggerService;
  use cordis_template::{TemplateConfig, TemplateService};

  let dir = TempDir::new("template-ledger-out");
  let ledger_path = dir.path().join("unified.ledger");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    r#"
- id: iso-tpl
  name: "@cordisjs/template"
  isolate:
    "std:template": true
- id: grp
  name: "@cordisjs/group"
  config:
    - id: grp-tpl
      name: "@cordisjs/template"
      isolate:
        "std:template": grp
"#,
  )
  .unwrap();

  let logger_svc = LoggerService::new();
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    watch: false,
    ledger_out: Some(ledger_path.to_string_lossy().into_owned()),
    env: EnvLoadOptions { no_env: true, ..Default::default() },
    ..Default::default()
  };
  let rt = NativeRuntime::boot_with_env(&cfg, &logger_svc.logger("test"), None).await.expect("boot runtime");

  // Provide an extra root TemplateService on rt.ctx() as well.
  let root_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let _root_prov = rt.ctx().provide(Arc::clone(&root_svc)).expect("provide root TemplateService");
  root_svc.register_template("root.cordis", "<p>root</p>").unwrap();

  let initial_svcs = rt.template_services().active_services();
  assert_eq!(initial_svcs.len(), 2);
  initial_svcs[0].register_template("iso.cordis", "<p>iso</p>").unwrap();
  initial_svcs[1].register_template("grp.cordis", "<p>grp</p>").unwrap();

  // Reload cordis.yml to replace iso-tpl with reloaded-tpl so iso-tpl's ledger is archived on dispose.
  std::fs::write(
    &cfg_path,
    r#"
- id: reloaded-tpl
  name: "@cordisjs/template"
  isolate:
    "std:template": reloaded
- id: grp
  name: "@cordisjs/group"
  config:
    - id: grp-tpl
      name: "@cordisjs/template"
      isolate:
        "std:template": grp
"#,
  )
  .unwrap();
  rt.include().refresh().await.expect("refresh cordis.yml");
  rt.include().settle().await.expect("settle cordis.yml");

  let post_reload_svcs = rt.template_services().active_services();
  assert_eq!(post_reload_svcs.len(), 2);
  let reloaded_svc = post_reload_svcs.iter().find(|s| initial_svcs.iter().all(|old| !Arc::ptr_eq(&old.cache(), &s.cache()))).expect("find newly created reloaded TemplateService");
  reloaded_svc.register_template("reloaded.cordis", "<p>reloaded</p>").unwrap();

  let expected_entries: std::collections::HashSet<_> = [
    cordis_core::lock::read(&root_svc.cache()).ledger().clone(),
    cordis_core::lock::read(&initial_svcs[0].cache()).ledger().clone(),
    cordis_core::lock::read(&initial_svcs[1].cache()).ledger().clone(),
    cordis_core::lock::read(&reloaded_svc.cache()).ledger().clone(),
  ]
  .into_iter()
  .flat_map(|l| l.iter().map(|e| (e.kind.clone(), e.payload_hash)).collect::<Vec<_>>())
  .collect();
  assert!(expected_entries.len() >= 4, "expected at least 4 distinct template ledger entries across root/iso/grp/reloaded, got {}", expected_entries.len());

  rt.shutdown().await;

  let bytes = std::fs::read(&ledger_path).expect("read unified ledger output");
  let unified = IntegrityLedger::from_postcard_verified(&bytes).expect("decode and verify unified ledger");
  let exported_entries: std::collections::HashSet<_> = unified.iter().map(|e| (e.kind.clone(), e.payload_hash)).collect();
  for entry in &expected_entries {
    assert!(exported_entries.contains(entry), "missing template ledger entry {entry:?} in unified --ledger-out");
  }
}

#[tokio::test]
async fn wasm_hmr_declarative_reload_preserves_overrides_inject_and_enforces_policies_with_rollback() {
  use std::collections::{BTreeMap, HashMap};

  use cordis_cli::runtime::include::{ComponentMap, Include, IncludeConfig};
  use cordis_fs::{Fs, LocalFs};
  use cordis_integrity::MlDsa65Keypair;
  use cordis_package_wasm::{WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmWasiPolicy, sign_wasm_artifact};
  use url::Url;

  let dir = TempDir::new("hmr-decl-reload");
  let wasm_path = dir.path().join("plug.wasm");
  let sidecar_path = dir.path().join("plug.wasm.postcard");
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"v1", b"ev1")).unwrap();
  std::fs::write(
    dir.path().join("cordis.yml"),
    r#"
- id: plug
  name: ./plug.wasm
  inject: ["std:custom"]
  events: ["ev1", "ev2"]
  config:
    mode: "ok"
"#,
  )
  .unwrap();

  let ctx = Context::new();
  let _prov = ctx.provide_named("std:custom", Arc::new(42u32)).expect("provide std:custom");
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();
  let mut preloaded = HashMap::new();
  let mut cli_man = WasmPluginManifest::new("plug");
  cli_man.allowed_events.insert("ev_cli".into());
  preloaded.insert("plug".to_owned(), cli_man.clone());

  let loader =
    WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2", "ev_cli"]);
  let icfg = IncludeConfig { path: Url::from_file_path(dir.path().join("cordis.yml")).unwrap().to_string(), wasm_manifests: preloaded, ..Default::default() };
  let inc = Include::start_with_wasm_loader(ctx.clone(), fs, icfg, ComponentMap::new(), loader.clone()).await.expect("start include");
  inc.settle().await.expect("settle include");

  let active = inc.wasm_plugins().all();
  assert_eq!(active.len(), 1);
  let p = active.into_iter().next().unwrap();
  assert!(p.reload_context.is_some(), "declarative WASM plugin must retain reload_context");
  assert!(p.component.inject_deps().contains("std:custom"));

  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  hmr.register_with_reload_context(&p.path, p.component.clone(), (*p.manifest).clone(), Some(p.observer.clone()), p.reload_context.clone()).unwrap();

  // 1. Update WASM binary and reload -> inline `events` override and `decl_inject` are preserved.
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"v2", b"ev2")).unwrap();
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { .. }), "expected Reloaded, got: {ev:?}");
  let comp_v2 = hmr.get_component(&wasm_path).unwrap();
  assert!(comp_v2.inject_deps().contains("std:custom"), "decl_inject must be preserved across HMR reload");
  let man_v2 = hmr.manifest(&wasm_path).unwrap();
  assert!(man_v2.allowed_events.contains("ev1") && man_v2.allowed_events.contains("ev2"), "inline decl events override must be preserved");

  // 2. Signed disk sidecar that disagrees with preloaded `--wasm-manifest` must fail & roll back.
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut signed_sc = WasmPluginManifest::new("plug");
  signed_sc.allowed_events.insert("ev1".into());
  let wasm_v2_bytes = std::fs::read(&wasm_path).unwrap();
  signed_sc.signature = Some(sign_wasm_artifact(kp.secret_key(), &wasm_v2_bytes, Some(signed_sc.name.clone()), Some(&signed_sc)).unwrap());
  std::fs::write(&sidecar_path, encode_postcard(&signed_sc).unwrap()).unwrap();
  let ev_signed = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev_signed, ReloadEvent::Failed { .. }), "signed sidecar mismatch must fail reload, got: {ev_signed:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().allowed_events, man_v2.allowed_events, "failed reload must preserve previous manifest");
  let _ = std::fs::remove_file(&sidecar_path);

  // 3. Reload context with config_schema rejecting `decl.config` must fail & roll back.
  let mut bad_schema_rc = p.reload_context.clone().unwrap();
  let mut schema_man = WasmPluginManifest::new("plug");
  schema_man.config_schema =
    Some(WasmConfigSchema { strict: true, fields: BTreeMap::from([("mode".into(), WasmConfigFieldSchema { field_type: WasmConfigFieldType::Int, required: true, secret: false, default: None })]) });
  bad_schema_rc.preloaded_manifest = Some(schema_man);
  hmr.register_with_reload_context(&p.path, comp_v2.clone(), (*man_v2).clone(), None, Some(bad_schema_rc)).unwrap();
  let ev_schema = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev_schema, ReloadEvent::Failed { ref error, .. } if error.message.contains("INVALID_WASM_CONFIG")), "config_schema violation must fail reload: {ev_schema:?}");

  // 4. Reload context with invalid WASI policy must fail `resolve_manifest_wasi_policy`.
  let mut bad_wasi_rc = p.reload_context.clone().unwrap();
  let mut wasi_man = WasmPluginManifest::new("plug");
  wasi_man.wasi = Some(WasmWasiPolicy { env: BTreeMap::from([("BAD=KEY".into(), "val".into())]), ..Default::default() });
  bad_wasi_rc.preloaded_manifest = Some(wasi_man);
  hmr.register_with_reload_context(&p.path, comp_v2.clone(), (*man_v2).clone(), None, Some(bad_wasi_rc)).unwrap();
  let ev_wasi = hmr.reload_path(&wasm_path).await;
  assert!(
    matches!(ev_wasi, ReloadEvent::Failed { ref error, .. } if error.message.contains("WASM_POLICY_DENIED") || error.message.contains("INVALID_WASM_MANIFEST")),
    "invalid WASI policy must fail reload: {ev_wasi:?}"
  );

  // 5. Direct `WasmHmr::register` caller (no reload_context) preserves `e.component.inject_deps()`.
  let direct_path = dir.path().join("direct.wasm");
  std::fs::write(&direct_path, build_static_plugin_wasm(b"d1", b"ev1")).unwrap();
  let direct_man = WasmPluginManifest::new("direct");
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&direct_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(direct_man.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let direct_comp =
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(direct_man.clone()), observer: None }).unwrap().with_inject(["std:custom"]);
  let direct_fiber = ctx.components().use_component_with(direct_comp.clone(), Arc::new(WasmPluginConfig::default()), FiberOptions::default()).unwrap();
  direct_fiber.settle().await;
  hmr.register(&direct_path, direct_comp, direct_man, None).unwrap();
  std::fs::write(&direct_path, build_static_plugin_wasm(b"d2", b"ev1")).unwrap();
  let ev_direct = hmr.reload_path(&direct_path).await;
  assert!(matches!(ev_direct, ReloadEvent::Reloaded { .. }), "direct register reload must succeed: {ev_direct:?}");
  assert!(hmr.get_component(&direct_path).unwrap().inject_deps().contains("std:custom"), "direct WasmHmr::register must preserve component inject_deps");

  let _ = direct_fiber.dispose().await;
  hmr.dispose();
  inc.dispose().await.unwrap();
}

#[cfg(feature = "template")]
#[tokio::test]
async fn declarative_hmr_binds_template_registry_and_deduplicates_registry_refs_ownership() {
  use cordis_cli::runtime::worker::builtin_registry::{TemplateServiceRegistry, register_builtin_components_with_wasm_loader};
  use cordis_cli::wasm_bridges::ServerRouteRegistry;
  use cordis_fs::{Fs, LocalFs};
  use cordis_logger::LoggerService;
  use cordis_template::{TemplateConfig, TemplateService};
  use url::Url;

  let dir = TempDir::new("hmr-decl-tpl-reg");
  let page = dir.path().join("page.cordis");
  std::fs::write(&page, "<p>v1</p>").unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();
  let logger_svc = LoggerService::new();
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let tpl_reg = TemplateServiceRegistry::new();
  let comps = cordis_cli::runtime::include::ComponentMap::new();
  register_builtin_components_with_wasm_loader(
    &comps,
    fs.clone(),
    logger_svc.logger("test"),
    Some(dir.path().to_path_buf()),
    None,
    ServerRouteRegistry::new(),
    false,
    Some(loader.clone()),
    None,
    Some(tpl_reg.clone()),
    #[cfg(feature = "http")]
    None,
  );

  // 1. Declarative `@cordisjs/hmr` automatically binds `TemplateServiceRegistry` without manual `bind_template_registry`.
  let hmr_comp = comps.get("@cordisjs/hmr").expect("@cordisjs/hmr registered");
  let tpl_comp = comps.get("@cordisjs/template").expect("@cordisjs/template registered");
  let hmr_fiber = ctx.use_component_with(hmr_comp, Arc::new(cordis_spec::ConfigValue::Null), FiberOptions::default()).unwrap();
  hmr_fiber.settle().await;
  let hmr = ctx.get_named::<WasmHmr>("std:hmr").expect("std:hmr service provided");

  let watcher = hmr.watch_dir(&fs, Url::from_directory_path(dir.path()).unwrap()).expect("watch_dir");
  let mut rx = hmr.subscribe();

  let tpl_fiber = ctx.use_component_with(tpl_comp, Arc::new(cordis_spec::ConfigValue::Null), FiberOptions::default()).unwrap();
  tpl_fiber.settle().await;
  let active = tpl_reg.active_services();
  assert_eq!(active.len(), 1);
  let decl_svc = Arc::clone(&active[0]);
  decl_svc.register_template("page.cordis", "<p>v1</p>").unwrap();

  std::fs::write(&page, "<p>v2</p>").unwrap();
  let ev = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return env.event;
      }
    }
  })
  .await
  .expect("declarative @cordisjs/hmr must invalidate @cordisjs/template cache on file change");
  assert!(matches!(ev, ReloadEvent::FullReload { .. }));
  assert!(decl_svc.get_by_path("page.cordis").is_none());

  // 2. Duplicate `bind_template_registry` calls are O(1) no-ops, and manual `attach_template_watcher` (0)
  //    transitions 0 -> 1 on registry add and 1 -> 0 (removing & disposing watchers) on registry remove.
  hmr.bind_template_registry(&tpl_reg);
  hmr.bind_template_registry(&tpl_reg);
  let manual_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  manual_svc.register_template("page.cordis", "<p>manual</p>").unwrap();
  hmr.attach_template_watcher(Arc::clone(&watcher), manual_svc.cache());
  let reg_id = tpl_reg.register(Arc::clone(&manual_svc));
  tpl_reg.unregister(reg_id);
  manual_svc.register_template("page.cordis", "<p>after-remove</p>").unwrap();

  // Trigger a fresh file change; `decl_svc` (still active) invalidates while removed `manual_svc` does not.
  decl_svc.register_template("page.cordis", "<p>v2</p>").unwrap();
  while rx.try_recv().is_ok() {}
  std::fs::write(&page, "<p>v3</p>").unwrap();
  tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return;
      }
    }
  })
  .await
  .expect("active declarative template service still invalidates");
  assert!(decl_svc.get_by_path("page.cordis").is_none());
  assert!(manual_svc.get_by_path("page.cordis").is_some(), "0 -> 1 -> 0 transition must remove and dispose template watcher");

  let _ = tpl_fiber.dispose().await;
  watcher.dispose();
  let _ = hmr_fiber.dispose().await;
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn dev_rebuild_sync_hmr_preserves_reload_context_overrides_confinement_and_injections() {
  use cordis_cli::builder::sync_hmr_wasm_plugins;
  use cordis_cli::runtime::include::{ComponentMap, Include, IncludeConfig};
  use cordis_fs::{Fs, LocalFs};
  use cordis_integrity::MlDsa65Keypair;
  use cordis_package_wasm::{WasmPluginManifest, WasmTrustPolicy, encode_postcard, sign_wasm_artifact};
  use std::collections::HashMap;
  use url::Url;

  let dir = TempDir::new("hmr-dev-rebuild-context");
  let wasm_path = dir.path().join("plug.wasm");
  let sidecar_path = dir.path().join("plug.wasm.postcard");
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"v1", b"ev1")).unwrap();
  std::fs::write(
    dir.path().join("cordis.yml"),
    r#"- id: plug
  name: ./plug.wasm
  inject:
    - std:custom
  events:
    - ev1
    - ev2
  config:
    mode: dev
"#,
  )
  .unwrap();

  let ctx = Context::new();
  let _prov = ctx.provide_named("std:custom", Arc::new(99u32)).expect("provide std:custom");
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();

  let mut preloaded = HashMap::new();
  let mut cli_man = WasmPluginManifest::new("plug");
  cli_man.allowed_events.insert("ev_cli".into());
  preloaded.insert("plug".to_owned(), cli_man);

  let loader =
    WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2", "ev_cli"]);
  let icfg = IncludeConfig { path: Url::from_file_path(dir.path().join("cordis.yml")).unwrap().to_string(), wasm_manifests: preloaded, ..Default::default() };
  let inc = Include::start_with_wasm_loader(ctx.clone(), fs, icfg, ComponentMap::new(), loader.clone()).await.expect("start include");
  inc.settle().await.expect("settle include");

  // Simulate dev-mode rebuild registration via `sync_hmr_wasm_plugins` on an `Hmr` instance
  // that did not yet track this plugin.
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  assert!(hmr.get_component(&wasm_path).is_none());
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert!(hmr.get_component(&wasm_path).is_some(), "sync_hmr_wasm_plugins must register newly built plugin");

  // Calling `sync_hmr_wasm_plugins` again is a no-op for already-registered plugins.
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());

  // 1. Overwrite WASM binary and reload -> inline `events` overrides and `inject` dependencies must survive.
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"v2", b"ev2")).unwrap();
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { .. }), "expected Reloaded after dev rebuild sync, got: {ev:?}");
  let comp_v2 = hmr.get_component(&wasm_path).unwrap();
  assert!(comp_v2.inject_deps().contains("std:custom"), "dev rebuild HMR registration must retain declared inject deps across reloads");
  let man_v2 = hmr.manifest(&wasm_path).unwrap();
  assert!(man_v2.allowed_events.contains("ev1") && man_v2.allowed_events.contains("ev2"), "dev rebuild HMR registration must retain inline manifest event overrides across reloads");

  // 2. Conflicting signed sidecar on disk must be rejected by the retained preloaded-manifest / sidecar confinement context.
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut signed_sc = WasmPluginManifest::new("plug");
  signed_sc.allowed_events.insert("ev1".into());
  let wasm_v2_bytes = std::fs::read(&wasm_path).unwrap();
  signed_sc.signature = Some(sign_wasm_artifact(kp.secret_key(), &wasm_v2_bytes, Some(signed_sc.name.clone()), Some(&signed_sc)).unwrap());
  std::fs::write(&sidecar_path, encode_postcard(&signed_sc).unwrap()).unwrap();
  let ev_signed = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev_signed, ReloadEvent::Failed { .. }), "retained reload context must reject conflicting signed sidecar on reload, got: {ev_signed:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().allowed_events, man_v2.allowed_events, "failed reload must preserve prior manifest");

  hmr.dispose();
  inc.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}
