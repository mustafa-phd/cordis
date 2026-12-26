#![allow(unused_imports)]

#[cfg(feature = "builder")]
use crate::common::dev_opts;
#[cfg(feature = "hmr")]
use crate::common::{
  HmrTestClient, PluginVersion, SseBodyStream, allow_unsigned_wasm_loader as test_loader, build_trapping_init_plugin_wasm, extract_body_bytes, next_hmr_event, next_sse_chunk, setup_local_fs,
  strict_wasm_loader, wait_watcher_ready, write_signed_wasm,
};
use crate::common::{TestProject, build_static_plugin_wasm, cfg_val, doctor_opts, no_env_opts};
#[cfg(all(feature = "hmr", feature = "builder"))]
use cordis_cli::sync_hmr_wasm_plugins;
#[cfg(feature = "server")]
use cordis_cli::wasm_bridges::ServerRouteRegistry;
#[cfg(feature = "ssr")]
use cordis_cli::wasm_bridges::ssr::{MAX_COLLECTED_HEAD_BYTES, MAX_COLLECTED_HEAD_ELEMENTS, MAX_GLOBAL_HEAD_HOOKS, MAX_GLOBAL_SLOT_PROVIDERS};
#[cfg(feature = "ssr")]
use cordis_cli::wasm_bridges::{SsrBridge, ssr_rpc_service};
use cordis_cli::wasm_bridges::{WasmFsScope, fs_rpc_service};
#[cfg(feature = "builder")]
use cordis_cli::{BuildRunOptions, DevOptions, run_dev};
use cordis_cli::{CheckStatus, ComponentMap, DoctorOptions, Include, IncludeConfig, WorkerConfig, build_dependency_graph_from_value, parse_fs_intercept, parse_yaml, run_check, run_doctor};
#[cfg(feature = "hmr")]
use cordis_cli::{
  HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrConfig, HmrError, HmrHttpControl, HmrReloadRequest, HmrReloadResponse, JS_CONTENT_TYPE, POSTCARD_CONTENT_TYPE,
  ReloadError, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr, decode_postcard, is_css_path, is_forbidden_native_extension, is_wasm_path, loopback_bind_addr,
};
#[cfg(feature = "template")]
use cordis_cli::{TemplateServiceRegistry, register_builtin_components_with_wasm_loader};
use cordis_core::{Component, Context, EffectOutput, FiberOptions, FiberSnapshot};
use cordis_fs::{Fs, FsPermissionSet, FsProvider, LocalFs, MemoryFs};
use cordis_integrity::{IntegrityLedger, MlDsa65Keypair, TrustStore, blake3_hash};
use cordis_logger::LoggerService;
use cordis_package_sdk::fs::{RemoveRequest as FsRemoveRequest, RenameRequest as FsRenameRequest};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::{
  FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterSlotProviderRequest, RenderFragmentRequest, RenderFragmentResponse,
  SlotProviderSource, UnregisterSlotProviderRequest,
};
use cordis_package_wasm::{
  WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmPluginConfig, WasmPluginHandleSlot, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits,
  WasmRpcCallerContext, WasmTrustPolicy, WasmWasiPolicy, encode_postcard, encode_wasm_envelope, sign_wasm_artifact,
};
use cordis_spec::ConfigValue;
#[cfg(feature = "template")]
use cordis_template::{TEMPLATE_SERVICE_NAME, TemplateConfig, TemplateService};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use url::Url;

#[cfg(feature = "hmr")]
fn write_wasm_atomic(path: &Path, bytes: &[u8]) {
  #[cfg(feature = "builder")]
  {
    cordis_cli::atomic_write_wasm(path, bytes).expect("atomic_write_wasm");
  }
  #[cfg(not(feature = "builder"))]
  {
    let tmp = path.with_extension("wasm.tmp");
    std::fs::write(&tmp, bytes).expect("write temp wasm");
    std::fs::rename(&tmp, path).expect("rename temp wasm");
  }
}

#[cfg(feature = "hmr")]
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

#[cfg(feature = "hmr")]
async fn mount_comp(ctx: &Context, comp: Component) {
  let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount component");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
}

#[cfg(feature = "hmr")]
fn v_bytes(version: &str, build: u32, ev: &[u8]) -> Vec<u8> {
  build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: version.into(), build }).unwrap(), ev)
}

#[cfg(feature = "hmr")]
async fn watch_ready(hmr: &WasmHmr, dir: &Path) -> (cordis_fs::Fs, Arc<cordis_fs::Watcher>) {
  let fs = setup_local_fs();
  let watcher = hmr.watch_dir(&fs, url::Url::from_directory_path(dir).expect("dir file:// URL")).expect("watch_dir");
  wait_watcher_ready(&watcher).await;
  (fs, watcher)
}

#[cfg(feature = "hmr")]
async fn setup_hmr_plugin(tag: &str, file: &str, name: &str, cfg: HmrConfig, bytes: &[u8], obs: Option<WasmPluginObserver>) -> (TestProject, std::path::PathBuf, Context, WasmPluginLoader, WasmHmr) {
  let dir = TestProject::new(tag);
  let wasm_path = dir.path().join(file);
  std::fs::write(&wasm_path, bytes).unwrap();
  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), cfg);
  let man = WasmPluginManifest::new(name);
  let comp = load_comp(&loader, &wasm_path, &man, obs.clone()).await;
  hmr.register(&wasm_path, comp.clone(), man, obs).unwrap();
  mount_comp(&ctx, comp).await;
  (dir, wasm_path, ctx, loader, hmr)
}

#[cfg(feature = "hmr")]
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

#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_reload_compile_failure_and_settle_rollback, async {
  let dir = TestProject::new("lifecycle");
  let wasm_path = dir.path().join("counter.wasm");
  let v1 = encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap();
  let v2 = encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap();
  std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"ev1")).unwrap();

  let (ctx, loader, hmr) = crate::common::hmr_unsigned_harness();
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
  let gen1 = hmr.component_generation(&wasm_path).unwrap();
  assert_eq!(gen1, 1);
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
  let gen2 = hmr.component_generation(&wasm_path).unwrap();
  assert_ne!(gen2, gen1);
  let init2 = hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap();
  assert_eq!(init2.build, 2);

  // 2. Corrupt bytes fail in Compile phase and keep comp2 active.
  std::fs::write(&wasm_path, b"not-valid-wasm").unwrap();
  let fail_compile = hmr.reload_path(&wasm_path).await;
  assert!(matches!(fail_compile, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);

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
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);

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
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(watch_dir_debounces_wasm_digest_skip_and_css_updates, async {
  let wasm_v1 = v_bytes("v1", 1, b"e1");
  let wasm_v2 = v_bytes("v2", 2, b"e2");
  let (dir, wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin("watch", "mod.wasm", "watched", HmrConfig { debounce: Duration::from_millis(30), ..Default::default() }, &wasm_v1, None).await;
  let initial_gen = hmr.component_generation(&wasm_path).unwrap();
  let styles_dir = dir.path().join("styles");
  std::fs::create_dir_all(&styles_dir).unwrap();
  let css_path = styles_dir.join("app.css");
  std::fs::write(&css_path, "body { color: black; }").unwrap();

  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;

  // Re-writing identical bytes immediately after register must skip without recompiling.
  write_wasm_atomic(&wasm_path, &wasm_v1);
  let ev0 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev0, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "expected digest-unchanged skip after register, got: {ev0:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);

  // Modify wasm -> debounced Reloaded event.
  write_wasm_atomic(&wasm_path, &wasm_v2);
  let ev1 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev1, ReloadEvent::Reloaded { ref plugin_name, .. } if plugin_name == "watched"));

  // Re-write identical bytes -> digest-unchanged Skipped event.
  write_wasm_atomic(&wasm_path, &wasm_v2);
  let ev2 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. })).await;
  assert!(matches!(ev2, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")));

  // Modify CSS -> CssUpdated event with normalized href.
  std::fs::write(&css_path, "body { color: green; }").unwrap();
  let ev3 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::CssUpdated { .. })).await;
  assert!(matches!(ev3, ReloadEvent::CssUpdated { ref href, .. } if href == "/styles/app.css"));

  // Custom event validation and broadcast.
  crate::common::assert_err_contains(hmr.publish_custom_event("", "x"), "invalid custom event");
  crate::common::assert_err_contains(hmr.publish_custom_event("bad event!", "x"), "invalid custom event");
  let custom = hmr.publish_custom_event("app:ready", "ok").unwrap();
  assert!(matches!(custom.event, ReloadEvent::Custom { ref event, ref payload } if event == "app:ready" && payload == "ok"));
  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(http_control_security_auth_client_js_reload_and_sse, async {
  let (_dir, _wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin("http", "svc.wasm", "svc", HmrConfig::default(), &v_bytes("v1", 1, b"e1"), None).await;

  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();
  assert_eq!(token.len(), 64);
  let client = HmrTestClient::new(&ctrl);
  let bearer = format!("Bearer {token}");

  // 1. Loopback Host / Origin / Referer / Sec-Fetch-Site guards.
  for bad_host in ["evil.com:3000", "127.0.0.2:3000", "localhost@evil.com", "0.0.0.0:3000"] {
    assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", bad_host)], &[]).await.status, 403, "host {bad_host} must be forbidden");
  }
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000"), ("sec-fetch-site", "cross-site")], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("origin", "https://evil.example")], &[]).await.status, 403);

  // same-site without Origin/Referer is rejected, and same-site on POST /hmr/reload is rejected.
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-site")], &[]).await.status, 403);
  assert_eq!(
    client.send("POST", HMR_RELOAD_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-site"), ("origin", "http://localhost:5173"), ("authorization", &bearer)], &[]).await.status,
    403
  );

  // 2. GET /hmr/client.js sets HttpOnly SameSite=Strict cookie with a separate read-only events token + no-store + safe client JS.
  let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "[::1]:3000")], &[]).await;
  assert_eq!(resp_js.status, 200);
  assert_eq!(resp_js.headers.get("cache-control").unwrap(), "no-store");
  assert_eq!(resp_js.headers.get("content-type").unwrap(), JS_CONTENT_TYPE);
  let set_cookie = resp_js.headers.get("set-cookie").unwrap();
  assert!(set_cookie.contains("HttpOnly"));
  assert!(set_cookie.contains("SameSite=Strict"));
  assert!(set_cookie.contains("Path=/hmr/events"));
  let cookie_pair = set_cookie.split(';').next().unwrap().trim();
  let events_cookie_token = cookie_pair.strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).expect("Set-Cookie must start with cordis_hmr_session=").to_owned();
  assert!(!events_cookie_token.is_empty());
  assert_ne!(events_cookie_token, token, "Set-Cookie on GET /hmr/client.js must never equal reload Bearer auth_token");
  assert!(!set_cookie.contains(&token), "Set-Cookie header must not contain reload Bearer auth_token");
  let js_body = String::from_utf8(extract_body_bytes(resp_js)).unwrap();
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
  let resp_head = client.send("HEAD", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000"), ("origin", "http://localhost:5173"), ("sec-fetch-site", "same-site")], &[]).await;
  assert_eq!(resp_head.status, 204);
  assert_eq!(resp_head.headers.get("access-control-allow-origin").unwrap(), "http://localhost:5173");
  assert_eq!(resp_head.headers.get("access-control-allow-credentials").unwrap(), "true");
  let head_set_cookie = resp_head.headers.get("set-cookie").unwrap();
  assert!(head_set_cookie.contains(&format!("{HMR_SESSION_COOKIE_NAME}={events_cookie_token}")));
  assert!(!head_set_cookie.contains(&token), "HEAD /hmr/client.js Set-Cookie must never emit reload Bearer auth_token");

  // 4. POST /hmr/reload auth, content-type, and postcard execution.
  let cookie_hdr = format!("{HMR_SESSION_COOKIE_NAME}={events_cookie_token}");
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &cookie_hdr), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status, 401);

  // Replaying the minted events cookie token as Authorization: Bearer on POST /hmr/reload must return 401.
  let cookie_as_bearer = format!("Bearer {events_cookie_token}");
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &cookie_as_bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status, 401);

  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", "application/json")], &[]).await.status, 415);

  let reload_resp = client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await;
  assert_eq!(reload_resp.status, 200);
  assert_eq!(reload_resp.headers.get("content-type").unwrap(), POSTCARD_CONTENT_TYPE);
  let parsed: HmrReloadResponse = decode_postcard(&extract_body_bytes(reload_resp)).unwrap();
  assert_eq!(parsed.results.len(), 1);
  assert!(matches!(parsed.results[0], ReloadEvent::Reloaded { .. }));

  // 5. GET /hmr/events requires bearer or minted events session cookie (not raw auth_token in cookie), and streams valid JSON SSE frames.
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await.status, 401);

  let raw_token_cookie = format!("{HMR_SESSION_COOKIE_NAME}={token}");
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &raw_token_cookie)], &[]).await.status, 401);

  let mut sse_resp = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &cookie_hdr)], &[]).await;
  assert_eq!(sse_resp.status, 200);
  assert_eq!(sse_resp.headers.get("content-type").unwrap(), SSE_CONTENT_TYPE);
  let first_frame = next_sse_chunk(&mut sse_resp).await;
  assert!(first_frame.contains("event: connected\n"));
  let data_line = first_frame.lines().find_map(|l| l.strip_prefix("data: ")).expect("SSE data line");
  let json: serde_json::Value = serde_json::from_str(data_line).expect("valid SSE JSON");
  assert_eq!(json.get("type").and_then(|v| v.as_str()), Some("connected"));
  assert!(json.get("event").and_then(|v| v.get("latest_seq")).is_some());

  // Also verify a live broadcast event (Failed with snake_case phase) serializes cleanly over SSE.
  let mut sse_resp2 = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await;
  let mut sse = SseBodyStream::from_response(&mut sse_resp2);
  // Drain initial connected frame.
  let _ = sse.next_chunk().await;
  // Publish a compile failure event and verify SSE JSON wire format.
  hmr.publish_event(ReloadEvent::Failed {
    path: "/svc.wasm".into(),
    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: "svc".into(), path: "/svc.wasm".into(), message: "bad bytecode".into(), fiber_ids: vec![] },
  });
  let frame = sse.next_chunk().await;
  assert!(frame.contains("event: failed\n"));
  let data = frame.lines().find_map(|l| l.strip_prefix("data: ")).unwrap();
  let v: serde_json::Value = serde_json::from_str(data).unwrap();
  assert_eq!(v.get("type").and_then(|x| x.as_str()), Some("failed"));
  assert_eq!(v.get("event").and_then(|e| e.get("error")).and_then(|e| e.get("phase")).and_then(|x| x.as_str()), Some("compile"));
  // 6. Unknown route -> 404, obfuscated IPs, Referer fallback, duplicate/overlong Sec-Fetch-Site.
  assert_eq!(client.send("GET", "/hmr/does-not-exist", &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await.status, 404);
  for bad_host in ["2130706433", "0x7f000001", "[::ffff:127.0.0.1]", "[0:0:0:0:0:0:0:1]", "localhost:0", "localhost\\evil", "user@localhost:3000", "@localhost:3000"] {
    assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", bad_host)], &[]).await.status, 403, "host {bad_host:?} must be rejected");
  }
  for bad_origin in [
    "http://2130706433:3000", "http://0x7f000001:3000", "http://[::ffff:127.0.0.1]:3000", "http://[0:0:0:0:0:0:0:1]:3000", "http://localhost:0", "http://localhost\\evil.com",
    "http://user:pass@localhost:3000", "http://@localhost:3000", "http://localhost:3000/", "http://localhost:", "http://localhost?", "http://localhost#",
  ] {
    assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("origin", bad_origin)], &[]).await.status, 403, "origin {bad_origin:?} must be rejected");
  }
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-site"), ("referer", "http://localhost:5173/app/index.html?x=1")], &[]).await.status, 200);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-origin"), ("sec-fetch-site", "same-origin")], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", &"a".repeat(33))], &[]).await.status, 403);
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(http_auth_headers_cookies_and_reload_status_codes, async {
  let (_dir, _wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin("http-auth", "auth.wasm", "auth", HmrConfig::default(), &v_bytes("v1", 1, b"e1"), None).await;

  // 1. Empty token control rejects client.js (GET/HEAD), events, and reload with 401.
  let empty_ctrl = HmrHttpControl::with_token(hmr.clone(), "");
  let empty_client = HmrTestClient::new(&empty_ctrl);
  assert_eq!(empty_client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await.status, 401);
  assert_eq!(empty_client.send("HEAD", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await.status, 401);
  let empty_cookie = format!("{HMR_SESSION_COOKIE_NAME}=");
  assert_eq!(empty_client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &empty_cookie)], &[]).await.status, 401);
  assert_eq!(empty_client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", "Bearer "), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status, 401);

  let ctrl = HmrHttpControl::with_token(hmr.clone(), "secret-token-123");
  let token = ctrl.auth_token();
  let bearer = format!("Bearer {token}");
  let client = HmrTestClient::new(&ctrl);
  let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await;
  assert_eq!(resp_js.status, 200);
  let cookie_token = resp_js.headers.get("set-cookie").unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, token);

  // 2. Invalid Bearer tokens rejected (including replaying the events cookie token); case-insensitive ` bearer  ` prefix accepted.
  for bad_auth in ["Basic dXNlcjpwYXNz".to_owned(), "Bearer wrong-token".to_owned(), "Bearer".to_owned(), "Bearersecret-token-123".to_owned(), format!("Bearer {cookie_token}")] {
    assert_eq!(
      client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", bad_auth.as_str()), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status,
      401,
      "bad auth {bad_auth:?} must return 401"
    );
  }

  let ci_bearer = format!(" bearer  {token} ");
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &ci_bearer), ("content-type", "application/x-postcard; charset=utf-8")], &[]).await.status, 200);

  // 3. Invalid cookies (including reload Bearer token in cookie), quoted events cookie, >4096 bytes, >64 pairs.
  let bad_cookie = format!("{HMR_SESSION_COOKIE_NAME}=wrong");
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &bad_cookie)], &[]).await.status, 401);

  let bearer_in_cookie = format!("{HMR_SESSION_COOKIE_NAME}={token}");
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &bearer_in_cookie)], &[]).await.status, 401);

  let quoted_cookie = format!("{HMR_SESSION_COOKIE_NAME}=\"{cookie_token}\"");
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &quoted_cookie)], &[]).await.status, 200);

  let overlong_cookie = format!("pad={}; {HMR_SESSION_COOKIE_NAME}={cookie_token}", "a".repeat(4100));
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &overlong_cookie)], &[]).await.status, 401);

  let mut many_pairs = (0..64).map(|i| format!("k{i}=v{i}")).collect::<Vec<_>>().join("; ");
  many_pairs.push_str(&format!("; {HMR_SESSION_COOKIE_NAME}={cookie_token}"));
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &many_pairs)], &[]).await.status, 401);

  // 4. Duplicate headers in single_hdr and per-header byte limits.
  assert_eq!(
    client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("authorization", &bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status,
    401
  );
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000"), ("host", "localhost:3000")], &[]).await.status, 403);
  let overlong_host = format!("localhost:{}", "3".repeat(130));
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", &overlong_host)], &[]).await.status, 403);
  let overlong_ct = format!("{POSTCARD_CONTENT_TYPE}; p={}", "x".repeat(260));
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", &overlong_ct)], &[]).await.status, 415);

  // 5. POST /hmr/reload status codes: 400 invalid postcard, 404 unknown route with auth, 415 bad media type.
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[0xff, 0xff, 0xff]).await.status, 400);
  assert_eq!(client.send("POST", "/hmr/unknown", &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await.status, 404);
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", "text/plain")], &[]).await.status, 415);
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(signed_ml_dsa_65_reload_strict_and_tamper_rejection, async {
  let dir = TestProject::new("signed-hmr");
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
  let gen1 = hmr.component_generation(&wasm_path).unwrap();

  // 1. Valid signed reload (.wasm + .wasm.sig) succeeds.
  std::fs::write(&wasm_path, &wasm_v2).unwrap();
  sign_to(&wasm_v2, &sig_path);
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { replaced_fibers: 1, .. }));
  let gen2 = hmr.component_generation(&wasm_path).unwrap();
  assert_ne!(gen2, gen1);

  // 2. Tampered artifact (mismatched sig) fails in Compile phase and preserves comp2.
  std::fs::write(&wasm_path, &wasm_v3).unwrap();
  let tampered = hmr.reload_path(&wasm_path).await;
  assert!(matches!(tampered, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);

  // 3. Uppercase .wasm.SIG sidecar change triggers watch_dir reload cleanly.
  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;

  // Update .wasm.sig for v3 AND touch an uppercase .wasm.SIG trigger file.
  sign_to(&wasm_v3, &sig_path);
  sign_to(&wasm_v3, &dir.path().join("signed.wasm.SIG"));
  let ev_sig = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev_sig, ReloadEvent::Reloaded { .. }));
  assert_ne!(hmr.component_generation(&wasm_path).unwrap(), gen2);
  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(sse_backpressure_lagged_and_closed, async {
  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();
  let bearer = format!("Bearer {token}");
  let client = HmrTestClient::new(&ctrl);

  let mut resp = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await;
  assert_eq!(resp.status, 200);

  let mut sse = SseBodyStream::from_response(&mut resp);

  // 1. Drain initial Connected frame.
  let first = sse.next_chunk().await;
  assert!(first.contains("event: connected\n"));

  // 2. Overflow the configured broadcast channel -> RecvError::Lagged emits FullReload.
  let burst_count = HmrConfig::default().channel_capacity + 16;
  for i in 0..burst_count {
    hmr.publish_event(ReloadEvent::Custom { event: "burst".into(), payload: i.to_string() });
  }
  let lagged_str = sse.next_chunk().await;
  assert!(lagged_str.contains("event: full-reload\n"), "expected full-reload on lag, got: {lagged_str}");

  // 3. Close HmrTestClient and drop HmrHttpControl & WasmHmr -> RecvError::Closed ends the stream.
  client.close().await;
  drop(ctrl);
  drop(hmr);
  let ended = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      match sse.next_chunk_raw().await {
        None => return true,
        Some(Ok(_)) => continue,
        Some(Err(_)) => return false,
      }
    }
  })
  .await
  .expect("stream close timeout");
  assert!(ended, "SSE stream must terminate when WasmHmr is dropped");
});

#[cfg(feature = "hmr")]
#[tokio::test]
async fn sse_subscriber_cap_rejects_excess_and_restores_capacity_on_disconnect() {
  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  let ctrl = HmrHttpControl::new(hmr.clone()).with_max_sse_subscribers(2);
  let bearer = format!("Bearer {}", ctrl.auth_token());
  let client = HmrTestClient::new(&ctrl);
  let hdrs = [("host", "127.0.0.1:3000"), ("authorization", bearer.as_str())];

  let mut r1 = client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await;
  assert_eq!(r1.status, 200);
  let mut sse1 = SseBodyStream::from_response(&mut r1);
  assert!(sse1.next_chunk().await.contains("event: connected\n"));

  let mut r2 = client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await;
  assert_eq!(r2.status, 200);
  let mut sse2 = SseBodyStream::from_response(&mut r2);
  assert!(sse2.next_chunk().await.contains("event: connected\n"));

  // 3rd concurrent subscriber exceeds cap -> HTTP 429 fast-fail.
  let r3 = client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await;
  assert_eq!(r3.status, 429);

  // Dropping an active stream immediately restores capacity.
  drop(sse1);
  drop(r1);
  let mut r4 = client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await;
  assert_eq!(r4.status, 200);
  let mut sse4 = SseBodyStream::from_response(&mut r4);
  assert!(sse4.next_chunk().await.contains("event: connected\n"));

  drop(sse2);
  drop(r2);
  drop(sse4);
  drop(r4);
}

#[cfg(feature = "hmr")]
crate::common::mt_test!(watcher_non_file_skip_custom_event_limits_concurrency_and_burst_debounce, async {
  let (dir, wasm_path, _ctx, _loader, hmr) =
    setup_hmr_plugin("concurrency", "conc.wasm", "conc", HmrConfig { debounce: Duration::from_millis(80), ..Default::default() }, &v_bytes("v1", 1, b"e1"), None).await;
  let v2 = encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap();

  // 1. publish_custom_event 128-byte name and 64 KiB payload limits.
  let max_name = "a".repeat(128);
  let over_name = "a".repeat(129);
  let max_payload = "p".repeat(64 * 1024);
  let over_payload = "p".repeat(64 * 1024 + 1);
  assert!(hmr.publish_custom_event(max_name, "ok").is_ok());
  crate::common::assert_err_contains(hmr.publish_custom_event(over_name, "ok"), "invalid custom event");
  assert!(hmr.publish_custom_event("app:max", max_payload).is_ok());
  crate::common::assert_err_contains(hmr.publish_custom_event("app:over", over_payload), "invalid custom event");

  // 2. Non-file:// watcher emits Skipped("non-file:// URL").
  let mem_fs = Fs::new();
  let mem_provider = Arc::new(MemoryFs::new());
  let _guard = mem_fs.mount("mem:", mem_provider as Arc<dyn FsProvider>);
  let mut rx = hmr.subscribe();
  let mem_watcher = hmr.watch_dir(&mem_fs, url::Url::parse("mem:///").unwrap()).expect("watch mem://");
  wait_watcher_ready(&mem_watcher).await;
  mem_fs.write_file(url::Url::parse("mem:///plug.wasm").unwrap(), b"wasm".as_slice()).await.expect("write mem file");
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
  let (_local_fs, _local_watcher) = watch_ready(&hmr, dir.path()).await;
  let mut burst_rx = hmr.subscribe();
  for build in 10..15u32 {
    write_wasm_atomic(&wasm_path, &v_bytes(&format!("v{build}"), build, b"eb"));
  }
  let first_reload = next_hmr_event(&mut burst_rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await;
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
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_hmr_continuous_writes_reload_within_max_wait, async {
  let (dir, wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin(
    "hmr-max-wait",
    "plugin.wasm",
    "starve-test",
    HmrConfig { debounce: Duration::from_millis(160), max_wait: Duration::from_millis(320), ..Default::default() },
    &v_bytes("v0", 0, b"e0"),
    None,
  )
  .await;
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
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
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_hmr_burst_overflow_recovers_with_full_reload_and_plugin_sweep, async {
  let (dir, wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin(
    "hmr-overflow",
    "plugin.wasm",
    "overflow-test",
    HmrConfig { debounce: Duration::from_millis(80), max_wait: Duration::from_millis(250), max_pending: 2, channel_capacity: 4 },
    &v_bytes("v1", 1, b"e1"),
    None,
  )
  .await;
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  let mut rx = hmr.subscribe();

  // Burst more distinct watched files than max_pending/channel_capacity and update plugin.wasm.
  for i in 0..10u32 {
    std::fs::write(dir.path().join(format!("style_{i}.css")), format!("body {{ z-index: {i}; }}")).unwrap();
  }
  write_wasm_atomic(&wasm_path, &v_bytes("v2", 2, b"e2"));

  let events = tokio::time::timeout(Duration::from_secs(5), async {
    let mut seen = Vec::new();
    loop {
      match rx.recv().await {
        Ok(env) => {
          let is_full = matches!(env.event, ReloadEvent::FullReload { .. });
          seen.push(env.event);
          if is_full {
            break;
          }
        }
        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
        Err(_) => break,
      }
    }
    seen
  })
  .await
  .expect("overflow recovery should complete within timeout");

  let reloaded_idx = events.iter().position(|e| matches!(e, ReloadEvent::Reloaded { .. })).unwrap_or_else(|| panic!("expected ReloadEvent::Reloaded before FullReload, got: {events:?}"));
  let full_reload_idx = events.iter().position(|e| matches!(e, ReloadEvent::FullReload { .. })).unwrap_or_else(|| panic!("expected ReloadEvent::FullReload on watch queue overflow, got: {events:?}"));
  assert!(reloaded_idx < full_reload_idx, "expected plugin Reloaded (idx {reloaded_idx}) strictly before FullReload (idx {full_reload_idx}), got: {events:?}");

  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_sig_sidecar_change_or_removal_forces_reverification_with_unchanged_wasm, async {
  let dir = TestProject::new("sig-only-reverify");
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

  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;

  // 1. Corrupting .wasm.sig while .wasm bytes remain identical must force re-verification and fail.
  let mut bad_sig = valid_sig.clone();
  if let Some(last) = bad_sig.last_mut() {
    *last ^= 0xff;
  }
  std::fs::write(&sig_path, &bad_sig).unwrap();
  let ev_corrupt = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev_corrupt, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "corrupted .wasm.sig must trigger Compile failure, got: {ev_corrupt:?}");

  // 2. Removing .wasm.sig while .wasm bytes remain identical must force re-verification and fail.
  std::fs::remove_file(&sig_path).unwrap();
  let ev_removed = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev_removed, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "removed .wasm.sig must trigger Compile failure, got: {ev_removed:?}");

  // 3. Restoring valid .wasm.sig while .wasm bytes remain identical must bypass digest skip and reload.
  std::fs::write(&sig_path, &valid_sig).unwrap();
  let ev_restored = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_restored, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "restoring valid .wasm.sig must force reload even with unchanged .wasm, got: {ev_restored:?}");

  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(strict_hmr_reload_enforces_manifest_policy_overrides_digests_and_manifest_name, async {
  let dir = TestProject::new("strict-manifest-checks");
  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let strict_loader = strict_wasm_loader(&[kp.public_key()]);
  let permissive_loader = test_loader();

  let v1_bytes = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "v1".into(), build: 1 }).unwrap(), b"ev1");
  let v2_bytes = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "v2".into(), build: 2 }).unwrap(), b"ev2");

  // 1. Valid sidecar-signed plugin whose manifest.name differs from the .wasm filename reloads in Strict mode.
  let renamed_path = dir.path().join("artifact_file.wasm");
  let renamed_man = WasmPluginManifest::new("custom-manifest-name");
  write_signed_wasm(&kp, &renamed_path, &v1_bytes, Some("custom-manifest-name"));

  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), strict_loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let obs = WasmPluginObserver::new();
  let comp1 = load_comp(&strict_loader, &renamed_path, &renamed_man, Some(obs.clone())).await;
  hmr.register(&renamed_path, comp1.clone(), renamed_man, Some(obs)).unwrap();
  mount_comp(&ctx, comp1.clone()).await;

  write_signed_wasm(&kp, &renamed_path, &v2_bytes, Some("custom-manifest-name"));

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
  let skipped = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. })).await;
  assert!(matches!(
      skipped,
      ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")
  ));
  watcher.dispose();

  // 2. Unsigned manifest with policy overrides must be rejected in Strict mode even with a valid sidecar.
  let override_path = dir.path().join("override_plugin.wasm");
  write_signed_wasm(&kp, &override_path, &v1_bytes, Some("override_plugin"));

  let override_man = WasmPluginManifest::new("override_plugin").with_allowed_env(["CORDIS_DEMO"]);
  let override_comp = load_comp(&permissive_loader, &override_path, &override_man, None).await;
  hmr.register(&override_path, override_comp.clone(), override_man, None).unwrap();
  mount_comp(&ctx, override_comp.clone()).await;
  let override_gen = hmr.component_generation(&override_path).unwrap();

  let override_ev = hmr.reload_path(&override_path).await;
  assert!(
    matches!(override_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }),
    "strict HMR must reject unsigned manifest with policy overrides, got: {override_ev:?}"
  );
  assert_eq!(hmr.component_generation(&override_path).unwrap(), override_gen);

  // 3. expected_blake3 mismatch must be rejected on strict reload.
  let blake3_path = dir.path().join("pinned_blake3.wasm");
  write_signed_wasm(&kp, &blake3_path, &v1_bytes, Some("pinned_blake3"));

  let blake3_man = WasmPluginManifest::new("pinned_blake3").with_expected_blake3(blake3_hash(&v1_bytes).to_hex());
  let blake3_comp = load_comp(&strict_loader, &blake3_path, &blake3_man, None).await;
  hmr.register(&blake3_path, blake3_comp.clone(), blake3_man, None).unwrap();
  mount_comp(&ctx, blake3_comp.clone()).await;
  let blake3_gen = hmr.component_generation(&blake3_path).unwrap();

  write_signed_wasm(&kp, &blake3_path, &v2_bytes, Some("pinned_blake3"));

  let blake3_ev = hmr.reload_path(&blake3_path).await;
  assert!(matches!(blake3_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "strict HMR must reject expected_blake3 mismatch, got: {blake3_ev:?}");
  assert_eq!(hmr.component_generation(&blake3_path).unwrap(), blake3_gen);

  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_sig_unchanged_rewrite_skips_and_changed_sig_reloads, async {
  let dir = TestProject::new("sig-digest-dedup");
  let wasm_path = dir.path().join("signed.wasm");
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);

  let kp1 = MlDsa65Keypair::generate().expect("generate keypair 1");
  let kp2 = MlDsa65Keypair::generate().expect("generate keypair 2");
  let loader = strict_wasm_loader(&[kp1.public_key(), kp2.public_key()]);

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
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  let initial_gen = hmr.component_generation(&wasm_path).unwrap();
  mount_comp(&ctx, comp).await;

  let fs = setup_local_fs();
  let mut rx = hmr.subscribe();
  let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).unwrap();
  wait_watcher_ready(&watcher).await;

  // 1. Re-writing identical .wasm.sig must skip with "digest unchanged".
  std::fs::write(&sig_path, &sig1).unwrap();
  let ev_skip = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_skip, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "unchanged .wasm.sig must skip reload, got: {ev_skip:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);

  // 2. Writing a different valid .wasm.sig must reload even though .wasm bytes are unchanged.
  std::fs::write(&sig_path, &sig2).unwrap();
  let ev_reload = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_reload, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "changed .wasm.sig must trigger reload, got: {ev_reload:?}");
  assert_ne!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);

  watcher.dispose();
  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(watch_dir_skips_ignored_build_and_vcs_directories, async {
  let dir = TestProject::new("watch-dir-ignores");
  dir.create_dir("target/debug");
  dir.create_dir(".git/objects");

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
});

#[cfg(feature = "hmr")]
#[cfg(feature = "template")]
crate::common::mt_test!(watch_dir_reuses_primary_watcher_for_templates_without_skipped_or_ignored_dir_invalidation, async {
  let dir = TestProject::new("watch-dir-template-reuse");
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
});

#[cfg(feature = "hmr")]
#[cfg(feature = "template")]
crate::common::mt_test!(template_hmr_coalesces_burst_edits_and_invalidates_deduplicated_child_realms, async {
  let dir = TestProject::new("template-debounce-realms");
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

  let first_ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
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

  // Every distinct cache (root + child realm A + child realm B) must have recompiled the edited templates.
  for (label, svc) in [("root", &root_svc), ("realm_a", &svc_a), ("realm_b", &svc_b)] {
    for (tpl, expected) in [("a.cordis", "<p>a2</p>"), ("b.cordis", "<p>b2</p>"), ("c.cordis", "<p>c2</p>")] {
      let rendered = svc.render(tpl, &HashMap::new()).unwrap_or_else(|e| panic!("expected {label} cache to reload {tpl}: {e}"));
      assert_eq!(rendered.html, expected, "expected {label} cache to recompile {tpl}");
    }
  }

  watcher.dispose();
  hmr.dispose();
});

#[cfg(feature = "hmr")]
#[cfg(feature = "template")]
#[tokio::test]
async fn template_hmr_tracks_isolated_grouped_and_reloaded_services_via_registry() {
  let dir = TestProject::new("template-registry-hmr");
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

  let cfg =
    WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), base_url: Some(dir.path().to_string_lossy().into_owned()), watch: true, env: crate::common::no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");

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

  let ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(matches!(ev, ReloadEvent::FullReload { .. }));
  for svc in &initial_svcs {
    assert_eq!(svc.render("page.cordis", &HashMap::new()).expect("recompiled page.cordis").html, "<p>v2</p>", "expected isolated/grouped cache to recompile page.cordis");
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
  let ev2 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(matches!(ev2, ReloadEvent::FullReload { .. }));
  assert_eq!(new_svc.render("page.cordis", &HashMap::new()).expect("recompiled v3").html, "<p>v3</p>", "new TemplateService cache must recompile");
  for old in &old_svcs {
    assert_eq!(old.render("page.cordis", &HashMap::new()).expect("stale entry").html, "<p>stale</p>", "disposed old TemplateService cache must no longer reload");
  }

  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}

#[cfg(feature = "hmr")]
#[cfg(feature = "template")]
#[tokio::test]
async fn template_hmr_allows_ancestor_build_and_out_dirs_while_ignoring_inner_dist() {
  let base = TestProject::new("ancestor-ignored");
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

  let cfg =
    WorkerConfig { path: cfg_path.to_string_lossy().into_owned(), base_url: Some(project_dir.to_string_lossy().into_owned()), watch: false, env: crate::common::no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");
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
  let home_ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(matches!(home_ev, ReloadEvent::FullReload { .. }));
  assert_eq!(svc.render("pages/home.cordis", &HashMap::new()).expect("recompiled home.cordis").html, "<p>home2</p>");

  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}

#[cfg(feature = "hmr")]
#[cfg(feature = "template")]
#[tokio::test]
async fn native_runtime_ledger_out_collects_root_isolated_grouped_and_reloaded_template_ledgers() {
  let dir = TestProject::new("template-ledger-out");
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

  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    watch: false,
    ledger_out: Some(ledger_path.to_string_lossy().into_owned()),
    env: crate::common::no_env_opts(),
    ..Default::default()
  };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");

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

#[cfg(feature = "hmr")]
#[tokio::test]
async fn wasm_hmr_declarative_reload_preserves_overrides_inject_and_enforces_policies_with_rollback() {
  let dir = TestProject::new("hmr-decl-reload");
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

  let loader = crate::common::allow_unsigned_wasm_loader().with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2", "ev_cli"]);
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
  crate::common::sign_manifest_in_place(&kp, &mut signed_sc, &wasm_v2_bytes);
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
  let direct_fiber = ctx.use_component_with(direct_comp.clone(), Arc::new(WasmPluginConfig::default()), FiberOptions::default()).unwrap();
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

#[cfg(feature = "hmr")]
#[cfg(feature = "template")]
#[tokio::test]
async fn declarative_hmr_binds_template_registry_and_deduplicates_registry_refs_ownership() {
  let dir = TestProject::new("hmr-decl-tpl-reg");
  let page = dir.path().join("page.cordis");
  std::fs::write(&page, "<p>v1</p>").unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();
  let logger_svc = LoggerService::new();
  let loader = crate::common::allow_unsigned_wasm_loader();
  let tpl_reg = TemplateServiceRegistry::new();
  let comps = cordis_cli::ComponentMap::new();
  register_builtin_components_with_wasm_loader(
    &comps,
    cordis_cli::BuiltinComponentDeps {
      fs: fs.clone(),
      logger: logger_svc.logger("test"),
      base_dir: Some(dir.path().to_path_buf()),
      env_map: None,
      route_registry: ServerRouteRegistry::new(),
      allow_loopback_http: false,
      wasm_loader: Some(loader.clone()),
      env_reload: None,
      template_registry: Some(tpl_reg.clone()),
    },
  );

  // 1. Declarative `@cordisjs/hmr` automatically binds `TemplateServiceRegistry` without manual `bind_template_registry`.
  let hmr_comp = comps.get("@cordisjs/hmr").expect("@cordisjs/hmr registered");
  let tpl_comp = comps.get("@cordisjs/template").expect("@cordisjs/template registered");
  let hmr_fiber = ctx.use_component_with(hmr_comp, Arc::new(cfg_val!(null)), FiberOptions::default()).unwrap();
  hmr_fiber.settle().await;
  let hmr = ctx.get_named::<WasmHmr>("std:hmr").expect("std:hmr service provided");

  let watcher = hmr.watch_dir(&fs, Url::from_directory_path(dir.path()).unwrap()).expect("watch_dir");
  let mut rx = hmr.subscribe();

  let tpl_fiber = ctx.use_component_with(tpl_comp, Arc::new(cfg_val!(null)), FiberOptions::default()).unwrap();
  tpl_fiber.settle().await;
  let active = tpl_reg.active_services();
  assert_eq!(active.len(), 1);
  let decl_svc = Arc::clone(&active[0]);
  decl_svc.register_template("page.cordis", "<p>v1</p>").unwrap();

  std::fs::write(&page, "<p>v2</p>").unwrap();
  let ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(matches!(ev, ReloadEvent::FullReload { .. }));
  assert_eq!(decl_svc.render("page.cordis", &HashMap::new()).expect("recompiled v2").html, "<p>v2</p>");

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
  let _ = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_eq!(decl_svc.render("page.cordis", &HashMap::new()).expect("recompiled v3").html, "<p>v3</p>");
  assert_eq!(manual_svc.render("page.cordis", &HashMap::new()).expect("manual stale").html, "<p>after-remove</p>", "0 -> 1 -> 0 transition must remove and dispose template watcher");

  let _ = tpl_fiber.dispose().await;
  watcher.dispose();
  let _ = hmr_fiber.dispose().await;
}

#[cfg(feature = "hmr")]
#[cfg(feature = "builder")]
#[tokio::test]
async fn dev_rebuild_sync_hmr_preserves_reload_context_overrides_confinement_and_injections() {
  let dir = TestProject::new("hmr-dev-rebuild-context");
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

  let loader = crate::common::allow_unsigned_wasm_loader().with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2", "ev_cli"]);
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
  crate::common::sign_manifest_in_place(&kp, &mut signed_sc, &wasm_v2_bytes);
  std::fs::write(&sidecar_path, encode_postcard(&signed_sc).unwrap()).unwrap();
  let ev_signed = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev_signed, ReloadEvent::Failed { .. }), "retained reload context must reject conflicting signed sidecar on reload, got: {ev_signed:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().allowed_events, man_v2.allowed_events, "failed reload must preserve prior manifest");

  hmr.dispose();
  inc.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "builder")]
fn write_dummy_bin(dir: &Path, name: &str) {
  std::fs::create_dir_all(dir).expect("create bin dir");
  let p = dir.join(name);
  std::fs::write(&p, b"#!/bin/sh\nexit 0\n").expect("write dummy bin");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod bin");
  }
}

#[cfg(feature = "builder")]
fn write_dummy_rustc(dir: &Path, sysroot: &Path) {
  std::fs::create_dir_all(dir).expect("create bin dir");
  let p = dir.join("rustc");
  let script = format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", sysroot.display());
  std::fs::write(&p, script).expect("write dummy rustc");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod rustc");
  }
}

#[cfg(feature = "builder")]
#[test]
fn doctor_toolchain_probes_pass_fail_custom_auto_and_no_builds() {
  let dir = TestProject::new("doctor-toolchains");
  let env_opts = crate::common::no_env_opts();

  // 1. No builds configured -> zero toolchain:* checks, no failures.
  let cfg_empty = dir.path().join("empty.yml");
  std::fs::write(&cfg_empty, "plugins: []\n").unwrap();
  let empty_report = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_empty.to_string_lossy().into_owned(),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      ..Default::default()
    },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  assert!(!empty_report.has_failures(), "unexpected failures: {:?}", empty_report.checks);
  assert!(!empty_report.checks.iter().any(|c| c.name.starts_with("toolchain:")), "no toolchain checks expected: {:?}", empty_report.checks);

  // 2. Polyglot + auto-detected + custom builds with missing tools in synthetic PATH.
  let rust_src = dir.path().join("rust_plug");
  let explicit_rust_src = dir.path().join("explicit_rust_plug");
  let custom_src = dir.path().join("custom_plug");
  for d in [&rust_src, &explicit_rust_src, &custom_src] {
    std::fs::create_dir_all(d).unwrap();
  }
  std::fs::write(rust_src.join("Cargo.toml"), "[package]\nname = \"p\"\nversion = \"0.1.0\"\n").unwrap();
  std::fs::write(explicit_rust_src.join("Cargo.toml"), "[package]\nname = \"q\"\nversion = \"0.1.0\"\n").unwrap();

  let cfg_builds = dir.path().join("builds.yml");
  std::fs::write(
    &cfg_builds,
    r#"builds:
  - id: auto-rust
    source: rust_plug
    output: dist/rust.wasm
  - id: explicit-rust
    source: explicit_rust_plug
    toolchain: rust
    output: dist/explicit-rust.wasm
  - id: custom-mod
    source: custom_plug
    build: [my-custom-compiler, --emit-wasm]
    output: dist/custom.wasm
"#,
  )
  .unwrap();

  let empty_path_env = BTreeMap::from([("PATH".to_owned(), dir.path().join("empty_bin").to_string_lossy().into_owned())]);
  let fail_report = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_builds.to_string_lossy().into_owned(),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      ..Default::default()
    },
    Some(&empty_path_env),
    Some(dir.path()),
  );
  assert!(fail_report.has_failures());

  let find_check = |rep: &cordis_cli::DoctorReport, name: &str| rep.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("missing check {name} in {:?}", rep.checks)).clone();

  let rust_fail = find_check(&fail_report, "toolchain:auto-rust");
  assert_eq!(rust_fail.status, CheckStatus::Fail);
  assert!(rust_fail.message.contains("cargo"), "got: {}", rust_fail.message);

  let explicit_fail = find_check(&fail_report, "toolchain:explicit-rust");
  assert_eq!(explicit_fail.status, CheckStatus::Fail);
  assert!(explicit_fail.message.contains("cargo"), "got: {}", explicit_fail.message);

  let custom_fail = find_check(&fail_report, "toolchain:custom-mod");
  assert_eq!(custom_fail.status, CheckStatus::Fail);
  assert!(custom_fail.message.contains("my-custom-compiler"), "got: {}", custom_fail.message);

  // 3. Populate synthetic PATH with cargo + rustc pointing to a sysroot WITHOUT wasm32-wasip2 -> Rust checks fail with rustup hint.
  let bin_dir = dir.path().join("bin");
  let sysroot_dir = dir.path().join("sysroot");
  std::fs::create_dir_all(sysroot_dir.join("lib/rustlib")).unwrap();
  for tool in ["cargo", "my-custom-compiler"] {
    write_dummy_bin(&bin_dir, tool);
  }
  write_dummy_rustc(&bin_dir, &sysroot_dir);
  let pass_env = BTreeMap::from([("PATH".to_owned(), bin_dir.to_string_lossy().into_owned())]);

  let missing_target_report = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_builds.to_string_lossy().into_owned(),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      ..Default::default()
    },
    Some(&pass_env),
    Some(dir.path()),
  );
  assert!(missing_target_report.has_failures());
  let missing_rust = find_check(&missing_target_report, "toolchain:auto-rust");
  assert_eq!(missing_rust.status, CheckStatus::Fail);
  assert!(missing_rust.message.contains("rustup target add wasm32-wasip2"), "got: {}", missing_rust.message);
  assert_eq!(find_check(&missing_target_report, "toolchain:custom-mod").status, CheckStatus::Pass);

  // 4. Add wasm32-wasip2 to synthetic sysroot -> all configured toolchains pass!
  std::fs::create_dir_all(sysroot_dir.join("lib/rustlib/wasm32-wasip2")).unwrap();
  let pass_report = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_builds.to_string_lossy().into_owned(),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      ..Default::default()
    },
    Some(&pass_env),
    Some(dir.path()),
  );
  assert!(!pass_report.has_failures(), "expected all checks to pass: {:?}", pass_report.checks);
  for id in ["toolchain:auto-rust", "toolchain:explicit-rust", "toolchain:custom-mod"] {
    assert_eq!(find_check(&pass_report, id).status, CheckStatus::Pass, "{id} should pass");
  }

  // 5. Custom --target fails when absent and passes when installed in sysroot.
  let custom_missing = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_builds.to_string_lossy().into_owned(),
      target: Some(str::to_owned("wasm32-wasip1")),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      config_overrides: [].to_vec(),
      ..Default::default()
    },
    Some(&pass_env),
    Some(dir.path()),
  );
  assert!(custom_missing.has_failures());
  assert!(find_check(&custom_missing, "toolchain:auto-rust").message.contains("rustup target add wasm32-wasip1"));
  std::fs::create_dir_all(sysroot_dir.join("lib/rustlib/wasm32-wasip1")).unwrap();
  let custom_present = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_builds.to_string_lossy().into_owned(),
      target: Some(str::to_owned("wasm32-wasip1")),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      config_overrides: [].to_vec(),
      ..Default::default()
    },
    Some(&pass_env),
    Some(dir.path()),
  );
  assert!(!custom_present.has_failures(), "expected custom target to pass: {:?}", custom_present.checks);
}

#[test]
fn check_resolves_relative_extra_wasm_paths_against_config_dir() {
  let dir = TestProject::new("check-rel-wasm");
  let cfg_dir = dir.path().join("app");
  let dist_dir = cfg_dir.join("dist");
  std::fs::create_dir_all(&dist_dir).unwrap();
  let wasm_file = dist_dir.join("plug.wasm");
  std::fs::write(&wasm_file, build_static_plugin_wasm(b"ok", b"ev")).unwrap();
  let cfg_path = cfg_dir.join("cordis.yml");
  std::fs::write(&cfg_path, "plugins: []\n").unwrap();

  let env_opts = crate::common::no_env_opts();
  let penv = BTreeMap::new();
  let ok_rep = run_check(
    &cordis_cli::CheckOptions {
      path: cfg_path.to_string_lossy().into_owned(),
      extra_plugins: ["dist/plug.wasm".to_owned()].to_vec(),
      env: env_opts.clone(),
      config_overrides: Vec::new(),
      json: false,
      graph: None,
    },
    Some(&penv),
  );
  assert!(ok_rep.is_ok(), "relative --wasm should resolve against config dir: {:?}", ok_rep.diagnostics);

  let missing_rep = run_check(
    &cordis_cli::CheckOptions {
      path: cfg_path.to_string_lossy().into_owned(),
      extra_plugins: ["dist/missing.wasm".to_owned()].to_vec(),
      env: env_opts.clone(),
      config_overrides: Vec::new(),
      json: false,
      graph: None,
    },
    Some(&penv),
  );
  assert!(!missing_rep.is_ok());
  assert!(missing_rep.diagnostics.iter().any(|d| d.kind == "missing_file" && d.message.contains("missing.wasm")));
}

#[test]
fn diagnostics_skip_disabled_plugins_and_groups_while_rejecting_native() {
  let dir = TestProject::new("diag-disabled");
  let env_opts = crate::common::no_env_opts();
  let penv = BTreeMap::new();

  let active_wasm = dir.path().join("active.wasm");
  std::fs::write(&active_wasm, build_static_plugin_wasm(b"ok", b"ev")).unwrap();

  let cfg_ok = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_ok,
    r#"plugins:
  - id: active-plug
    name: active.wasm
  - id: disabled-missing-wasm
    name: does_not_exist.wasm
    disabled: true
  - id: disabled-invalid-builtin
    name: "@cordisjs/server"
    disabled: true
    config:
      port: "not-a-number"
  - id: disabled-group
    name: "@cordisjs/group"
    disabled: true
    config:
      - id: child-in-disabled-group
        name: missing_in_group.wasm
      - id: nested-group
        name: "@cordisjs/group"
        config:
          - id: deep-child
            name: deep_missing.wasm
"#,
  )
  .unwrap();

  // `cordis check` skips disabled entries and disabled groups.
  let check_rep = run_check(
    &cordis_cli::CheckOptions { path: cfg_ok.to_string_lossy().into_owned(), extra_plugins: [].to_vec(), env: env_opts.clone(), config_overrides: Vec::new(), json: false, graph: None },
    Some(&penv),
  );
  assert!(check_rep.is_ok(), "disabled entries should not fail check: {:?}", check_rep.diagnostics);

  // `cordis doctor` skips disabled missing/unsigned `.wasm` plugins even under strict policy when active plugin is unsigned-allowed.
  let doc_rep = run_doctor(
    &cordis_cli::DoctorOptions {
      path: cfg_ok.to_string_lossy().into_owned(),
      extra_plugins: [].to_vec(),
      trust_keys: [].to_vec(),
      allow_unsigned_wasm: true,
      env: env_opts.clone(),
      ..Default::default()
    },
    Some(&penv),
    Some(dir.path()),
  );
  assert!(!doc_rep.has_failures(), "disabled wasm plugins should not fail doctor: {:?}", doc_rep.checks);
  assert!(doc_rep.checks.iter().any(|c| c.name == "plugin:active.wasm" && c.status == CheckStatus::Pass));
  assert!(!doc_rep.checks.iter().any(|c| c.name.contains("does_not_exist.wasm") || c.name.contains("missing_in_group.wasm") || c.name.contains("deep_missing.wasm")));

  // `cordis graph` omits disabled entries and disabled groups while keeping active plugins.
  let parsed = parse_yaml(&std::fs::read_to_string(&cfg_ok).unwrap());
  let graph = build_dependency_graph_from_value(&parsed.value);
  assert_eq!(graph.nodes, vec!["root".to_owned(), "active-plug".to_owned()]);
  assert_eq!(graph.edges, vec![("root".to_owned(), "active-plug".to_owned())]);

  // Disabled entries with forbidden native extensions (.so / .node) MUST still be rejected by `cordis check`.
  let cfg_native = dir.path().join("native_disabled.yml");
  std::fs::write(
    &cfg_native,
    r#"plugins:
  - id: disabled-native-direct
    name: evil.so
    disabled: true
  - id: disabled-group
    name: "@cordisjs/group"
    disabled: true
    config:
      - id: disabled-native-nested
        name: addon.node
"#,
  )
  .unwrap();
  let native_rep = run_check(
    &cordis_cli::CheckOptions { path: cfg_native.to_string_lossy().into_owned(), extra_plugins: [].to_vec(), env: env_opts.clone(), config_overrides: Vec::new(), json: false, graph: None },
    Some(&penv),
  );
  assert!(!native_rep.is_ok(), "forbidden native extensions must fail even when disabled");
  assert!(native_rep.diagnostics.iter().any(|d| d.kind == "plugin_policy" && d.path.as_deref() == Some("evil.so")));
  assert!(native_rep.diagnostics.iter().any(|d| d.kind == "plugin_policy" && d.path.as_deref() == Some("addon.node")));
}

#[cfg(feature = "json")]
crate::common::mt_test!(cli_wasm_manifest_name_first_partial_duplicate_unmatched_and_signed, async {
  let dir = crate::common::TestProject::new("cli-wasm-manifests").with_empty_config();
  let cfg_path = dir.cfg_path().to_path_buf();

  let wasm_a = dir.path().join("alpha.wasm");
  let wasm_b = dir.path().join("beta.wasm");
  let wasm_bytes = build_static_plugin_wasm(b"ok", b"ev");
  std::fs::write(&wasm_a, &wasm_bytes).unwrap();
  std::fs::write(&wasm_b, &wasm_bytes).unwrap();

  let man_a = dir.path().join("alpha.manifest.json");
  let man_b = dir.path().join("beta.manifest.json");
  std::fs::write(&man_a, r#"{"name":"alpha","allowed_events":["ev:alpha"]}"#).unwrap();
  std::fs::write(&man_b, r#"{"name":"beta","allowed_events":["ev:beta"]}"#).unwrap();

  let mk_cfg = |plugins: Vec<String>, manifests: Vec<String>| WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: cfg_path.to_string_lossy().into_owned(),
    env: crate::common::no_env_opts(),
    allow_unsigned_wasm: true,
    wasm_plugins: plugins,
    wasm_manifests: manifests,
    ..Default::default()
  };
  let penv = BTreeMap::new();

  // 1. Reordered manifests match by name first (beta manifest -> beta.wasm, alpha manifest -> alpha.wasm).
  let cfg_reordered = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_b.to_string_lossy().into_owned(), man_a.to_string_lossy().into_owned()]);
  let rt = crate::common::boot_runtime_with_env(&cfg_reordered, &penv).await;
  let loaded = rt.include().wasm_plugins().all();
  assert_eq!(loaded.len(), 2);
  let by_name: BTreeMap<_, _> = loaded.iter().map(|p| (p.manifest.name.as_str(), &p.manifest.allowed_events)).collect();
  assert!(by_name["alpha"].contains("ev:alpha") && !by_name["alpha"].contains("ev:beta"));
  assert!(by_name["beta"].contains("ev:beta") && !by_name["beta"].contains("ev:alpha"));
  rt.shutdown().await;

  // 1b. Out-of-order named + unmatched manifest falls back positionally to the remaining unmatched plugin.
  let man_custom = dir.path().join("custom.manifest.json");
  std::fs::write(&man_custom, r#"{"name":"custom-alpha","allowed_events":["ev:custom-alpha"]}"#).unwrap();
  let cfg_out_of_order =
    mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_b.to_string_lossy().into_owned(), man_custom.to_string_lossy().into_owned()]);
  let rt_ooo = crate::common::try_boot_runtime_with_env(&cfg_out_of_order, Some(&penv)).await.expect("out-of-order named + positional fallback manifests should boot");
  let loaded_ooo = rt_ooo.include().wasm_plugins().all();
  assert_eq!(loaded_ooo.len(), 2);
  let alpha_ooo = loaded_ooo.iter().find(|p| p.path.ends_with("alpha.wasm")).unwrap();
  let beta_ooo = loaded_ooo.iter().find(|p| p.path.ends_with("beta.wasm")).unwrap();
  assert!(alpha_ooo.manifest.allowed_events.contains("ev:custom-alpha"), "unmatched plugin should receive remaining manifest via positional fallback");
  assert!(!alpha_ooo.manifest.allowed_events.contains("ev:beta"));
  assert!(beta_ooo.manifest.allowed_events.contains("ev:beta"), "named manifest should bind to beta.wasm");
  assert!(!beta_ooo.manifest.allowed_events.contains("ev:custom-alpha"));
  rt_ooo.shutdown().await;

  // 2. Partial manifest matches only beta.wasm by name; alpha.wasm receives no manifest capabilities.
  let cfg_partial = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_b.to_string_lossy().into_owned()], vec![man_b.to_string_lossy().into_owned()]);
  let rt_partial = crate::common::try_boot_runtime_with_env(&cfg_partial, Some(&penv)).await.expect("partial manifest should boot");
  let loaded_p = rt_partial.include().wasm_plugins().all();
  assert_eq!(loaded_p.len(), 2);
  let alpha_p = loaded_p.iter().find(|p| p.path.ends_with("alpha.wasm")).unwrap();
  let beta_p = loaded_p.iter().find(|p| p.path.ends_with("beta.wasm")).unwrap();
  assert!(!alpha_p.manifest.allowed_events.contains("ev:beta"), "beta manifest must not leak to alpha.wasm");
  assert!(beta_p.manifest.allowed_events.contains("ev:beta"));
  rt_partial.shutdown().await;

  // 3-4. Unmatched, ambiguous unnamed, and duplicate manifests fail closed at startup.
  for (file, json, plugins, expected) in [
    ("gamma.manifest.json", r#"{"name":"gamma","allowed_events":["ev:gamma"]}"#, vec![&wasm_a, &wasm_b], "unmatched"),
    ("unnamed.manifest.json", r#"{"name":"","allowed_events":["ev:anon"]}"#, vec![&wasm_a, &wasm_b], "unmatched"),
    ("alpha_dup.manifest.json", r#"{"name":"alpha","allowed_events":["ev:alpha2"]}"#, vec![&wasm_a], "duplicate"),
  ] {
    let mp = dir.path().join(file);
    std::fs::write(&mp, json).unwrap();
    let mans = if expected == "duplicate" { vec![man_a.to_string_lossy().into_owned(), mp.to_string_lossy().into_owned()] } else { vec![mp.to_string_lossy().into_owned()] };
    let cfg = mk_cfg(plugins.into_iter().map(|p| p.to_string_lossy().into_owned()).collect(), mans);
    let err = crate::common::try_boot_runtime_with_env(&cfg, Some(&penv)).await.err().unwrap_or_else(|| panic!("{file} must fail"));
    assert!(err.to_string().contains(expected), "expected {expected} for {file}, got: {err}");
  }

  // 5. Same-stem plugins cannot reuse one manifest.
  let sub = dir.path().join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  let wasm_a2 = sub.join("alpha.wasm");
  std::fs::write(&wasm_a2, &wasm_bytes).unwrap();
  let cfg_same_stem = mk_cfg(vec![wasm_a.to_string_lossy().into_owned(), wasm_a2.to_string_lossy().into_owned()], vec![man_a.to_string_lossy().into_owned()]);
  let rt_same = crate::common::try_boot_runtime_with_env(&cfg_same_stem, Some(&penv)).await.expect("same-stem plugins with one manifest should boot");
  let loaded_s = rt_same.include().wasm_plugins().all();
  let with_ev = loaded_s.iter().filter(|p| p.manifest.allowed_events.contains("ev:alpha")).count();
  assert_eq!(with_ev, 1, "manifest must be bound to at most one plugin");
  rt_same.shutdown().await;

  // 6. Signed manifest with real ML-DSA-65 hex signature boots cleanly.
  let kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  let mut signed_man = WasmPluginManifest::new("alpha");
  signed_man.allowed_events.insert("ev:signed".into());
  let sig = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some(signed_man.name.clone()), Some(&signed_man)).unwrap();
  signed_man.signature = Some(sig);
  let man_signed_path = dir.path().join("alpha_signed.manifest.json");
  std::fs::write(&man_signed_path, serde_json::to_string(&signed_man).unwrap()).unwrap();
  let cfg_signed = mk_cfg(vec![wasm_a.to_string_lossy().into_owned()], vec![man_signed_path.to_string_lossy().into_owned()]);
  let rt_signed = crate::common::try_boot_runtime_with_trust_keys(&cfg_signed, Some(&penv), &[kp.public_key().clone()]).await.expect("signed manifest should boot");
  assert!(rt_signed.include().wasm_plugins().all()[0].manifest.signature.is_some());
  rt_signed.shutdown().await;
});

#[cfg(unix)]
crate::common::mt_test!(fs_bridge_remove_and_rename_preserve_leaf_symlinks_and_force_missing, async {
  let dir = TestProject::new("fs-symlinks");
  let sandbox = dir.path().join("sandbox");
  let sub = sandbox.join("sub");
  let outside = dir.path().join("outside");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let target = sub.join("target.txt");
  std::fs::write(&target, b"precious").unwrap();
  let link1 = sub.join("link1.txt");
  symlink(&target, &link1).unwrap();

  let fs = Fs::with_base_url(Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let scope = WasmFsScope::new(fs, Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let rpc = fs_rpc_service(scope);
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_fs_root(Some("sub".into()));

  // 1. Removing a symlink deletes only the symlink and leaves target intact.
  rpc.call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "link1.txt".into(), recursive: false, force: false }).unwrap()).await.expect("remove symlink");
  assert!(std::fs::symlink_metadata(&link1).is_err(), "symlink should be removed");
  assert_eq!(std::fs::read(&target).unwrap(), b"precious", "target must remain intact");

  // 2. Renaming a symlink moves the symlink itself without dereferencing its target.
  let link2 = sub.join("link2.txt");
  symlink(&target, &link2).unwrap();
  rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: "link2.txt".into(), to: "moved_link.txt".into() }).unwrap()).await.expect("rename symlink");
  assert!(std::fs::symlink_metadata(&link2).is_err());
  assert!(std::fs::symlink_metadata(sub.join("moved_link.txt")).unwrap().file_type().is_symlink());
  assert_eq!(std::fs::read(&target).unwrap(), b"precious");

  // 3. Renaming onto a destination symlink replaces the link without overwriting its target.
  let other = sub.join("other.txt");
  std::fs::write(&other, b"new-content").unwrap();
  rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: "other.txt".into(), to: "moved_link.txt".into() }).unwrap()).await.expect("rename over dest symlink");
  assert_eq!(std::fs::read(&target).unwrap(), b"precious", "symlink target must not be overwritten");
  assert_eq!(std::fs::read(sub.join("moved_link.txt")).unwrap(), b"new-content");

  // 4. remove(force=true) succeeds on nonexistent nested paths, NotADirectory parents, and dangling symlinks.
  rpc
    .call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "no/such/dir/file.txt".into(), recursive: false, force: true }).unwrap())
    .await
    .expect("force remove missing nested");
  rpc
    .call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "target.txt/child".into(), recursive: false, force: true }).unwrap())
    .await
    .expect("force remove under regular file");
  let dangling = sub.join("dangling_link");
  symlink(sub.join("nonexistent_target"), &dangling).unwrap();
  rpc.call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "dangling_link".into(), recursive: false, force: true }).unwrap()).await.expect("force remove dangling symlink");
  assert!(std::fs::symlink_metadata(&dangling).is_err());

  // 5. Escaping parent symlink STILL fails closed even with force=true.
  let outside_secret = outside.join("secret.txt");
  std::fs::write(&outside_secret, b"secret").unwrap();
  symlink(&outside, sub.join("escape_dir")).unwrap();
  let esc_err = rpc.call_with_context(&plugin, "remove", encode_postcard(&FsRemoveRequest { path: "escape_dir/secret.txt".into(), recursive: false, force: true }).unwrap()).await;
  crate::common::assert_err_contains(esc_err, "escap");
  assert!(outside_secret.is_file(), "outside file must not be deleted");
});

#[cfg(feature = "ssr")]
crate::common::mt_test!(ssr_bridge_enforces_global_caps_and_collect_head_caps, async {
  let (_bridge, svc) = crate::common::ssr_rpc_pair();
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: MAX_GLOBAL_HEAD_HOOKS + 10, ..WasmResourceLimits::default() };

  // 1. Global head hook cap enforced across multiple owners.
  for i in 0..MAX_GLOBAL_HEAD_HOOKS {
    let caller = WasmRpcCallerContext::for_plugin((i % 8) as u64 + 1, Arc::new(HashSet::new()), &limits);
    svc
      .call_with_context(&caller, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: i as i32, event_name: format!("h{i}") }).unwrap())
      .await
      .expect("within global head hook cap");
  }
  let extra_caller = WasmRpcCallerContext::for_plugin(99, Arc::new(HashSet::new()), &limits);
  let err = svc
    .call_with_context(&extra_caller, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 999, event_name: "overflow".into() }).unwrap())
    .await
    .expect_err("exceeding global head hook cap must fail");
  assert!(err.contains("global head hook limit exceeded"), "got: {err}");

  // 2. Global slot provider cap enforced across multiple owners.
  for i in 0..MAX_GLOBAL_SLOT_PROVIDERS {
    let caller = WasmRpcCallerContext::for_plugin((i % 8) as u64 + 1, Arc::new(HashSet::new()), &limits);
    svc
      .call_with_context(
        &caller,
        "register_slot_provider",
        encode_postcard(&RegisterSlotProviderRequest { priority: i as i32, slot_name: "hero".into(), source: SlotProviderSource::Text("ok".into()) }).unwrap(),
      )
      .await
      .expect("within global slot provider cap");
  }
  let slot_err = svc
    .call_with_context(
      &extra_caller,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 999, slot_name: "hero".into(), source: SlotProviderSource::Text("overflow".into()) }).unwrap(),
    )
    .await
    .expect_err("exceeding global slot provider cap must fail");
  assert!(slot_err.contains("global slot provider limit exceeded"), "got: {slot_err}");

  // 3. collect_head_elements enforces MAX_COLLECTED_HEAD_ELEMENTS cap.
  let dir = TestProject::new("ssr-caps");
  let ctx = cordis_core::Context::new();
  let loader = crate::common::allow_unsigned_wasm_loader();
  let many_els: Vec<SsrHeadElement> = (0..(MAX_COLLECTED_HEAD_ELEMENTS + 25)).map(|i| SsrHeadElement::Meta { name: format!("m{i}"), content: "v".into() }).collect();
  let wasm_many = dir.path().join("many.wasm");
  std::fs::write(&wasm_many, build_static_plugin_wasm(&encode_postcard(&many_els).unwrap(), b"")).unwrap();
  let obs_many = cordis_package_wasm::WasmPluginObserver::new();
  let man_many = WasmPluginManifest::new("many");
  let comp_many = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_many)),
          cordis_package_wasm::CompileOptions { manifest: Some(man_many.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_many.clone()), observer: Some(obs_many.clone()) },
    )
    .unwrap();
  let f_many = ctx.use_component_with(comp_many, Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).unwrap();
  assert_eq!(f_many.settle().await, cordis_core::FiberSnapshot::Active);
  let handle_many = obs_many.latest_handle().unwrap();

  let (bridge_el, svc_el) = crate::common::ssr_rpc_pair();
  let slot_many = WasmPluginHandleSlot::new();
  slot_many.set(handle_many);
  let caller_many = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_plugin_handle(slot_many);
  svc_el.call_with_context(&caller_many, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap()).await.unwrap();
  let collected = bridge_el.collect_head_elements("/", "Home").await;
  assert_eq!(collected.len(), MAX_COLLECTED_HEAD_ELEMENTS, "must cap collected head elements");

  // 4. collect_head_elements enforces MAX_COLLECTED_HEAD_BYTES cap across hooks.
  let chunk_css = "a".repeat(32 * 1024);
  let big_els = vec![SsrHeadElement::Style(chunk_css)];
  let wasm_big = dir.path().join("big.wasm");
  std::fs::write(&wasm_big, build_static_plugin_wasm(&encode_postcard(&big_els).unwrap(), b"")).unwrap();
  let obs_big = cordis_package_wasm::WasmPluginObserver::new();
  let man_big = WasmPluginManifest::new("big");
  let comp_big = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_big)),
          cordis_package_wasm::CompileOptions { manifest: Some(man_big.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_big.clone()), observer: Some(obs_big.clone()) },
    )
    .unwrap();
  let f_big = ctx.use_component_with(comp_big, Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).unwrap();
  assert_eq!(f_big.settle().await, cordis_core::FiberSnapshot::Active);
  let handle_big = obs_big.latest_handle().unwrap();

  let (bridge_bytes, svc_bytes) = crate::common::ssr_rpc_pair();
  let slot_big = WasmPluginHandleSlot::new();
  slot_big.set(handle_big);
  let hooks_needed = (MAX_COLLECTED_HEAD_BYTES / (32 * 1024)) + 2;
  let caller_big = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_trusted(true).with_plugin_handle(slot_big);
  for i in 0..hooks_needed {
    svc_bytes.call_with_context(&caller_big, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: i as i32, event_name: format!("head-{i}") }).unwrap()).await.unwrap();
  }
  let collected_bytes = bridge_bytes.collect_head_elements("/", "Home").await;
  assert_eq!(collected_bytes.len(), MAX_COLLECTED_HEAD_BYTES / (32 * 1024), "must stop once MAX_COLLECTED_HEAD_BYTES is reached");
});

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_builder_caps_slot_output_bounds_and_priority_ordering() {
  use cordis_package_wasm::decode_postcard;

  // 1. Custom builder global caps + per-owner O(1) quota + unregister decrement.
  let bridge = SsrBridge::new().with_max_global_head_hooks(2).with_max_global_slot_providers(3).with_max_rendered_slot_bytes(10);
  let svc = ssr_rpc_service(bridge.clone());
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 2, ..WasmResourceLimits::default() };
  let owner1 = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits);
  let owner2 = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits);

  // Global head hook cap of 2 across two owners.
  svc.call_with_context(&owner1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 10, event_name: "h1".into() }).unwrap()).await.unwrap();
  svc.call_with_context(&owner2, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 5, event_name: "h2".into() }).unwrap()).await.unwrap();
  let err =
    svc.call_with_context(&owner1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { priority: 1, event_name: "h3".into() }).unwrap()).await.expect_err("custom global head cap");
  assert!(err.contains("global head hook limit exceeded (max 2)"), "got: {err}");

  // Per-owner slot cap of 2 and slot priority ordering (lower priority value wins).
  let s1: cordis_package_sdk::services::ssr::RegisterSlotProviderResponse = decode_postcard(
    &svc
      .call_with_context(
        &owner1,
        "register_slot_provider",
        encode_postcard(&RegisterSlotProviderRequest { priority: 20, slot_name: "banner".into(), source: SlotProviderSource::Text("low".into()) }).unwrap(),
      )
      .await
      .unwrap(),
  )
  .unwrap();
  // Oversized text payload (> max_rendered_slot_bytes = 10) is rejected at registration time.
  let oversized_err = svc
    .call_with_context(
      &owner1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 5, slot_name: "banner".into(), source: SlotProviderSource::Text("hi<>&\"123456".into()) }).unwrap(),
    )
    .await
    .expect_err("oversized slot text payload must be rejected");
  assert!(oversized_err.contains("exceeds maximum allowed (10 bytes)"), "got: {oversized_err}");

  let s2: cordis_package_sdk::services::ssr::RegisterSlotProviderResponse = decode_postcard(
    &svc
      .call_with_context(
        &owner1,
        "register_slot_provider",
        encode_postcard(&RegisterSlotProviderRequest { priority: 5, slot_name: "banner".into(), source: SlotProviderSource::Text("hi<>&\"1234".into()) }).unwrap(),
      )
      .await
      .unwrap(),
  )
  .unwrap();
  let per_owner_err = svc
    .call_with_context(
      &owner1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 1, slot_name: "other".into(), source: SlotProviderSource::Text("x".into()) }).unwrap(),
    )
    .await
    .expect_err("per-plugin slot provider cap");
  assert!(per_owner_err.contains("slot provider limit exceeded (max 2)"), "got: {per_owner_err}");

  // Owner 2 can still register up to global cap 3, then 4th fails global cap.
  svc
    .call_with_context(
      &owner2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 1, slot_name: "utf8".into(), source: SlotProviderSource::Text("ééééé".into()) }).unwrap(),
    )
    .await
    .unwrap();
  let global_slot_err = svc
    .call_with_context(
      &owner2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 2, slot_name: "utf8".into(), source: SlotProviderSource::Text("z".into()) }).unwrap(),
    )
    .await
    .expect_err("custom global slot cap");
  assert!(global_slot_err.contains("global slot provider limit exceeded (max 3)"), "got: {global_slot_err}");

  // 2. Priority 5 wins over 20; render_slot caps HTML-escaped output to <= 10 bytes without splitting entities.
  // "hi<>&\"123456" -> raw truncated to 10 bytes = "hi<>&\"1234"; escaped char-by-char within 10 bytes = "hi&lt;&gt;" (10 bytes).
  let escaped = bridge.render_slot("banner", &[]).await.expect("banner slot");
  assert!(escaped.len() <= 10, "escaped slot must be <= 10 bytes, got {escaped:?} ({} bytes)", escaped.len());
  assert_eq!(escaped, "hi&lt;&gt;");

  // Multi-byte UTF-8 slot ("é" is 2 bytes each, 6 chars = 12 bytes) truncates cleanly on char boundary to 10 bytes (5 chars).
  let utf8_rendered = bridge.render_slot("utf8", &[]).await.expect("utf8 slot");
  assert_eq!(utf8_rendered, "ééééé");
  assert!(utf8_rendered.len() <= 10);

  // render_fragment RPC also caps raw slot text to max_rendered_slot_bytes.
  let frag_resp: RenderFragmentResponse = decode_postcard(
    &svc
      .call_with_context(&WasmRpcCallerContext::host(), "render_fragment", encode_postcard(&RenderFragmentRequest { path: "/".into(), fragment: "banner".into(), props: Vec::new() }).unwrap())
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(frag_resp.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("hi<>&\"1234".into())]));

  // Unregistering priority 5 promotes priority 20 ("low") and frees owner1 quota.
  svc.call_with_context(&owner1, "unregister_slot_provider", encode_postcard(&UnregisterSlotProviderRequest { slot_id: s2.slot_id }).unwrap()).await.unwrap();
  assert_eq!(bridge.render_slot("banner", &[]).await.as_deref(), Some("low"));
  svc
    .call_with_context(
      &owner1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { priority: 1, slot_name: "banner".into(), source: SlotProviderSource::Text("top".into()) }).unwrap(),
    )
    .await
    .expect("quota freed after unregister");
  assert_eq!(bridge.render_slot("banner", &[]).await.as_deref(), Some("top"));
  let _ = s1;
}

#[cfg(all(feature = "hmr", feature = "builder"))]
crate::common::mt_test!(hmr_watches_and_atomically_reloads_sidecar_manifest_with_rollback, async {
  let dir = TestProject::new("hmr-sidecar-manifest");
  let wasm_path = dir.path().join("plug.wasm");
  let sidecar_path = dir.path().join("plug.wasm.postcard");

  let v1_bytes = build_static_plugin_wasm(b"v1", b"ev1");
  let v1_hash = cordis_integrity::blake3_hash(&v1_bytes);
  std::fs::write(&wasm_path, &v1_bytes).unwrap();

  let mut m1 = WasmPluginManifest::new("plug-v1");
  m1.expected_blake3 = Some(v1_hash.to_hex());
  m1.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(128 * 1024), ..Default::default() });
  std::fs::write(&sidecar_path, encode_postcard(&m1).unwrap()).unwrap();

  let ctx = Context::new();
  let loader = crate::common::allow_unsigned_wasm_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), max_wait: Duration::from_millis(120), ..Default::default() });
  let obs = WasmPluginObserver::new();
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(m1.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(m1.clone()), observer: Some(obs.clone()) }).unwrap();
  hmr.register(&wasm_path, comp.clone(), m1.clone(), Some(obs)).unwrap();
  let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let fs = setup_local_fs();
  let watcher = hmr.watch_dir(&fs, url::Url::from_directory_path(dir.path()).unwrap()).unwrap();
  wait_watcher_ready(&watcher).await;
  let mut rx = hmr.subscribe();

  // 1. Update ONLY the sidecar manifest (.wasm.postcard) with new limits -> triggers watch reload (not skipped!).
  let mut m1_updated = m1.clone();
  m1_updated.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(256 * 1024), ..Default::default() });
  std::fs::write(&sidecar_path, encode_postcard(&m1_updated).unwrap()).unwrap();

  let ev1 = crate::common::next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev1, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "got: {ev1:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().limits.as_ref().and_then(|l| l.max_payload_bytes), Some(256 * 1024));

  // 2. Update both .wasm and .wasm.postcard with new expected_blake3 -> succeeds without IntegrityMismatch.
  let v2_bytes = build_static_plugin_wasm(b"v2", b"ev2");
  let v2_hash = cordis_integrity::blake3_hash(&v2_bytes);
  let mut m2 = WasmPluginManifest::new("plug-v2");
  m2.expected_blake3 = Some(v2_hash.to_hex());
  m2.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(512 * 1024), ..Default::default() });
  std::fs::write(&wasm_path, &v2_bytes).unwrap();
  std::fs::write(&sidecar_path, encode_postcard(&m2).unwrap()).unwrap();

  let ev2 = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev2, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "plug-v2"), "got: {ev2:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().name, "plug-v2");

  // 3. Write trapping .wasm + updated .wasm.postcard -> settle fails and rolls back manifest to plug-v2.
  let trap_bytes = build_trapping_init_plugin_wasm();
  let trap_hash = cordis_integrity::blake3_hash(&trap_bytes);
  let mut m3 = WasmPluginManifest::new("plug-v3-bad");
  m3.expected_blake3 = Some(trap_hash.to_hex());
  std::fs::write(&wasm_path, &trap_bytes).unwrap();
  std::fs::write(&sidecar_path, encode_postcard(&m3).unwrap()).unwrap();

  let ev3 = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev3, ReloadEvent::Failed { ref error, .. } if error.phase == ReloadErrorPhase::SettleRollback), "got: {ev3:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().name, "plug-v2", "manifest must roll back on settle failure");
  hmr.dispose();
});

#[cfg(all(feature = "hmr", feature = "builder"))]
crate::common::mt_test!(dev_no_hmr_skips_hmr_server_and_rebuilds_cleanly, async {
  let dir = TestProject::new("dev-no-hmr");
  let src_dir = dir.path().join("src_plug");
  std::fs::create_dir_all(&src_dir).unwrap();
  let out_wasm = dir.path().join("dist/plug.wasm");
  let marker_src = src_dir.join("main.rs");
  std::fs::write(&marker_src, "// v1\n").unwrap();

  // Write a valid .wasm fixture that the custom build command copies into dist/plug.wasm.
  let fixture_wasm = dir.path().join("fixture.wasm");
  std::fs::write(&fixture_wasm, build_static_plugin_wasm(b"ok", b"ev")).unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    format!(
      "- id: plug\n  name: dist/plug.wasm\n  builds:\n    - id: plug\n      source: src_plug\n      toolchain: rust\n      build: [cp, \"{}\", \"{}\"]\n      output: dist/plug.wasm\n",
      fixture_wasm.display(),
      out_wasm.display()
    ),
  )
  .unwrap();

  let hmr_port = crate::common::free_loopback_port();
  let env_opts = crate::common::no_env_opts();
  let dev_opts = DevOptions {
    config: WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      path: cfg_path.to_string_lossy().into_owned(),
      env: env_opts.clone(),
      allow_unsigned_wasm: true,
      ..Default::default()
    },
    env: env_opts,
    debounce_ms: 40,
    hmr_port,
    hmr_port_explicit: true,
    no_hmr: true,
    ..Default::default()
  };
  let env_res = cordis_cli::load_cli_env_for_config(&dev_opts.config.path, &dev_opts.config.env, Some(&BTreeMap::new())).unwrap();

  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
  let (tx, rx) = tokio::sync::oneshot::channel();
  let dev_task = tokio::spawn(async move {
    run_dev(dev_opts, cordis_cli::DevExec { cli_env: Some(&env_res), ..Default::default() }, async move {
      let _ = ready_tx.send(());
      let _ = rx.await;
    })
    .await
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("dev server startup timed out").expect("dev exited before ready");
  assert!(out_wasm.is_file(), "initial build artifact should exist");

  // With --no-hmr, the HMR HTTP server port must NOT be listening.
  assert!(tokio::net::TcpStream::connect(("127.0.0.1", hmr_port)).await.is_err(), "HMR port must not be bound when --no-hmr is set");

  // Trigger a source change and verify rebuild executes cleanly without HMR via event-driven watch.
  let watch_fs = cordis_fs::Fs::new();
  let _watch_mount = watch_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let out_dir = out_wasm.parent().expect("out_wasm parent");
  let out_url = url::Url::from_directory_path(std::fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf())).unwrap();
  let (chg_tx, mut chg_rx) = tokio::sync::mpsc::channel::<()>(8);
  let out_name = out_wasm.file_name().unwrap().to_string_lossy().into_owned();
  let out_watcher = watch_fs
    .watch_with(out_url, cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&out_name)))) })
    .unwrap();
  let out_unsub = out_watcher.on_change(move |_| {
    let _ = chg_tx.try_send(());
  });
  crate::common::wait_watcher_ready(&out_watcher).await;

  let v2_bytes = build_static_plugin_wasm(b"v2-rebuilt", b"ev");
  std::fs::write(&fixture_wasm, &v2_bytes).unwrap();
  std::fs::write(&marker_src, "// v2\n").unwrap();
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while std::fs::read(&out_wasm).ok().as_deref() != Some(v2_bytes.as_slice()) {
    tokio::time::timeout_at(deadline, chg_rx.recv()).await.expect("source change should trigger rebuild even with --no-hmr").expect("watcher channel closed");
  }
  out_unsub();
  out_watcher.dispose();

  let _ = tx.send(());
  let code = dev_task.await.unwrap().expect("dev should exit cleanly");
  assert_eq!(code, 0);
});

#[cfg(feature = "json")]
crate::common::mt_test!(cli_wasm_manifest_applies_to_cordis_yml_plugins_and_rejects_unnamed, async {
  let dir = TestProject::new("cli-wasm-manifest-yml");
  let wasm_a = dir.path().join("alpha.wasm");
  std::fs::write(&wasm_a, build_static_plugin_wasm(b"ok", b"ev")).unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: alpha\n  name: \"./alpha.wasm\"\n").unwrap();

  let man_a = dir.path().join("alpha.manifest.json");
  std::fs::write(&man_a, r#"{"name":"alpha","allowed_events":["ev:from-cli-manifest"]}"#).unwrap();

  let cfg = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    path: cfg_path.to_string_lossy().into_owned(),
    env: crate::common::no_env_opts(),
    allow_unsigned_wasm: true,
    wasm_plugins: Vec::new(),
    wasm_manifests: vec![man_a.to_string_lossy().into_owned()],
    ..Default::default()
  };
  let penv = BTreeMap::new();
  let rt = crate::common::boot_runtime_with_env(&cfg, &penv).await;
  let loaded = rt.include().wasm_plugins().all();
  assert_eq!(loaded.len(), 1);
  assert!(loaded[0].manifest.allowed_events.contains("ev:from-cli-manifest"), "manifest capabilities must apply to cordis.yml plugin by spec_id()");
  rt.shutdown().await;

  // Unnamed manifest must be rejected when config.wasm_plugins is empty.
  let unnamed = dir.path().join("unnamed.manifest.json");
  std::fs::write(&unnamed, r#"{"name":"","allowed_events":["ev:anon"]}"#).unwrap();
  let bad_cfg = WorkerConfig { wasm_manifests: vec![unnamed.to_string_lossy().into_owned()], ..cfg };
  let err = match crate::common::try_boot_runtime_with_env(&bad_cfg, Some(&penv)).await {
    Ok(_) => panic!("unnamed --wasm-manifest without --wasm must fail closed"),
    Err(e) => e,
  };
  assert!(err.to_string().contains("unnamed"), "unexpected error: {err}");
});

#[cfg(feature = "hmr")]
#[tokio::test]
async fn wasm_hmr_respects_configured_channel_capacity_and_clamps_zero() {
  let ctx = Context::new();
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap();

  // channel_capacity == 0 clamps to 1 without panicking.
  let hmr_zero = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { channel_capacity: 0, ..Default::default() });
  let mut rx_zero = hmr_zero.subscribe();
  hmr_zero.publish_event(ReloadEvent::FullReload { reason: "one".into() });
  hmr_zero.publish_event(ReloadEvent::FullReload { reason: "two".into() });
  assert!(matches!(tokio::time::timeout(Duration::from_secs(2), rx_zero.recv()).await.expect("recv timeout"), Err(tokio::sync::broadcast::error::RecvError::Lagged(1))));

  // channel_capacity == 2 retains 2 events and lags on the 3rd (proving it is not hardcoded to 64).
  let hmr_two = WasmHmr::new(ctx.clone(), loader, HmrConfig { channel_capacity: 2, ..Default::default() });
  let mut rx_two = hmr_two.subscribe();
  hmr_two.publish_event(ReloadEvent::FullReload { reason: "e1".into() });
  hmr_two.publish_event(ReloadEvent::FullReload { reason: "e2".into() });
  hmr_two.publish_event(ReloadEvent::FullReload { reason: "e3".into() });
  assert!(matches!(tokio::time::timeout(Duration::from_secs(2), rx_two.recv()).await.expect("recv timeout"), Err(tokio::sync::broadcast::error::RecvError::Lagged(1))));
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn template_config_schema_and_parser_validate_all_seven_limits_and_reject_unknown_keys() {
  #[cfg(feature = "json")]
  {
    let schema_str = cordis_cli::export_config_json_schema(Some("@cordisjs/template")).expect("export @cordisjs/template schema");
    let schema: serde_json::Value = serde_json::from_str(&schema_str).expect("valid JSON schema");
    let props = schema["properties"].as_object().expect("template schema properties");
    for key in ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard"] {
      assert!(props.contains_key(key), "template schema missing property `{key}`: {props:?}");
      assert_eq!(props[key]["minimum"].as_u64(), Some(1), "template schema `{key}` must require minimum 1");
    }
    assert_eq!(schema["additionalProperties"].as_bool(), Some(false), "template schema must reject unknown keys");
  }

  #[cfg(feature = "template")]
  {
    use cordis_cli::WorkerConfig;

    let dir = TestProject::new("tpl-cfg-limits");
    let boot_with = |yaml: &str| {
      let p = dir.path().join("cordis.yml");
      std::fs::write(&p, yaml).unwrap();
      let mut cfg = WorkerConfig { base_url: Some(dir.path().to_string_lossy().into_owned()), path: p.to_string_lossy().into_owned(), ..WorkerConfig::default() };
      cfg.env.no_env = true;
      cfg
    };

    // Valid config with all 7 numeric limits boots cleanly.
    let valid_cfg = boot_with(
      "- id: tpl\n  name: '@cordisjs/template'\n  config:\n    max_fuel: 1000\n    max_depth: 16\n    max_loop_iterations: 500\n    max_allocations: 2000\n    max_artifacts: 64\n    max_source_bytes: 8192\n    max_scoped_per_shard: 32\n",
    );
    let rt = crate::common::boot_runtime(&valid_cfg).await;
    rt.shutdown().await;

    // Every numeric limit must reject 0.
    for key in ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard"] {
      let bad_cfg = boot_with(&format!("- id: tpl\n  name: '@cordisjs/template'\n  config:\n    {key}: 0\n"));
      let err = crate::common::try_boot_runtime(&bad_cfg).await.err().unwrap_or_else(|| panic!("{key}=0 must be rejected"));
      assert!(err.to_string().contains(key) || err.to_string().contains(">= 1"), "unexpected error for {key}=0: {err}");
    }

    // Unknown keys must be rejected.
    let unk_cfg = boot_with("- id: tpl\n  name: '@cordisjs/template'\n  config:\n    unknown_knob: 1\n");
    let err = crate::common::try_boot_runtime(&unk_cfg).await.err().expect("unknown template config key must be rejected");
    assert!(err.to_string().contains("unknown_knob") || err.to_string().contains("unknown field"), "unexpected unknown-key error: {err}");
  }
}

#[test]
fn parse_fs_intercept_standalone_restrictions_fail_closed() {
  // Standalone `read_only: true` produces read-only permissions (never full read/write).
  let ro_only = ConfigValue::object(vec![("read_only".into(), cfg_val!(true))]);
  let parsed = parse_fs_intercept(&ro_only).expect("standalone read_only: true parses");
  let rules = parsed.rules().expect("read_only must produce explicit rules");
  assert_eq!(rules.len(), 1);
  assert!(!rules[0].permissions.contains(FsPermissionSet::WRITE), "read_only must not grant WRITE");
  assert!(rules[0].permissions.contains(FsPermissionSet::READ), "read_only must grant READ");

  // Unknown key in fs intercept object must fail closed.
  let bad_key = ConfigValue::object(vec![("root".into(), cfg_val!("data")), ("typo".into(), cfg_val!(true))]);
  crate::common::assert_err_contains(parse_fs_intercept(&bad_key), "invalid intercept.fs");
}

#[cfg(all(feature = "hmr", feature = "builder"))]
crate::common::mt_test!(sync_hmr_wasm_plugins_refreshes_after_config_reload_and_preserves_normal_hmr, async {
  let dir = TestProject::new("hmr-sync-config-reload");
  let wasm_path = dir.path().join("plug.wasm");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"v1", b"ev1")).unwrap();
  std::fs::write(&cfg_path, "- id: plug\n  name: ./plug.wasm\n  inject:\n    - std:custom\n  events:\n    - ev1\n").unwrap();

  let ctx = Context::new();
  let _prov_custom = ctx.provide_named("std:custom", Arc::new(1u32)).expect("provide std:custom");
  let _prov_extra = ctx.provide_named("std:extra", Arc::new(2u32)).expect("provide std:extra");
  let fs = Fs::new();
  let _mount = fs.mount("file://", Arc::new(LocalFs::new())).unwrap();

  let loader = crate::common::allow_unsigned_wasm_loader().with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2"]);
  let icfg = IncludeConfig { path: Url::from_file_path(&cfg_path).unwrap().to_string(), ..Default::default() };
  let inc = Include::start_with_wasm_loader(ctx.clone(), fs, icfg, ComponentMap::new(), loader.clone()).await.expect("start include");
  inc.settle().await.expect("settle include");

  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert_eq!(hmr.component_generation(&wasm_path), Some(1));

  // 1. Normal HMR reload advances component and generation; subsequent sync without config reload must keep them.
  std::fs::write(&wasm_path, build_static_plugin_wasm(b"v2", b"ev1")).unwrap();
  let ev1 = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev1, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "expected initial HMR reload to replace 1 fiber, got: {ev1:?}");
  let hmr_comp_id = hmr.get_component(&wasm_path).expect("hmr component after v2").id();
  assert_eq!(hmr.component_generation(&wasm_path), Some(2));

  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert_eq!(hmr.get_component(&wasm_path).expect("hmr component after noop sync").id(), hmr_comp_id, "sync without config reload must preserve HMR component");
  assert_eq!(hmr.component_generation(&wasm_path), Some(2), "sync without config reload must preserve HMR generation");

  // 2. Live config reload respawns the inner fiber with a new CoreComponent and reload_context.
  std::fs::write(&cfg_path, "- id: plug\n  name: ./plug.wasm\n  inject:\n    - std:custom\n    - std:extra\n  events:\n    - ev1\n    - ev2\n").unwrap();
  inc.refresh().await.expect("refresh include config");
  inc.settle().await.expect("settle refreshed include");

  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert_eq!(hmr.component_generation(&wasm_path), Some(1), "sync after config reload must re-register respawned component");
  assert_ne!(hmr.get_component(&wasm_path).expect("respawned component").id(), hmr_comp_id);

  std::fs::write(&wasm_path, build_static_plugin_wasm(b"v3", b"ev2")).unwrap();
  let ev2 = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev2, ReloadEvent::Reloaded { replaced_fibers, .. } if replaced_fibers >= 1), "HMR reload after config reload + sync must replace live fiber, got: {ev2:?}");
  let comp_v3 = hmr.get_component(&wasm_path).expect("hmr component after v3");
  assert!(comp_v3.inject_deps().contains("std:extra"), "updated decl inject deps must survive HMR reload after config reload");
  let man_v3 = hmr.manifest(&wasm_path).expect("hmr manifest after v3");
  assert!(man_v3.allowed_events.contains("ev2"), "updated inline manifest events must survive HMR reload after config reload");

  hmr.dispose();
  inc.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "template")]
#[tokio::test]
async fn template_component_preloads_from_disk_auto_registers_ssr_and_normalizes_intercept_alias() {
  let dir = TestProject::new("template-preload-ssr-alias");
  std::fs::create_dir_all(dir.path().join("pages")).unwrap();
  std::fs::write(dir.path().join("pages/index.cordis"), "<h1>Hello</h1>").unwrap();
  dir.write_file(
    "cordis.yml", r#"
- id: tpl
  name: "@cordisjs/template"
  intercept:
    template:
      namespace: "pages"
"#,
  );

  let cfg = WorkerConfig {
    path: dir.cfg_path().to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    watch: false,
    env: crate::common::no_env_opts(),
    ..Default::default()
  };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime with @cordisjs/template");

  // 1. Preload from disk on startup: pages/index.cordis is immediately renderable without manual register_template.
  let active = rt.template_services().active_services();
  assert_eq!(active.len(), 1);
  let rendered = active[0].render("pages/index.cordis", &HashMap::new()).expect("preloaded template must render");
  assert_eq!(rendered.html, "<h1>Hello</h1>");

  // 2. Auto-register SERVICE_SSR when @cordisjs/template is declared without @cordisjs/ssr.
  #[cfg(feature = "ssr")]
  {
    assert!(rt.ctx().get_named::<cordis_package_wasm::WasmRpcService>(cordis_package_sdk::SERVICE_SSR).is_some(), "@cordisjs/template must auto-register SERVICE_SSR");
  }

  // 3. "template" intercept alias normalizes to "std:template" in Include intercept resolution.
  let ws_alias = TestProject::new("template-intercept-alias");
  ws_alias.write_file(
    "cordis.yml", r#"
- id: reader
  name: tpl-probe
  inject:
    - template
  intercept:
    template:
      namespace: "pages"
"#,
  );
  let alias_ctx = cordis_core::Context::new();
  let alias_tpl = Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()));
  alias_tpl.register_template("pages/hello.cordis", "<span>scoped</span>").unwrap();
  let _prov = alias_ctx.provide(alias_tpl).expect("provide TemplateService");
  let seen_html = Arc::new(std::sync::Mutex::new(None::<String>));
  let seen_html_cb = Arc::clone(&seen_html);
  let comps = cordis_cli::ComponentMap::new();
  comps.register(
    "tpl-probe",
    cordis_core::Component::new(move |ctx| {
      let scoped = ctx.get_service::<cordis_template::TemplateService>().expect("std:template must be injected via template alias");
      let resp = cordis_template::TemplateService::call_with_cancel(&scoped, cordis_template::TemplateRequest { path: "hello.cordis".into(), props: HashMap::new() }, None)
        .expect("scoped render via template intercept alias");
      *seen_html_cb.lock().unwrap() = Some(resp.html);
      Ok(cordis_core::EffectOutput::None)
    }),
  );
  let (alias_fs, _alias_mount) = ws_alias.local_fs();
  let inc = cordis_cli::Include::start(alias_ctx, alias_fs, cordis_cli::IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.expect("start alias include");
  inc.settle().await.expect("settle alias include");
  assert_eq!(seen_html.lock().unwrap().as_deref(), Some("<span>scoped</span>"), "intercept: template must normalize to std:template and apply prefix");
  inc.dispose().await.expect("dispose alias include");

  rt.shutdown().await;
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_recompiles_before_full_reload_and_evicts_on_delete() {
  let dir = TestProject::new("template-hmr-reload-delete");
  let page = dir.path().join("index.cordis");
  std::fs::write(&page, "<p>initial</p>").unwrap();
  dir.write_file("cordis.yml", "- id: tpl\n  name: \"@cordisjs/template\"\n");

  let cfg = WorkerConfig {
    path: dir.cfg_path().to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    watch: false,
    env: crate::common::no_env_opts(),
    ..Default::default()
  };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");
  let svc = rt.template_services().active_services().into_iter().next().expect("active template service");
  assert_eq!(svc.render("index.cordis", &HashMap::new()).expect("preloaded initial").html, "<p>initial</p>");

  let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: Duration::from_millis(50), max_wait: Duration::from_millis(150), ..Default::default() });
  hmr.bind_template_registry(rt.template_services());
  let fs = setup_local_fs();
  let watcher = hmr.watch_dir(&fs, url::Url::from_directory_path(dir.path()).unwrap()).unwrap();
  wait_watcher_ready(&watcher).await;

  let mut rx = hmr.subscribe();

  // Edit template on disk -> cache MUST be recompiled BEFORE FullReload is delivered.
  std::fs::write(&page, "<p>updated</p>").unwrap();
  let ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(matches!(ev, ReloadEvent::FullReload { .. }));
  assert_eq!(svc.render("index.cordis", &HashMap::new()).expect("recompiled updated").html, "<p>updated</p>");

  // Delete template on disk -> cache MUST evict it before FullReload.
  std::fs::remove_file(&page).unwrap();
  let ev_del = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(matches!(ev_del, ReloadEvent::FullReload { .. }));
  assert!(svc.get_by_path("index.cordis").is_none(), "deleted template must be evicted from TemplateCache");

  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}

#[cfg(all(feature = "hmr", feature = "builder"))]
#[tokio::test]
async fn sync_hmr_unregisters_removed_plugins_and_include_reload_watch_fires_after_settle() {
  let dir = TestProject::new("hmr-sync-unregister-and-watch");
  let dir_a = dir.path().join("dir_a");
  let dir_b = dir.path().join("dir_b");
  let dir_c = dir.path().join("dir_c");
  std::fs::create_dir_all(&dir_a).unwrap();
  std::fs::create_dir_all(&dir_b).unwrap();
  std::fs::create_dir_all(&dir_c).unwrap();
  let wasm_a = dir_a.join("a.wasm");
  let wasm_b = dir_b.join("b.wasm");
  let wasm_c = dir_c.join("c.wasm");
  let bytes = build_static_plugin_wasm(b"ok", b"ev");
  std::fs::write(&wasm_a, &bytes).unwrap();
  std::fs::write(&wasm_b, &bytes).unwrap();
  std::fs::write(&wasm_c, &bytes).unwrap();

  dir.write_file("cordis.yml", "- id: plug-a\n  name: ./dir_a/a.wasm\n- id: plug-b\n  name: ./dir_b/b.wasm\n");
  let cfg = WorkerConfig {
    path: dir.cfg_path().to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    watch: false,
    allow_unsigned_wasm: true,
    env: crate::common::no_env_opts(),
    ..Default::default()
  };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  let mut reload_rx = rt.include().subscribe_reload();

  sync_hmr_wasm_plugins(&hmr, &rt.include().wasm_plugins());
  assert!(hmr.component_generation(&wasm_a).is_some(), "a.wasm should be registered");
  assert!(hmr.component_generation(&wasm_b).is_some(), "b.wasm should be registered");
  assert!(hmr.component_generation(&wasm_c).is_none(), "c.wasm should not be registered yet");

  // Edit cordis.yml: remove plug-a, keep plug-b, add plug-c in a new directory dir_c.
  dir.write_file("cordis.yml", "- id: plug-b\n  name: ./dir_b/b.wasm\n- id: plug-c\n  name: ./dir_c/c.wasm\n");
  rt.include().refresh().await.expect("refresh cordis.yml");
  reload_rx.changed().await.expect("subscribe_reload must publish revision after commit");
  rt.include().settle().await.expect("settle reloaded fibers");

  sync_hmr_wasm_plugins(&hmr, &rt.include().wasm_plugins());
  assert!(hmr.component_generation(&wasm_a).is_none(), "removed a.wasm must be unregistered from WasmHmr");
  assert!(hmr.component_generation(&wasm_b).is_some(), "kept b.wasm must remain registered");
  assert!(hmr.component_generation(&wasm_c).is_some(), "added c.wasm must be registered");

  hmr.dispose();
  rt.shutdown().await;
}

#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
struct TemplateHmrHarness {
  port: u16,
  rt: cordis_cli::NativeRuntime,
  hmr: WasmHmr,
  watcher: Arc<cordis_fs::Watcher>,
  rx: tokio::sync::broadcast::Receiver<cordis_cli::HmrEventEnvelope>,
}

#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
impl TemplateHmrHarness {
  async fn boot(dir: &TestProject, hmr_cfg: HmrConfig) -> Self {
    dir.write_file(
      "cordis.yml",
      r#"
- id: srv
  name: "@cordisjs/server"
  config:
    host: "127.0.0.1"
    port: 0
- id: tpl
  name: "@cordisjs/template"
  config:
    dir: "pages"
    render_options:
      nonce_policy: "disabled"
      emit_link_headers: false
    routes:
      "/": "index.cordis"
"#,
    );
    let cfg = dir.worker_config_no_env();
    let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime with server + template routes");
    let port = rt.ctx().get_service::<cordis_server::Server>().expect("Server service registered").port();
    let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), hmr_cfg);
    hmr.bind_template_registry(rt.template_services());
    let fs = setup_local_fs();
    let watcher = hmr.watch_dir(&fs, url::Url::from_directory_path(dir.path()).unwrap()).unwrap();
    wait_watcher_ready(&watcher).await;
    let rx = hmr.subscribe();
    Self { port, rt, hmr, watcher, rx }
  }

  async fn get(&self, path: &str) -> String {
    crate::common::send_raw_http_get(self.port, path).await
  }

  async fn shutdown(self) {
    self.watcher.dispose();
    self.hmr.dispose();
    self.rt.shutdown().await;
  }
}

#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test]
async fn template_routes_render_over_http_and_update_after_hmr_edit() {
  let dir = TestProject::new("template-routes-http-hmr");
  let page = dir.write_file("pages/index.cordis", "<h1>Hello v1</h1>");
  let mut harness = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(50), max_wait: Duration::from_millis(150), ..Default::default() }).await;

  // Initial HTTP GET renders mounted template with HTTP 200.
  let resp1 = harness.get("/").await;
  assert!(resp1.starts_with("HTTP/1.1 200"), "expected 200 before HMR edit, got: {resp1:?}");
  assert!(resp1.contains("<h1>Hello v1</h1>"), "expected initial HTML, got: {resp1:?}");

  std::fs::write(&page, "<h1>Hello v2</h1>").unwrap();
  let ev = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(matches!(ev, ReloadEvent::FullReload { .. }));

  // Subsequent HTTP GET must render updated HTML with HTTP 200 (never 404).
  let resp2 = harness.get("/").await;
  assert!(resp2.starts_with("HTTP/1.1 200"), "expected 200 after HMR edit, got: {resp2:?}");
  assert!(resp2.contains("<h1>Hello v2</h1>"), "expected updated HTML after HMR edit, got: {resp2:?}");

  harness.shutdown().await;
}

#[cfg(feature = "template")]
#[test]
fn template_schema_validates_dir_root_routes_and_render_options() {
  let (schema, _, _) = cordis_cli::builtin_config_schema(Some("@cordisjs/template")).expect("@cordisjs/template schema");
  let valid_map = cfg_val!({
    "dir": "pages",
    "root": "pages",
    "routes": { "/": "index.cordis", "/stream": { "template": "stream.cordis", "stream": true } },
    "render_options": {
      "nonce_policy": "disabled",
      "error_mode": "strict",
      "streaming_mode": "in_order",
      "boundary_timeout_ms": 1000,
      "render_timeout_ms": 0,
      "max_output_bytes": 65536,
      "max_suspense_boundaries": 8,
      "emit_link_headers": false
    }
  });
  assert!(schema.validate(&valid_map).is_ok(), "map routes + dir/root/render_options must validate: {:?}", schema.validate(&valid_map));

  let valid_list = cfg_val!({
    "dir": "pages",
    "routes": [{ "path": "/", "template": "index.cordis", "stream": false }]
  });
  assert!(schema.validate(&valid_list).is_ok(), "list routes must validate: {:?}", schema.validate(&valid_list));

  let invalid_unknown = cfg_val!({ "dir": "pages", "bogus_field": 1 });
  crate::common::assert_err_contains(schema.validate(&invalid_unknown), "bogus_field");
}

#[cfg(feature = "template")]
#[test]
fn template_schema_composes_cordis_template_config_schema_with_full_parity() {
  use cordis_spec::{ObjectAdditional, SchemaType};

  let (cli_schema, title, _) = cordis_cli::builtin_config_schema(Some("@cordisjs/template")).expect("@cordisjs/template schema");
  let (alias_schema, alias_title, _) = cordis_cli::builtin_config_schema(Some("template")).expect("template alias schema");
  assert_eq!(title, "@cordisjs/template");
  assert_eq!(alias_title, "@cordisjs/template");
  assert!(std::ptr::eq(cli_schema, alias_schema), "template alias must return the exact same schema");

  let crate_schema = cordis_template::config_schema();
  let cli_only_keys = ["dir", "root", "routes"];

  // Structural parity: omitting CLI-only fields yields the exact cordis_template::config_schema()
  // (field names, types, constraints, descriptions, and ObjectAdditional::Closed).
  assert_eq!(cli_schema.clone().omit(cli_only_keys), *crate_schema);

  let SchemaType::Object { fields: cli_fields, additional: cli_additional, .. } = cli_schema else {
    panic!("expected Object schema for @cordisjs/template");
  };
  let SchemaType::Object { fields: crate_fields, additional: crate_additional, .. } = crate_schema else {
    panic!("expected Object schema for cordis_template::config_schema()");
  };
  assert_eq!(*cli_additional, ObjectAdditional::Closed, "merged CLI schema must remain strictly closed");
  assert_eq!(*crate_additional, ObjectAdditional::Closed, "crate schema must remain strictly closed");

  for key in cli_only_keys {
    assert!(cli_fields.contains_key(key), "CLI schema must define CLI-only field `{key}`");
    assert!(!crate_fields.contains_key(key), "crate schema must not define CLI-only field `{key}`");
  }

  let positive_limits = ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard", "max_concurrent_renders"];
  for key in positive_limits {
    assert_eq!(cli_fields.get(key), crate_fields.get(key), "numeric limit `{key}` must match crate schema");
    assert!(cli_schema.validate(&cfg_val!({ key => 1 })).is_ok(), "`{key}` = 1 must validate");
    assert!(cli_schema.validate(&cfg_val!({ key => 0 })).is_err(), "`{key}` = 0 must fail validation");
  }
  assert_eq!(cli_fields.get("render_permit_timeout_ms"), crate_fields.get("render_permit_timeout_ms"));
  assert!(cli_schema.validate(&cfg_val!({ "render_permit_timeout_ms": 0 })).is_ok());
  assert!(cli_schema.validate(&cfg_val!({ "render_permit_timeout_ms": -1 })).is_err());

  let render_options_field = cli_fields.get("render_options").expect("render_options field");
  assert_eq!(Some(render_options_field), crate_fields.get("render_options"), "render_options must match crate schema");
  let SchemaType::Object { fields: ro_fields, additional: ro_additional, .. } = &render_options_field.schema else {
    panic!("expected Object schema for render_options");
  };
  assert_eq!(*ro_additional, ObjectAdditional::Closed, "render_options must reject unknown fields");
  for key in ["nonce_policy", "error_mode", "streaming_mode", "boundary_timeout_ms", "render_timeout_ms", "max_output_bytes", "max_suspense_boundaries", "emit_link_headers"] {
    assert!(ro_fields.contains_key(key), "render_options must contain `{key}`");
  }
  assert_eq!(ro_fields.len(), 8, "render_options must have exactly 8 fields");

  // Full combined payload: all 9 numeric limits + all 8 render_options + CLI-only dir/root/routes.
  let full_valid = cfg_val!({
    "max_fuel": 10000,
    "max_depth": 32,
    "max_loop_iterations": 1000,
    "max_allocations": 4096,
    "max_artifacts": 64,
    "max_source_bytes": 65536,
    "max_scoped_per_shard": 32,
    "max_concurrent_renders": 16,
    "render_permit_timeout_ms": 0,
    "dir": "pages",
    "root": "pages",
    "routes": { "/": "index.cordis", "/stream": { "template": "stream.cordis", "stream": true } },
    "render_options": {
      "nonce_policy": "per-request",
      "error_mode": "fallback",
      "streaming_mode": "out-of-order",
      "boundary_timeout_ms": 0,
      "render_timeout_ms": 5000,
      "max_output_bytes": 1024,
      "max_suspense_boundaries": 4,
      "emit_link_headers": true
    }
  });
  assert!(cli_schema.validate(&full_valid).is_ok(), "full combined config must validate: {:?}", cli_schema.validate(&full_valid));

  // Invalid render_options values and unknown nested/top-level keys must be rejected.
  for bad in [
    cfg_val!({ "render_options": { "nonce_policy": "invalid" } }),
    cfg_val!({ "render_options": { "error_mode": "lenient" } }),
    cfg_val!({ "render_options": { "streaming_mode": "random" } }),
    cfg_val!({ "render_options": { "boundary_timeout_ms": -1 } }),
    cfg_val!({ "render_options": { "render_timeout_ms": -1 } }),
    cfg_val!({ "render_options": { "max_output_bytes": 0 } }),
    cfg_val!({ "render_options": { "max_suspense_boundaries": 0 } }),
    cfg_val!({ "render_options": { "emit_link_headers": "yes" } }),
    cfg_val!({ "render_options": { "unknown_render_opt": true } }),
    cfg_val!({ "unknown_top_level": true }),
  ] {
    assert!(cli_schema.validate(&bad).is_err(), "expected validation failure for {bad:?}");
  }
}

#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_reloads_reverse_dependents_and_enforces_root_dir_eviction_and_isolation() {
  let dir = TestProject::new("template-hmr-rev-deps-and-root");
  let badge = dir.write_file("pages/badge.cordis", "<span>Badge v1</span>");
  let _index = dir.write_file("pages/index.cordis", "---\nimport Badge from './badge.cordis';\n---\n<main><Badge /></main>");
  let extra = dir.write_file("pages/extra.cordis", "<p>Extra</p>");
  let outside = dir.write_file("outside.cordis", "<p>Outside v1</p>");

  let mut harness = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(40), max_wait: Duration::from_millis(120), ..Default::default() }).await;

  let resp1 = harness.get("/").await;
  assert!(resp1.starts_with("HTTP/1.1 200") && resp1.contains("Badge v1"), "initial render: {resp1:?}");

  // 1. Editing imported component `pages/badge.cordis` reloads reverse dependent `pages/index.cordis` (never 404).
  std::fs::write(&badge, "<span>Badge v2</span>").unwrap();
  let _ = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  let resp2 = harness.get("/").await;
  assert!(resp2.starts_with("HTTP/1.1 200") && resp2.contains("Badge v2"), "reverse dependent must render v2: {resp2:?}");

  // 2. Editing out-of-root `outside.cordis` must NOT leak into the `pages`-scoped template cache
  //    or trigger an out-of-root reload event.
  std::fs::write(&outside, "<p>Outside v2</p>").unwrap();
  std::fs::write(&badge, "<span>Badge v3</span>").unwrap();
  let ev = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  if let ReloadEvent::FullReload { reason } = &ev {
    assert!(!reason.contains("outside.cordis"), "out-of-root edit must not trigger reload: {reason}");
  }
  let resp3 = harness.get("/").await;
  assert!(resp3.starts_with("HTTP/1.1 200") && resp3.contains("Badge v3"), "in-root edit after out-of-root edit must render v3: {resp3:?}");
  let tpl_svcs = harness.rt.template_services().active_services();
  crate::common::assert_err_contains(tpl_svcs[0].render("outside.cordis", &HashMap::new()), "outside.cordis");

  // 3. Deleting `pages/extra.cordis` evicts it from the cache.
  assert!(tpl_svcs[0].render("extra.cordis", &HashMap::new()).is_ok(), "extra.cordis must be preloaded before deletion");
  std::fs::remove_file(&extra).unwrap();
  let _ = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  crate::common::assert_err_contains(tpl_svcs[0].render("extra.cordis", &HashMap::new()), "extra.cordis");

  harness.shutdown().await;
}

#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_overflow_rescans_and_reloads_template_cache() {
  let dir = TestProject::new("template-hmr-overflow-rescan");
  let index = dir.write_file("pages/index.cordis", "<h1>Overflow v1</h1>");
  let other = dir.write_file("pages/other.cordis", "<p>Other v1</p>");

  // max_pending: 1 forces watch queue overflow when 2 files change in the same debounce window.
  let mut harness = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(60), max_wait: Duration::from_millis(200), max_pending: 1, ..Default::default() }).await;

  std::fs::write(&index, "<h1>Overflow v2</h1>").unwrap();
  std::fs::write(&other, "<p>Other v2</p>").unwrap();
  let _ = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::FullReload { reason } if reason.contains("overflow"))).await;

  let resp = harness.get("/").await;
  assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("Overflow v2"), "overflow rescan must reload templates: {resp:?}");

  harness.shutdown().await;
}

#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_single_file_o1_reload_and_compile_error_overlay() {
  let dir = TestProject::new("template-hmr-o1-and-compile-err");
  let index = dir.write_file("pages/index.cordis", "<h1>Initial v1</h1>");
  for i in 0..40 {
    dir.write_file(&format!("pages/sibling_{i:02}.cordis"), format!("<p>Sibling {i}</p>"));
  }

  let mut harness = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(40), max_wait: Duration::from_millis(120), ..Default::default() }).await;

  let tpl_svc = harness.rt.template_services().active_services().into_iter().next().expect("active template service");
  let cache = tpl_svc.cache();
  // Remove one sibling from cache manually: an O(1) single-file edit to `index.cordis` must NOT
  // walk the directory or restore unrelated siblings via `collect_disk_templates`.
  assert!(!cordis_core::lock::write(&cache).remove_path(Path::new("sibling_00.cordis")).is_empty());
  assert!(cordis_core::lock::read(&cache).get_by_path(Path::new("sibling_00.cordis")).is_none());

  // 1. Single-file valid edit reloads `index.cordis` cleanly without scanning/restoring `sibling_00.cordis`.
  std::fs::write(&index, "<h1>Updated v2</h1>").unwrap();
  let _ = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  let resp = harness.get("/").await;
  assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("Updated v2"), "expected v2: {resp:?}");
  assert!(cordis_core::lock::read(&cache).get_by_path(Path::new("sibling_00.cordis")).is_none(), "single-file template edit must be O(1) and not walk/restore unrelated templates");

  // 2. Saving a syntactically invalid template emits `ReloadEvent::Failed` (Compile) and suppresses `FullReload`.
  std::fs::write(&index, "<div>{ unclosed").unwrap();
  let ev = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::FullReload { .. })).await;
  match ev {
    ReloadEvent::Failed { path, error } => {
      assert!(path.contains("index.cordis"), "unexpected path: {path}");
      assert_eq!(error.phase, ReloadErrorPhase::Compile);
      assert!(!error.message.is_empty(), "compile error message must be non-empty");
    }
    other => panic!("expected ReloadEvent::Failed on syntax error, got: {other:?}"),
  }
  // Verify no stray FullReload followed in the same batch.
  assert!(harness.rx.try_recv().is_err(), "FullReload must be suppressed when template compile fails");

  // 3. Fixing the syntax error recompiles cleanly and emits `ReloadEvent::FullReload`.
  std::fs::write(&index, "<h1>Recovered v3</h1>").unwrap();
  let _ = next_hmr_event(&mut harness.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  let resp3 = harness.get("/").await;
  assert!(resp3.starts_with("HTTP/1.1 200") && resp3.contains("Recovered v3"), "expected v3: {resp3:?}");

  harness.shutdown().await;
}

#[cfg(all(feature = "hmr", feature = "builder"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_reload_preserves_cli_inject_for_unsigned_plugin_and_ignores_for_signed() {
  let dir = TestProject::new("hmr-cli-inject-reload");
  let unsigned_path = dir.path().join("unsigned.wasm");
  let signed_path = dir.path().join("signed.wasm");
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.path().join("dev.ml-dsa-65.pk");
  std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();

  let v1 = v_bytes("1.0.0", 1, b"ev1");
  let v2 = v_bytes("2.0.0", 2, b"ev2");
  std::fs::write(&unsigned_path, &v1).unwrap();
  write_signed_wasm(&kp, &signed_path, &v1, Some("signed-plug"));

  dir.write_file("cordis.yml", "- id: unsigned-plug\n  name: ./unsigned.wasm\n- id: signed-plug\n  name: ./signed.wasm\n");
  let cfg = WorkerConfig {
    path: dir.cfg_path().to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    watch: false,
    allow_unsigned_wasm: true,
    trust_keys: vec![pk_path.to_string_lossy().into_owned()],
    wasm_inject: vec!["fs".into()],
    env: no_env_opts(),
    ..Default::default()
  };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime with wasm_inject");
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  sync_hmr_wasm_plugins(&hmr, &rt.include().wasm_plugins());

  // Initial state: unsigned plugin receives `--wasm-inject fs`, signed plugin ignores it.
  let unsigned_init = hmr.get_component(&unsigned_path).expect("unsigned component registered");
  assert!(unsigned_init.inject_deps().contains("fs"), "unsigned plugin must have cli_inject `fs` at boot: {:?}", unsigned_init.inject_deps().names());
  let signed_init = hmr.get_component(&signed_path).expect("signed component registered");
  assert!(!signed_init.inject_deps().contains("fs"), "signed plugin must ignore cli_inject `fs` at boot: {:?}", signed_init.inject_deps().names());

  // Hot-reload both plugins with new bytes.
  write_wasm_atomic(&unsigned_path, &v2);
  write_signed_wasm(&kp, &signed_path, &v2, Some("signed-plug"));
  let events = hmr.reload_paths(&[unsigned_path.to_string_lossy().into_owned(), signed_path.to_string_lossy().into_owned()]).await;
  assert_eq!(events.len(), 2);
  for ev in &events {
    assert!(matches!(ev, ReloadEvent::Reloaded { .. }), "expected Reloaded, got: {ev:?}");
  }

  let unsigned_after = hmr.get_component(&unsigned_path).expect("unsigned component after reload");
  assert!(unsigned_after.inject_deps().contains("fs"), "unsigned plugin must preserve cli_inject `fs` across HMR reload: {:?}", unsigned_after.inject_deps().names());
  let signed_after = hmr.get_component(&signed_path).expect("signed component after reload");
  assert!(!signed_after.inject_deps().contains("fs"), "signed plugin must continue ignoring cli_inject `fs` across HMR reload: {:?}", signed_after.inject_deps().names());

  hmr.dispose();
  rt.shutdown().await;
}

#[cfg(all(unix, feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_evicts_deleted_nested_files_and_dirs_under_symlinked_root() {
  let dir = TestProject::new("template-hmr-symlink-eviction");
  let real_root = dir.path().join("real_pages");
  let symlink_root = dir.path().join("linked_pages");
  let outside_dir = dir.path().join("outside");
  std::fs::create_dir_all(real_root.join("sub")).unwrap();
  std::fs::create_dir_all(real_root.join("nested/deep")).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(real_root.join("sub/page.cordis"), "<p>page</p>").unwrap();
  std::fs::write(real_root.join("nested/deep/leaf.cordis"), "<p>leaf</p>").unwrap();
  std::fs::write(real_root.join("keep.cordis"), "<p>keep</p>").unwrap();
  let outside_file = outside_dir.join("other.cordis");
  std::fs::write(&outside_file, "<p>outside</p>").unwrap();
  symlink(&real_root, &symlink_root).unwrap();

  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc.register_template("sub/page.cordis", "<p>page</p>").unwrap();
  svc.register_template("nested/deep/leaf.cordis", "<p>leaf</p>").unwrap();
  svc.register_template("keep.cordis", "<p>keep</p>").unwrap();

  let registry = TemplateServiceRegistry::new();
  registry.register_with_root(Arc::clone(&svc), Some(symlink_root.clone()));

  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  hmr.bind_template_registry(&registry);

  let sym_page = symlink_root.join("sub/page.cordis");
  let sym_leaf = symlink_root.join("nested/deep/leaf.cordis");
  let sym_keep = symlink_root.join("keep.cordis");
  assert!(
    hmr
      .reload_template_paths_for_test(&[
        (sym_page.clone(), cordis_fs::WatchEventKind::Modify),
        (sym_leaf.clone(), cordis_fs::WatchEventKind::Modify),
        (sym_keep.clone(), cordis_fs::WatchEventKind::Modify),
      ])
      .await
  );
  let cache = svc.cache();
  let known = hmr.tracked_template_known_paths(&cache).expect("tracked cache");
  assert!(known.contains(Path::new("sub/page.cordis")));
  assert!(known.contains(Path::new("nested/deep/leaf.cordis")));
  assert!(known.contains(Path::new("keep.cordis")));

  // 1. Delete a nested template file through the symlink path -> evicted from TemplateCache and known_paths.
  std::fs::remove_file(&sym_page).unwrap();
  assert!(hmr.reload_template_paths_for_test(&[(sym_page, cordis_fs::WatchEventKind::Remove)]).await);
  assert!(svc.get_by_path("sub/page.cordis").is_none(), "deleted nested template under symlink must be evicted from TemplateCache");
  let known_after_file = hmr.tracked_template_known_paths(&cache).expect("tracked cache");
  assert!(!known_after_file.contains(Path::new("sub/page.cordis")), "deleted nested template under symlink must be removed from known_paths");
  assert!(svc.get_by_path("nested/deep/leaf.cordis").is_some());
  assert!(known_after_file.contains(Path::new("nested/deep/leaf.cordis")));

  // 2. Delete an entire nested directory through the symlink path -> RemoveDir alone evicts cleanly without synthetic per-file Remove events.
  let sym_nested_dir = symlink_root.join("nested");
  std::fs::remove_dir_all(&sym_nested_dir).unwrap();
  assert!(hmr.reload_template_paths_for_test(&[(sym_nested_dir, cordis_fs::WatchEventKind::RemoveDir)]).await, "RemoveDir under symlinked root must match path_in_root");
  assert!(svc.get_by_path("nested/deep/leaf.cordis").is_none(), "deleted template in removed nested dir under symlink must be evicted from TemplateCache");
  let known_after_dir = hmr.tracked_template_known_paths(&cache).expect("tracked cache");
  assert!(!known_after_dir.contains(Path::new("nested/deep/leaf.cordis")), "deleted template in removed nested dir under symlink must be removed from known_paths");
  assert!(svc.get_by_path("keep.cordis").is_some());
  assert!(known_after_dir.contains(Path::new("keep.cordis")));

  // 3. Deleting an out-of-root template must not touch the symlink-rooted cache.
  std::fs::remove_file(&outside_file).unwrap();
  assert!(!hmr.reload_template_paths_for_test(&[(outside_file, cordis_fs::WatchEventKind::Remove)]).await);
  assert!(svc.get_by_path("keep.cordis").is_some());

  // 4. Intermediate directory symlink escaping root and broken symlink must be strictly rejected.
  let secret_dir = dir.path().join("secret_outside");
  std::fs::create_dir_all(&secret_dir).unwrap();
  std::fs::write(secret_dir.join("leak.cordis"), "<p>leaked</p>").unwrap();
  let escape_link = real_root.join("escape_dir");
  symlink(&secret_dir, &escape_link).unwrap();
  let broken_link = real_root.join("broken_dir");
  symlink(dir.path().join("does_not_exist_dir"), &broken_link).unwrap();

  let escaped_event = symlink_root.join("escape_dir/leak.cordis");
  assert!(!hmr.reload_template_paths_for_test(&[(escaped_event, cordis_fs::WatchEventKind::Modify)]).await, "intermediate symlink escaping root must be rejected");
  assert!(svc.get_by_path("escape_dir/leak.cordis").is_none(), "escaped template must never enter TemplateCache");

  let broken_event = symlink_root.join("broken_dir/ghost.cordis");
  assert!(!hmr.reload_template_paths_for_test(&[(broken_event, cordis_fs::WatchEventKind::Modify)]).await, "broken symlink inside root must be rejected");
  assert!(svc.get_by_path("broken_dir/ghost.cordis").is_none(), "broken symlink template must never enter TemplateCache");

  hmr.dispose();
}
