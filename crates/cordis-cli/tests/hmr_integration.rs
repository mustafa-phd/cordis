#![forbid(unsafe_code)]
#![cfg(all(feature = "hmr", not(target_arch = "wasm32")))]

#[path = "hmr_integration/common.rs"]
mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cordis_cli::hmr::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrConfig,
    HmrError, HmrHttpControl, HmrReloadRequest, HmrReloadResponse, JS_CONTENT_TYPE,
    POSTCARD_CONTENT_TYPE, ReloadError, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr,
    decode_postcard, encode_postcard, is_css_path, is_forbidden_native_extension, is_wasm_path,
    loopback_bind_addr,
};
use cordis_core::{Component, Context, FiberOptions, FiberSnapshot};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmTrustPolicy,
};
use ntex::http::body::{Body, ResponseBody};
use ntex::util::Bytes;
use ntex::web::test::TestRequest;
use sonic_rs::JsonValueTrait;

use common::{
    PluginVersion, TempDir, build_static_plugin_wasm, build_trapping_init_plugin_wasm,
    extract_body_bytes, setup_local_fs,
};

fn test_loader() -> WasmPluginLoader {
    WasmPluginLoader::with_defaults()
        .expect("create WasmPluginLoader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
}

fn load_comp(
    loader: &WasmPluginLoader,
    path: &Path,
    man: &WasmPluginManifest,
    obs: Option<WasmPluginObserver>,
) -> Component {
    let compiled = loader
        .compile_file_with_manifest(path, man)
        .expect("compile wasm");
    loader
        .into_component_with_manifest(compiled, man, obs)
        .expect("into_component")
}

async fn mount_comp(ctx: &Context, comp: Component) {
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .expect("mount component");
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

    let err = ReloadError {
        phase: ReloadErrorPhase::SettleRollback,
        plugin_name: "demo".into(),
        path: "/tmp/demo.wasm".into(),
        message: "trapped".into(),
        fiber_ids: vec![7],
    };
    assert!(err.to_string().contains("demo"));
    assert!(err.to_string().contains("trapped"));

    let req = HmrReloadRequest {
        paths: vec!["/a.wasm".into()],
    };
    let encoded = encode_postcard(&req).expect("encode req");
    let decoded: HmrReloadRequest = decode_postcard(&encoded).expect("decode req");
    assert_eq!(decoded, req);

    let resp = HmrReloadResponse {
        results: vec![
            ReloadEvent::Connected { latest_seq: 1 },
            ReloadEvent::FullReload {
                reason: "lagged".into(),
            },
            ReloadEvent::Reloaded {
                path: "/a.wasm".into(),
                plugin_name: "a".into(),
                replaced_fibers: 1,
            },
            ReloadEvent::Failed {
                path: "/a.wasm".into(),
                error: err,
            },
            ReloadEvent::Skipped {
                path: "/b.wasm".into(),
                reason: "duplicate".into(),
            },
            ReloadEvent::Custom {
                event: "app:ping".into(),
                payload: "ok".into(),
            },
            ReloadEvent::CssUpdated {
                path: "/a.css".into(),
                href: "/a.css".into(),
                timestamp_ms: 42,
            },
        ],
    };
    let expected_types = [
        "connected",
        "full-reload",
        "reloaded",
        "failed",
        "skipped",
        "custom",
        "css-update",
    ];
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
    let v1 = encode_postcard(&PluginVersion {
        version: "v1".into(),
        build: 1,
    })
    .unwrap();
    let v2 = encode_postcard(&PluginVersion {
        version: "v2".into(),
        build: 2,
    })
    .unwrap();
    std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"ev1")).unwrap();

    let ctx = Context::new();
    let loader = test_loader();
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let man = WasmPluginManifest::new("counter");

    // Forbidden native extensions & non-.wasm paths are rejected on register.
    let dummy_comp = load_comp(&loader, &wasm_path, &man, None);
    assert!(matches!(
        hmr.register(
            dir.path().join("bad.so"),
            dummy_comp.clone(),
            man.clone(),
            None
        ),
        Err(HmrError::ForbiddenNativeExtension(_))
    ));
    assert!(matches!(
        hmr.register(dir.path().join("bad.js"), dummy_comp, man.clone(), None),
        Err(HmrError::Invalid(_))
    ));

    // Register real plugin with observer and boot fiber.
    let obs1 = WasmPluginObserver::new();
    let comp1 = load_comp(&loader, &wasm_path, &man, Some(obs1.clone()));
    hmr.register(&wasm_path, comp1.clone(), man, Some(obs1))
        .unwrap();
    mount_comp(&ctx, comp1.clone()).await;
    assert_eq!(hmr.get_component(&wasm_path).unwrap().id(), comp1.id());
    let init1 = hmr
        .latest_observer(&wasm_path)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output::<PluginVersion>()
        .unwrap();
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
    let init2 = hmr
        .latest_observer(&wasm_path)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output::<PluginVersion>()
        .unwrap();
    assert_eq!(init2.build, 2);

    // 2. Corrupt bytes fail in Compile phase and keep comp2 active.
    std::fs::write(&wasm_path, b"not-valid-wasm").unwrap();
    let fail_compile = hmr.reload_path(&wasm_path).await;
    assert!(matches!(
        fail_compile,
        ReloadEvent::Failed {
            error: ReloadError {
                phase: ReloadErrorPhase::Compile,
                ..
            },
            ..
        }
    ));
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

    let v1 = encode_postcard(&PluginVersion {
        version: "v1".into(),
        build: 1,
    })
    .unwrap();
    let v2 = encode_postcard(&PluginVersion {
        version: "v2".into(),
        build: 2,
    })
    .unwrap();
    let wasm_v1 = build_static_plugin_wasm(&v1, b"e1");
    let wasm_v2 = build_static_plugin_wasm(&v2, b"e2");
    std::fs::write(&wasm_path, &wasm_v1).unwrap();
    std::fs::write(&css_path, "body { color: black; }").unwrap();

    let ctx = Context::new();
    let loader = test_loader();
    let hmr = WasmHmr::new(
        ctx.clone(),
        loader.clone(),
        HmrConfig {
            debounce: Duration::from_millis(30),
        },
    );
    let man = WasmPluginManifest::new("watched");
    let comp = load_comp(&loader, &wasm_path, &man, None);
    hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
    mount_comp(&ctx, comp).await;

    let fs = setup_local_fs();
    let mut rx = hmr.subscribe();
    let dir_url = url::Url::from_directory_path(dir.path()).expect("dir file:// URL");
    let _watcher = hmr.watch_dir(&fs, dir_url).expect("watch_dir");
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Modify wasm -> debounced Reloaded event.
    std::fs::write(&wasm_path, &wasm_v2).unwrap();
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
    std::fs::write(&wasm_path, &wasm_v2).unwrap();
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
    let v1 = encode_postcard(&PluginVersion {
        version: "v1".into(),
        build: 1,
    })
    .unwrap();
    std::fs::write(&wasm_path, build_static_plugin_wasm(&v1, b"e1")).unwrap();

    let ctx = Context::new();
    let loader = test_loader();
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let man = WasmPluginManifest::new("svc");
    let comp = load_comp(&loader, &wasm_path, &man, None);
    hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
    mount_comp(&ctx, comp).await;

    let ctrl = HmrHttpControl::new(hmr.clone());
    let token = ctrl.auth_token().to_owned();
    assert_eq!(token.len(), 64);

    // 1. Loopback Host / Origin / Referer / Sec-Fetch-Site guards.
    for bad_host in [
        "evil.com:3000",
        "127.0.0.2:3000",
        "localhost@evil.com",
        "0.0.0.0:3000",
    ] {
        let req = TestRequest::get()
            .uri(HMR_CLIENT_ROUTE)
            .header("host", bad_host)
            .to_http_request();
        assert_eq!(
            ctrl.handle_ntex_request(&req, Bytes::new()).await.status(),
            403,
            "host {bad_host} must be forbidden"
        );
    }
    let no_host = TestRequest::get().uri(HMR_CLIENT_ROUTE).to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&no_host, Bytes::new())
            .await
            .status(),
        403
    );

    let cross_site = TestRequest::get()
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "127.0.0.1:3000")
        .header("sec-fetch-site", "cross-site")
        .to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&cross_site, Bytes::new())
            .await
            .status(),
        403
    );

    let bad_origin = TestRequest::get()
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "localhost:3000")
        .header("origin", "https://evil.example")
        .to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&bad_origin, Bytes::new())
            .await
            .status(),
        403
    );

    // same-site without Origin/Referer is rejected, and same-site on POST /hmr/reload is rejected.
    let ss_no_orig = TestRequest::get()
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "localhost:3000")
        .header("sec-fetch-site", "same-site")
        .to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&ss_no_orig, Bytes::new())
            .await
            .status(),
        403
    );
    let ss_post = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "localhost:3000")
        .header("sec-fetch-site", "same-site")
        .header("origin", "http://localhost:5173")
        .header("authorization", format!("Bearer {token}"))
        .to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&ss_post, Bytes::new())
            .await
            .status(),
        403
    );

    // 2. GET /hmr/client.js sets HttpOnly SameSite=Strict cookie + no-store + safe client JS.
    let get_js = TestRequest::get()
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "[::1]:3000")
        .to_http_request();
    let resp_js = ctrl.handle_ntex_request(&get_js, Bytes::new()).await;
    assert_eq!(resp_js.status(), 200);
    assert_eq!(resp_js.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        resp_js.headers().get("content-type").unwrap(),
        JS_CONTENT_TYPE
    );
    let set_cookie = resp_js
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains(&format!("{HMR_SESSION_COOKIE_NAME}={token}")));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/hmr/events"));
    let js_body = String::from_utf8(extract_body_bytes(resp_js).to_vec()).unwrap();
    assert!(js_body.contains("cordis-error-overlay"));
    assert!(js_body.contains("attachShadow"));
    assert!(js_body.contains("cordisHmrPending"));
    for forbidden in [
        "RegExp",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
    ] {
        assert!(
            !js_body.contains(forbidden),
            "client JS must not contain {forbidden}"
        );
    }

    // 3. HEAD /hmr/client.js with loopback Origin sets CORS headers & 204.
    let head_js = TestRequest::default()
        .method(ntex::http::Method::HEAD)
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "127.0.0.1:3000")
        .header("origin", "http://localhost:5173")
        .header("sec-fetch-site", "same-site")
        .to_http_request();
    let resp_head = ctrl.handle_ntex_request(&head_js, Bytes::new()).await;
    assert_eq!(resp_head.status(), 204);
    assert_eq!(
        resp_head
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "http://localhost:5173"
    );
    assert_eq!(
        resp_head
            .headers()
            .get("access-control-allow-credentials")
            .unwrap(),
        "true"
    );

    // 4. POST /hmr/reload auth, content-type, and postcard execution.
    let cookie_hdr = format!("{HMR_SESSION_COOKIE_NAME}={token}");
    let reload_cookie_only = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:3000")
        .header("cookie", &cookie_hdr)
        .header("content-type", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&reload_cookie_only, Bytes::new())
            .await
            .status(),
        401
    );

    let reload_bad_ct = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:3000")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&reload_bad_ct, Bytes::new())
            .await
            .status(),
        415
    );

    let reload_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:3000")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    let reload_resp = ctrl.handle_ntex_request(&reload_req, Bytes::new()).await;
    assert_eq!(reload_resp.status(), 200);
    assert_eq!(
        reload_resp.headers().get("content-type").unwrap(),
        POSTCARD_CONTENT_TYPE
    );
    let parsed: HmrReloadResponse = decode_postcard(&extract_body_bytes(reload_resp)).unwrap();
    assert_eq!(parsed.results.len(), 1);
    assert!(matches!(parsed.results[0], ReloadEvent::Reloaded { .. }));

    // 5. GET /hmr/events requires bearer or session cookie, and streams valid JSON SSE frames.
    let sse_unauth = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:3000")
        .to_http_request();
    assert_eq!(
        ctrl.handle_ntex_request(&sse_unauth, Bytes::new())
            .await
            .status(),
        401
    );

    let sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:3000")
        .header("cookie", &cookie_hdr)
        .to_http_request();
    let mut sse_resp = ctrl.handle_ntex_request(&sse_req, Bytes::new()).await;
    assert_eq!(sse_resp.status(), 200);
    assert_eq!(
        sse_resp.headers().get("content-type").unwrap(),
        SSE_CONTENT_TYPE
    );
    let first_frame = next_sse_chunk(&mut sse_resp).await;
    assert!(first_frame.contains("event: connected\n"));
    let data_line = first_frame
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("SSE data line");
    let json: sonic_rs::Value = sonic_rs::from_str(data_line).expect("valid SSE JSON");
    assert_eq!(json.get("type").and_then(|v| v.as_str()), Some("connected"));
    assert!(
        json.get("event")
            .and_then(|v| v.get("latest_seq"))
            .is_some()
    );

    // Also verify a live broadcast event (Failed with snake_case phase) serializes cleanly over SSE.
    let sse_req2 = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:3000")
        .header("authorization", format!("Bearer {token}"))
        .to_http_request();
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
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "svc".into(),
            path: "/svc.wasm".into(),
            message: "bad bytecode".into(),
            fiber_ids: vec![],
        },
    });
    let chunk = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| pinned.as_mut().poll_next_chunk(cx)),
    )
    .await
    .expect("failed SSE frame")
    .expect("stream item")
    .expect("chunk ok");
    let frame = String::from_utf8(chunk.to_vec()).unwrap();
    assert!(frame.contains("event: failed\n"));
    let data = frame
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap();
    let v: sonic_rs::Value = sonic_rs::from_str(data).unwrap();
    assert_eq!(v.get("type").and_then(|x| x.as_str()), Some("failed"));
    assert_eq!(
        v.get("event")
            .and_then(|e| e.get("error"))
            .and_then(|e| e.get("phase"))
            .and_then(|x| x.as_str()),
        Some("compile")
    );
}
