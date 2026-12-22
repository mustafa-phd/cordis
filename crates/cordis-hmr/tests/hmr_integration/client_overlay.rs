use std::time::Duration;

use cordis_core::Context;
use cordis_hmr::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME,
    HMR_STATUS_ROUTE, HmrError, HmrErrorEnvelope, HmrEventEnvelope, HmrHttpControl,
    JS_CONTENT_TYPE, MAX_CUSTOM_EVENT_NAME_LEN, MAX_CUSTOM_EVENT_PAYLOAD_BYTES,
    POSTCARD_CONTENT_TYPE, ReloadError, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr,
    decode_postcard, decode_postcard_frame,
};
use cordis_package_wasm::{WasmPluginLoader, WasmTrustPolicy};
use ntex::http::StatusCode;
use ntex::http::body::{Body, MessageBody, ResponseBody};
use ntex::util::Bytes;
use ntex::web::test::TestRequest;

use super::common::extract_body_bytes;

async fn next_stream_chunk(body: &mut ResponseBody<Body>) -> Bytes {
    tokio::time::timeout(
        Duration::from_secs(2),
        futures_util::future::poll_fn(|cx| body.poll_next_chunk(cx)),
    )
    .await
    .expect("timed out waiting for stream chunk")
    .expect("stream ended unexpectedly")
    .expect("stream chunk error")
}

fn new_test_hmr() -> WasmHmr {
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    WasmHmr::with_defaults(ctx, loader)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_js_serves_runtime_with_no_store_and_samesite_strict_session_cookie() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr);

    let req = TestRequest::get()
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("origin", "http://127.0.0.1:8080")
        .header("sec-fetch-site", "same-origin")
        .to_http_request();
    let resp = control.handle_ntex_request(&req, Bytes::new()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(JS_CONTENT_TYPE)
    );
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("expected Set-Cookie header on /hmr/client.js");
    assert!(
        set_cookie.starts_with(&format!(
            "{HMR_SESSION_COOKIE_NAME}={}",
            control.auth_token()
        )),
        "unexpected Set-Cookie value: {set_cookie}"
    );
    assert!(set_cookie.contains("HttpOnly"), "got: {set_cookie}");
    assert!(set_cookie.contains("SameSite=Strict"), "got: {set_cookie}");
    assert!(
        set_cookie.contains(&format!("Path={HMR_EVENTS_ROUTE}")),
        "got: {set_cookie}"
    );

    let js = String::from_utf8(extract_body_bytes(resp).to_vec()).expect("valid UTF-8 JS");
    assert!(js.contains("cordis-error-overlay"));
    assert!(js.contains("attachShadow"));
    assert!(js.contains("EventSource"));
    assert!(js.contains(HMR_EVENTS_ROUTE));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("RegExp"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_js_and_events_reject_non_loopback_host_and_cross_site_headers() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr);
    let cookie = format!("{HMR_SESSION_COOKIE_NAME}={}", control.auth_token());

    for route in [HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE] {
        // Non-loopback Host -> 403 forbidden_host.
        let bad_host = TestRequest::get()
            .uri(route)
            .header("host", "evil.example:8080")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", cookie.as_str())
            .to_http_request();
        let resp = control.handle_ntex_request(&bad_host, Bytes::new()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
        assert_eq!(env.code, "forbidden_host");

        // Cross-site Sec-Fetch-Site and non-loopback Origin -> 403 forbidden_origin.
        for (hdr, val) in [
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-site", "same-site"),
            ("origin", "https://evil.example"),
            ("origin", "null"),
        ] {
            let bad_origin = TestRequest::get()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .header(hdr, val)
                .header("accept", SSE_CONTENT_TYPE)
                .header("cookie", cookie.as_str())
                .to_http_request();
            let resp = control.handle_ntex_request(&bad_origin, Bytes::new()).await;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for route={route}, {hdr}={val}"
            );
            let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
            assert_eq!(env.code, "forbidden_origin");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookie_authenticated_sse_streams_published_events_and_rejects_invalid_cookies() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr.clone());

    // Fetch /hmr/client.js to obtain the session cookie just like a browser.
    let client_req = TestRequest::get()
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "localhost:3000")
        .to_http_request();
    let client_resp = control.handle_ntex_request(&client_req, Bytes::new()).await;
    assert_eq!(client_resp.status(), StatusCode::OK);
    let set_cookie = client_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    let cookie_pair = set_cookie.split(';').next().unwrap().trim().to_owned();

    // Missing cookie and invalid cookie on SSE /hmr/events -> 401 Unauthorized.
    let missing_cookie_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "localhost:3000")
        .header("accept", SSE_CONTENT_TYPE)
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&missing_cookie_req, Bytes::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let wrong_cookie_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "localhost:3000")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", format!("{HMR_SESSION_COOKIE_NAME}=wrong-token"))
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&wrong_cookie_req, Bytes::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Valid session cookie without Authorization header succeeds for SSE.
    let sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "localhost:3000")
        .header("origin", "http://localhost:3000")
        .header("sec-fetch-site", "same-origin")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", format!("unrelated=1; {cookie_pair}; theme=dark"))
        .to_http_request();
    let mut sse_resp = control.handle_ntex_request(&sse_req, Bytes::new()).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(SSE_CONTENT_TYPE)
    );
    let mut sse_body = sse_resp.take_body();

    let epoch = hmr.server_epoch().to_owned();
    assert!(!epoch.is_empty());

    // 1. Initial `connected` frame.
    let connected = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        connected.contains(&format!("id: {epoch}:0\n")),
        "got: {connected}"
    );
    assert!(connected.contains("event: connected\n"), "got: {connected}");
    assert!(
        connected.contains(&format!("\"server_epoch\":\"{epoch}\"")),
        "got: {connected}"
    );

    // 2. Publish `failed` via WasmHmr::publish_event and verify SSE frame.
    let failed_env = hmr.publish_event(ReloadEvent::Failed {
        path: "/workspace/src/app.rs".to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "demo-plugin".to_owned(),
            path: "/workspace/src/app.rs".to_owned(),
            message: "expected `;`, found `}`".to_owned(),
            fiber_ids: vec![42, 99],
        },
    });
    assert_eq!(failed_env.seq, 1);

    let failed_frame = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        failed_frame.contains(&format!("id: {epoch}:1\n")),
        "got: {failed_frame}"
    );
    assert!(
        failed_frame.contains("event: failed\n"),
        "got: {failed_frame}"
    );
    assert!(
        failed_frame.contains("\"plugin_name\":\"demo-plugin\""),
        "got: {failed_frame}"
    );
    assert!(
        failed_frame.contains("\"fiber_ids\":[42,99]"),
        "got: {failed_frame}"
    );

    // 3. Publish `reloaded` and verify SSE frame.
    let reloaded_env = hmr.publish_event(ReloadEvent::Reloaded {
        path: "/workspace/demo.wasm".to_owned(),
        plugin_name: "demo-plugin".to_owned(),
        replaced_fibers: 2,
    });
    assert_eq!(reloaded_env.seq, 2);

    let reloaded_frame =
        String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        reloaded_frame.contains(&format!("id: {epoch}:2\n")),
        "got: {reloaded_frame}"
    );
    assert!(
        reloaded_frame.contains("event: reloaded\n"),
        "got: {reloaded_frame}"
    );

    // 4. Publish `full-reload` and verify SSE frame.
    let full_env = hmr.publish_event(ReloadEvent::FullReload {
        reason: "host stylesheet updated".to_owned(),
    });
    assert_eq!(full_env.seq, 3);

    let full_frame = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        full_frame.contains(&format!("id: {epoch}:3\n")),
        "got: {full_frame}"
    );
    assert!(
        full_frame.contains("event: full-reload\n"),
        "got: {full_frame}"
    );
    assert!(
        full_frame.contains("host stylesheet updated"),
        "got: {full_frame}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_sse_endpoints_reject_cookie_only_requests_and_require_bearer_auth() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr);
    let cookie = format!("{HMR_SESSION_COOKIE_NAME}={}", control.auth_token());
    let bearer = format!("Bearer {}", control.auth_token());

    // Cookie-only requests to POST /hmr/reload, GET /hmr/status, and non-SSE GET /hmr/events -> 401.
    let reload_cookie_only = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("content-type", POSTCARD_CONTENT_TYPE)
        .header("cookie", cookie.as_str())
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&reload_cookie_only, Bytes::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let status_cookie_only = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("cookie", cookie.as_str())
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&status_cookie_only, Bytes::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let events_postcard_cookie_only = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("accept", POSTCARD_CONTENT_TYPE)
        .header("cookie", cookie.as_str())
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&events_postcard_cookie_only, Bytes::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let events_default_cookie_only = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("cookie", cookie.as_str())
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&events_default_cookie_only, Bytes::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Valid Bearer token still succeeds on all three endpoints.
    let reload_bearer = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("content-type", POSTCARD_CONTENT_TYPE)
        .header("authorization", bearer.as_str())
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&reload_bearer, Bytes::new())
            .await
            .status(),
        StatusCode::OK
    );

    let status_bearer = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&status_bearer, Bytes::new())
            .await
            .status(),
        StatusCode::OK
    );

    let events_postcard_bearer = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("accept", POSTCARD_CONTENT_TYPE)
        .header("authorization", bearer.as_str())
        .to_http_request();
    assert_eq!(
        control
            .handle_ntex_request(&events_postcard_bearer, Bytes::new())
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_event_records_sequenced_replay_buffer_and_notifies_subscribers() {
    let hmr = new_test_hmr();
    let mut live_rx = hmr.subscribe();

    let e1 = hmr.publish_event(ReloadEvent::Failed {
        path: "/tmp/a.wasm".to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::SettleRollback,
            plugin_name: "alpha".to_owned(),
            path: "/tmp/a.wasm".to_owned(),
            message: "fiber failed to settle".to_owned(),
            fiber_ids: vec![7, 8],
        },
    });
    let status_after_fail = hmr.status();
    assert_eq!(
        status_after_fail
            .last_error
            .as_ref()
            .map(|err| err.plugin_name.as_str()),
        Some("alpha")
    );
    let e2 = hmr.publish_event(ReloadEvent::Reloaded {
        path: "/tmp/a.wasm".to_owned(),
        plugin_name: "alpha".to_owned(),
        replaced_fibers: 2,
    });
    let e3 = hmr.publish_event(ReloadEvent::FullReload {
        reason: "config changed".to_owned(),
    });

    assert_eq!((e1.seq, e2.seq, e3.seq), (1, 2, 3));
    assert_eq!(live_rx.recv().await.unwrap(), e1);
    assert_eq!(live_rx.recv().await.unwrap(), e2);
    assert_eq!(live_rx.recv().await.unwrap(), e3);

    let (missed, needs_full_reload, latest_seq, _rx) = hmr.subscribe_with_replay(Some(1));
    assert!(!needs_full_reload);
    assert_eq!(latest_seq, 3);
    assert_eq!(missed, vec![e2, e3]);

    let status = hmr.status();
    assert_eq!(status.failed_count, 1);
    assert_eq!(status.reloaded_count, 1);
    assert_eq!(status.latest_seq, 3);
    assert_eq!(status.last_error, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_port_loopback_client_js_and_credentialed_sse_succeed_with_cors_headers() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr);

    for (hmr_host, app_origin) in [
        ("127.0.0.1:41234", "http://127.0.0.1:3000"),
        ("localhost:41234", "http://localhost:3000"),
        ("[::1]:41234", "http://[::1]:3000"),
    ] {
        // 1. GET /hmr/client.js with cross-port loopback Origin + Sec-Fetch-Site: same-site.
        let client_req = TestRequest::get()
            .uri(HMR_CLIENT_ROUTE)
            .header("host", hmr_host)
            .header("origin", app_origin)
            .header("sec-fetch-site", "same-site")
            .to_http_request();
        let client_resp = control.handle_ntex_request(&client_req, Bytes::new()).await;
        assert_eq!(
            client_resp.status(),
            StatusCode::OK,
            "expected 200 for cross-port /hmr/client.js host={hmr_host} origin={app_origin}"
        );
        let set_cookie = client_resp
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .expect("expected Set-Cookie header on cross-port /hmr/client.js")
            .to_owned();
        let cookie_pair = set_cookie.split(';').next().unwrap().trim().to_owned();
        let js =
            String::from_utf8(extract_body_bytes(client_resp).to_vec()).expect("valid UTF-8 JS");
        assert!(js.contains("document.currentScript"));
        assert!(js.contains("new URL(\"/hmr/events\", scriptSrc)"));
        assert!(js.contains("withCredentials: true"));

        // 2. GET /hmr/client.js as a browser <script> load (Referer without Origin) + same-site.
        let script_tag_req = TestRequest::get()
            .uri(HMR_CLIENT_ROUTE)
            .header("host", hmr_host)
            .header("referer", format!("{app_origin}/index.html"))
            .header("sec-fetch-site", "same-site")
            .to_http_request();
        let script_tag_resp = control
            .handle_ntex_request(&script_tag_req, Bytes::new())
            .await;
        assert_eq!(
            script_tag_resp.status(),
            StatusCode::OK,
            "expected 200 for cross-port <script> load host={hmr_host} referer={app_origin}/index.html"
        );

        // 3. GET /hmr/events with cross-port loopback Origin + same-site + session cookie.
        let sse_req = TestRequest::get()
            .uri(HMR_EVENTS_ROUTE)
            .header("host", hmr_host)
            .header("origin", app_origin)
            .header("referer", format!("{app_origin}/index.html"))
            .header("sec-fetch-site", "same-site")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", cookie_pair.as_str())
            .to_http_request();
        let mut sse_resp = control.handle_ntex_request(&sse_req, Bytes::new()).await;
        assert_eq!(
            sse_resp.status(),
            StatusCode::OK,
            "expected 200 for cross-port /hmr/events host={hmr_host} origin={app_origin}"
        );
        let acao = sse_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok());
        assert_eq!(acao, Some(app_origin));
        assert_ne!(acao, Some("*"));
        assert_eq!(
            sse_resp
                .headers()
                .get("access-control-allow-credentials")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert_eq!(
            sse_resp.headers().get("vary").and_then(|v| v.to_str().ok()),
            Some("Origin")
        );

        let mut sse_body = sse_resp.take_body();
        let connected = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
        assert!(connected.contains("event: connected\n"), "got: {connected}");
    }

    // Without an Origin header, /hmr/events must not emit CORS headers.
    let no_origin_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:41234")
        .header("accept", SSE_CONTENT_TYPE)
        .header(
            "cookie",
            format!("{HMR_SESSION_COOKIE_NAME}={}", control.auth_token()),
        )
        .to_http_request();
    let no_origin_resp = control
        .handle_ntex_request(&no_origin_req, Bytes::new())
        .await;
    assert_eq!(no_origin_resp.status(), StatusCode::OK);
    assert!(
        no_origin_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
    assert!(
        no_origin_resp
            .headers()
            .get("access-control-allow-credentials")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_port_guard_blocks_non_loopback_origin_referer_cross_site_and_keeps_reload_strict() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr);
    let cookie = format!("{HMR_SESSION_COOKIE_NAME}={}", control.auth_token());
    let bearer = format!("Bearer {}", control.auth_token());

    for route in [HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE] {
        // Non-loopback Origin with same-site -> 403.
        let evil_origin = TestRequest::get()
            .uri(route)
            .header("host", "127.0.0.1:41234")
            .header("origin", "https://evil.example")
            .header("sec-fetch-site", "same-site")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", cookie.as_str())
            .to_http_request();
        let resp = control
            .handle_ntex_request(&evil_origin, Bytes::new())
            .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
        assert_eq!(env.code, "forbidden_origin");

        // Loopback Origin with cross-site -> 403.
        let cross_site = TestRequest::get()
            .uri(route)
            .header("host", "127.0.0.1:41234")
            .header("origin", "http://127.0.0.1:3000")
            .header("sec-fetch-site", "cross-site")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", cookie.as_str())
            .to_http_request();
        let resp = control.handle_ntex_request(&cross_site, Bytes::new()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
        assert_eq!(env.code, "forbidden_origin");

        // Non-loopback Referer with same-site -> 403.
        let evil_referer = TestRequest::get()
            .uri(route)
            .header("host", "127.0.0.1:41234")
            .header("referer", "https://evil.example/page")
            .header("sec-fetch-site", "same-site")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", cookie.as_str())
            .to_http_request();
        let resp = control
            .handle_ntex_request(&evil_referer, Bytes::new())
            .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
        assert_eq!(env.code, "forbidden_origin");

        // Valid loopback Origin paired with non-loopback Referer -> 403.
        let mixed_referer = TestRequest::get()
            .uri(route)
            .header("host", "127.0.0.1:41234")
            .header("origin", "http://127.0.0.1:3000")
            .header("referer", "https://evil.example/page")
            .header("sec-fetch-site", "same-site")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", cookie.as_str())
            .to_http_request();
        let resp = control
            .handle_ntex_request(&mixed_referer, Bytes::new())
            .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
        assert_eq!(env.code, "forbidden_origin");
    }

    // POST /hmr/reload MUST remain strict and reject Sec-Fetch-Site: same-site even with valid loopback Origin/Referer and Bearer auth.
    let reload_same_site = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:41234")
        .header("origin", "http://127.0.0.1:3000")
        .header("referer", "http://127.0.0.1:3000/")
        .header("sec-fetch-site", "same-site")
        .header("authorization", bearer.as_str())
        .header("content-type", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    let resp = control
        .handle_ntex_request(&reload_same_site, Bytes::new())
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
    assert_eq!(env.code, "forbidden_origin");

    // GET /hmr/status MUST also remain strict and reject Sec-Fetch-Site: same-site.
    let status_same_site = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "127.0.0.1:41234")
        .header("origin", "http://127.0.0.1:3000")
        .header("sec-fetch-site", "same-site")
        .header("authorization", bearer.as_str())
        .to_http_request();
    let resp = control
        .handle_ntex_request(&status_same_site, Bytes::new())
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
    assert_eq!(env.code, "forbidden_origin");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_custom_event_validates_replays_and_delivers_over_sse_and_postcard() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr.clone());
    let bearer = format!("Bearer {}", control.auth_token());

    // 1. Invalid event names and oversized payloads are rejected without advancing seq.
    let too_long_name = "a".repeat(MAX_CUSTOM_EVENT_NAME_LEN + 1);
    for bad_name in [
        "",
        "bad event",
        "bad\nname",
        "bad/name",
        too_long_name.as_str(),
    ] {
        assert!(matches!(
            hmr.publish_custom_event(bad_name, "{}"),
            Err(HmrError::InvalidCustomEventName(_))
        ));
    }
    let oversized_payload = "x".repeat(MAX_CUSTOM_EVENT_PAYLOAD_BYTES + 1);
    assert!(matches!(
        hmr.publish_custom_event("island:update", oversized_payload),
        Err(HmrError::CustomEventPayloadTooLarge { size, max })
            if size == MAX_CUSTOM_EVENT_PAYLOAD_BYTES + 1 && max == MAX_CUSTOM_EVENT_PAYLOAD_BYTES
    ));
    assert_eq!(hmr.status().latest_seq, 0);

    // 2. Connect both an SSE subscriber and an application/x-postcard subscriber.
    let sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .header("accept", SSE_CONTENT_TYPE)
        .to_http_request();
    let mut sse_body = control
        .handle_ntex_request(&sse_req, Bytes::new())
        .await
        .take_body();
    let sse_conn = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(sse_conn.contains("event: connected\n"), "got: {sse_conn}");

    let bin_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .header("accept", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    let mut bin_body = control
        .handle_ntex_request(&bin_req, Bytes::new())
        .await
        .take_body();
    let (bin_conn, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut bin_body).await).unwrap();
    assert!(matches!(
        bin_conn.event,
        ReloadEvent::Connected {
            latest_seq: 0,
            ref server_epoch,
        } if server_epoch == hmr.server_epoch()
    ));

    // 3. Publish a valid custom event and verify both streams receive it.
    let published = hmr
        .publish_custom_event("plugin:island.refresh", "{\"island\":\"nav\",\"v\":2}")
        .expect("valid custom event");
    assert_eq!(published.seq, 1);
    assert_eq!(
        published.event,
        ReloadEvent::Custom {
            event: "plugin:island.refresh".to_owned(),
            payload: "{\"island\":\"nav\",\"v\":2}".to_owned(),
        }
    );

    let sse_custom = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        sse_custom.contains(&format!("id: {}:1\n", hmr.server_epoch())),
        "got: {sse_custom}"
    );
    assert!(sse_custom.contains("event: custom\n"), "got: {sse_custom}");
    assert!(
        sse_custom.contains("\"event\":\"plugin:island.refresh\""),
        "got: {sse_custom}"
    );
    assert!(
        sse_custom.contains("\"payload\":\"{\\\"island\\\":\\\"nav\\\",\\\"v\\\":2}\""),
        "got: {sse_custom}"
    );

    let bin_custom_chunk = next_stream_chunk(&mut bin_body).await;
    let (bin_custom_env, consumed): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&bin_custom_chunk).unwrap();
    assert_eq!(consumed, bin_custom_chunk.len());
    assert_eq!(bin_custom_env, published);

    // 4. Custom events do not mutate reload/fail/skip counters and replay on Last-Event-ID.
    let status = hmr.status();
    assert_eq!(status.reloaded_count, 0);
    assert_eq!(status.failed_count, 0);
    assert_eq!(status.skipped_count, 0);
    assert_eq!(status.latest_seq, 1);

    let replay_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .header("accept", SSE_CONTENT_TYPE)
        .header("last-event-id", "0")
        .to_http_request();
    let mut replay_body = control
        .handle_ntex_request(&replay_req, Bytes::new())
        .await
        .take_body();
    let replay_conn =
        String::from_utf8(next_stream_chunk(&mut replay_body).await.to_vec()).unwrap();
    assert!(
        replay_conn.contains("event: connected\n"),
        "got: {replay_conn}"
    );
    let replayed = String::from_utf8(next_stream_chunk(&mut replay_body).await.to_vec()).unwrap();
    assert_eq!(replayed, sse_custom);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_client_js_refreshes_session_cookie_with_cors_and_enforces_loopback_guard() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr);

    // 1. Same-origin HEAD /hmr/client.js with Origin returns 204, empty body, no-store, cookie, and CORS.
    let head_req = TestRequest::with_uri(HMR_CLIENT_ROUTE)
        .method(ntex::http::Method::HEAD)
        .header("host", "127.0.0.1:41234")
        .header("origin", "http://127.0.0.1:3000")
        .header("sec-fetch-site", "same-site")
        .to_http_request();
    let resp = control.handle_ntex_request(&head_req, Bytes::new()).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:3000")
    );
    assert_eq!(
        resp.headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        resp.headers().get("vary").and_then(|v| v.to_str().ok()),
        Some("Origin")
    );
    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("HEAD /hmr/client.js must set cordis_hmr_session cookie")
        .to_owned();
    assert!(set_cookie.starts_with(&format!(
        "{HMR_SESSION_COOKIE_NAME}={}",
        control.auth_token()
    )));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains(&format!("Path={HMR_EVENTS_ROUTE}")));
    assert!(matches!(resp.body(), ResponseBody::Body(Body::Empty)));

    // 2. Without Origin header, CORS headers are omitted.
    let no_origin_head = TestRequest::with_uri(HMR_CLIENT_ROUTE)
        .method(ntex::http::Method::HEAD)
        .header("host", "localhost:41234")
        .header("sec-fetch-site", "same-origin")
        .to_http_request();
    let no_origin_resp = control
        .handle_ntex_request(&no_origin_head, Bytes::new())
        .await;
    assert_eq!(no_origin_resp.status(), StatusCode::NO_CONTENT);
    assert!(
        no_origin_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
    assert!(no_origin_resp.headers().get("set-cookie").is_some());

    // 3. Non-loopback Host -> 403 forbidden_host.
    let evil_host = TestRequest::with_uri(HMR_CLIENT_ROUTE)
        .method(ntex::http::Method::HEAD)
        .header("host", "evil.example:41234")
        .to_http_request();
    let evil_host_resp = control.handle_ntex_request(&evil_host, Bytes::new()).await;
    assert_eq!(evil_host_resp.status(), StatusCode::FORBIDDEN);
    let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(evil_host_resp)).unwrap();
    assert_eq!(env.code, "forbidden_host");

    // 4. Cross-site Sec-Fetch-Site or non-loopback Origin -> 403 forbidden_origin.
    for (hdr, val) in [
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-site", "same-site"),
        ("origin", "https://evil.example"),
        ("referer", "https://evil.example/page"),
    ] {
        let bad = TestRequest::with_uri(HMR_CLIENT_ROUTE)
            .method(ntex::http::Method::HEAD)
            .header("host", "127.0.0.1:41234")
            .header(hdr, val)
            .to_http_request();
        let bad_resp = control.handle_ntex_request(&bad, Bytes::new()).await;
        assert_eq!(
            bad_resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for HEAD /hmr/client.js with {hdr}={val}"
        );
        let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(bad_resp)).unwrap();
        assert_eq!(env.code, "forbidden_origin");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_cookie_recovers_after_restart_and_triggers_full_reload_on_epoch_or_cursor_mismatch()
 {
    // Server instance 1.
    let hmr1 = new_test_hmr();
    let ctrl1 = HmrHttpControl::new(hmr1.clone());
    let epoch1 = hmr1.server_epoch().to_owned();

    // Browser fetches /hmr/client.js from server 1 and stores its session cookie.
    let client_req1 = TestRequest::get()
        .uri(HMR_CLIENT_ROUTE)
        .header("host", "127.0.0.1:41234")
        .to_http_request();
    let resp1 = ctrl1.handle_ntex_request(&client_req1, Bytes::new()).await;
    let old_cookie = resp1
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_owned();

    // Server restarts: new WasmHmr + new HmrHttpControl (fresh epoch & fresh ephemeral token).
    let hmr2 = new_test_hmr();
    let ctrl2 = HmrHttpControl::new(hmr2.clone());
    let epoch2 = hmr2.server_epoch().to_owned();
    assert_ne!(epoch1, epoch2);
    assert_ne!(ctrl1.auth_token(), ctrl2.auth_token());

    // 1. Stale cookie from server 1 is rejected with 401 on server 2.
    let stale_sse = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:41234")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", old_cookie.as_str())
        .to_http_request();
    assert_eq!(
        ctrl2
            .handle_ntex_request(&stale_sse, Bytes::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Client refreshes cookie via HEAD /hmr/client.js on server 2.
    let refresh_req = TestRequest::with_uri(HMR_CLIENT_ROUTE)
        .method(ntex::http::Method::HEAD)
        .header("host", "127.0.0.1:41234")
        .header("origin", "http://127.0.0.1:3000")
        .header("sec-fetch-site", "same-site")
        .to_http_request();
    let refresh_resp = ctrl2.handle_ntex_request(&refresh_req, Bytes::new()).await;
    assert_eq!(refresh_resp.status(), StatusCode::NO_CONTENT);
    let new_cookie = refresh_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_owned();

    // 3. Reconnecting with refreshed cookie and old epoch Last-Event-ID triggers FullReload.
    let reconnect_old_epoch = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:41234")
        .header("origin", "http://127.0.0.1:3000")
        .header("sec-fetch-site", "same-site")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", new_cookie.as_str())
        .header("last-event-id", format!("{epoch1}:0"))
        .to_http_request();
    let mut body = ctrl2
        .handle_ntex_request(&reconnect_old_epoch, Bytes::new())
        .await
        .take_body();
    let connected = String::from_utf8(next_stream_chunk(&mut body).await.to_vec()).unwrap();
    assert!(
        connected.contains(&format!("\"server_epoch\":\"{epoch2}\"")),
        "got: {connected}"
    );
    let full_reload = String::from_utf8(next_stream_chunk(&mut body).await.to_vec()).unwrap();
    assert!(
        full_reload.contains("event: full-reload\n"),
        "expected full-reload on mismatched server_epoch, got: {full_reload}"
    );

    // 4. Reconnecting with cursor > latest_seq (even with matching epoch or no epoch) triggers FullReload.
    for last_id in [format!("{epoch2}:5"), "5".to_owned()] {
        let ahead_req = TestRequest::get()
            .uri(HMR_EVENTS_ROUTE)
            .header("host", "127.0.0.1:41234")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", new_cookie.as_str())
            .header("last-event-id", last_id.as_str())
            .to_http_request();
        let mut ahead_body = ctrl2
            .handle_ntex_request(&ahead_req, Bytes::new())
            .await
            .take_body();
        let _conn = next_stream_chunk(&mut ahead_body).await;
        let fr = String::from_utf8(next_stream_chunk(&mut ahead_body).await.to_vec()).unwrap();
        assert!(
            fr.contains("event: full-reload\n"),
            "expected full-reload for cursor > latest_seq ({last_id}), got: {fr}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_plugin_error_map_and_fresh_tab_active_error_delivery() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr.clone());
    let bearer = format!("Bearer {}", control.auth_token());

    let path_a = "/workspace/plugins/alpha.wasm";
    let path_b = "/workspace/plugins/beta.wasm";

    // Both alpha and beta fail.
    hmr.publish_event(ReloadEvent::Failed {
        path: path_a.to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "alpha".to_owned(),
            path: path_a.to_owned(),
            message: "alpha syntax error".to_owned(),
            fiber_ids: Vec::new(),
        },
    });
    hmr.publish_event(ReloadEvent::Failed {
        path: path_b.to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::SettleRollback,
            plugin_name: "beta".to_owned(),
            path: path_b.to_owned(),
            message: "beta trapped in init".to_owned(),
            fiber_ids: vec![12],
        },
    });

    // Fresh SSE connection (no Last-Event-ID) receives Connected followed by both active Failed events.
    let fresh_sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .header("accept", SSE_CONTENT_TYPE)
        .to_http_request();
    let mut sse_body = control
        .handle_ntex_request(&fresh_sse_req, Bytes::new())
        .await
        .take_body();
    let conn_frame = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        conn_frame.contains("event: connected\n"),
        "got: {conn_frame}"
    );
    let err1_frame = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(err1_frame.contains("event: failed\n"), "got: {err1_frame}");
    assert!(
        err1_frame.contains("\"plugin_name\":\"alpha\""),
        "got: {err1_frame}"
    );
    let err2_frame = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(err2_frame.contains("event: failed\n"), "got: {err2_frame}");
    assert!(
        err2_frame.contains("\"plugin_name\":\"beta\""),
        "got: {err2_frame}"
    );

    // Reloading alpha clears only alpha; beta remains active in status() and fresh connections.
    hmr.publish_event(ReloadEvent::Reloaded {
        path: path_a.to_owned(),
        plugin_name: "alpha".to_owned(),
        replaced_fibers: 1,
    });
    let status_mid = hmr.status();
    assert_eq!(
        status_mid
            .last_error
            .as_ref()
            .map(|e| e.plugin_name.as_str()),
        Some("beta")
    );

    // Fresh postcard connection now sees Connected + only beta's active error.
    let fresh_bin_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .header("accept", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    let mut bin_body = control
        .handle_ntex_request(&fresh_bin_req, Bytes::new())
        .await
        .take_body();
    let (conn_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut bin_body).await).unwrap();
    assert!(matches!(conn_env.event, ReloadEvent::Connected { .. }));
    let (beta_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut bin_body).await).unwrap();
    assert!(matches!(
        beta_env.event,
        ReloadEvent::Failed { ref path, ref error } if path == path_b && error.plugin_name == "beta"
    ));

    // Unregistering beta clears beta's active error as well.
    let _ = hmr.unregister(path_b);
    assert_eq!(hmr.status().last_error, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipped_digest_unchanged_clears_fresh_tab_active_errors_while_other_skips_preserve_them() {
    let hmr = new_test_hmr();
    let control = HmrHttpControl::new(hmr.clone());
    let bearer = format!("Bearer {}", control.auth_token());

    let path_a = "/workspace/plugins/alpha.wasm";
    let path_b = "/workspace/plugins/beta.wasm";

    hmr.publish_event(ReloadEvent::Failed {
        path: path_a.to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "alpha".to_owned(),
            path: path_a.to_owned(),
            message: "alpha syntax error".to_owned(),
            fiber_ids: Vec::new(),
        },
    });
    hmr.publish_event(ReloadEvent::Failed {
        path: path_b.to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "beta".to_owned(),
            path: path_b.to_owned(),
            message: "beta syntax error".to_owned(),
            fiber_ids: Vec::new(),
        },
    });

    // Unrelated skip reason for alpha must NOT clear alpha's active error.
    hmr.publish_event(ReloadEvent::Skipped {
        path: path_a.to_owned(),
        reason: "plugin path is not registered".to_owned(),
    });

    let req_after_unrelated = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .header("accept", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    let mut bin_body = control
        .handle_ntex_request(&req_after_unrelated, Bytes::new())
        .await
        .take_body();
    let (conn_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut bin_body).await).unwrap();
    assert!(matches!(conn_env.event, ReloadEvent::Connected { .. }));
    let (err_a, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut bin_body).await).unwrap();
    let (err_b, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut bin_body).await).unwrap();
    assert!(matches!(
        err_a.event,
        ReloadEvent::Failed { ref path, .. } if path == path_a
    ));
    assert!(matches!(
        err_b.event,
        ReloadEvent::Failed { ref path, .. } if path == path_b
    ));

    // Reverted alpha ("artifact digest unchanged") clears alpha only; beta remains active.
    hmr.publish_event(ReloadEvent::Skipped {
        path: path_a.to_owned(),
        reason: "artifact digest unchanged".to_owned(),
    });
    assert_eq!(
        hmr.status()
            .last_error
            .as_ref()
            .map(|e| e.plugin_name.as_str()),
        Some("beta")
    );

    // Reverted beta clears all remaining active errors; fresh SSE connection gets only Connected
    // followed by subsequent live events (no stale Failed replay).
    hmr.publish_event(ReloadEvent::Skipped {
        path: path_b.to_owned(),
        reason: "artifact digest unchanged".to_owned(),
    });
    assert_eq!(hmr.status().last_error, None);

    let fresh_sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", bearer.as_str())
        .header("accept", SSE_CONTENT_TYPE)
        .to_http_request();
    let mut sse_body = control
        .handle_ntex_request(&fresh_sse_req, Bytes::new())
        .await
        .take_body();
    let conn_frame = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        conn_frame.contains("event: connected\n"),
        "got: {conn_frame}"
    );

    // Publish a marker custom event; it must arrive immediately after Connected with no Failed in between.
    hmr.publish_custom_event("test:marker", "ok").unwrap();
    let next_frame = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        next_frame.contains("event: custom\n") && next_frame.contains("test:marker"),
        "expected no stale active error before live custom event, got: {next_frame}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_events_supports_last_event_id_query_fallback_and_header_precedence() {
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::new(
        ctx,
        loader,
        cordis_hmr::HmrConfig {
            replay_buffer_capacity: 3,
            event_channel_capacity: 8,
            ..cordis_hmr::HmrConfig::default()
        },
    );
    let control = HmrHttpControl::new(hmr.clone());
    let cookie = format!("{HMR_SESSION_COOKIE_NAME}={}", control.auth_token());
    let epoch = hmr.server_epoch().to_owned();

    // Emit seq 1 (failed), seq 2 (reloaded), seq 3 (custom).
    let path_a = "/workspace/plugins/alpha.wasm";
    hmr.publish_event(ReloadEvent::Failed {
        path: path_a.to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "alpha".to_owned(),
            path: path_a.to_owned(),
            message: "syntax error".to_owned(),
            fiber_ids: Vec::new(),
        },
    });
    hmr.publish_event(ReloadEvent::Reloaded {
        path: path_a.to_owned(),
        plugin_name: "alpha".to_owned(),
        replaced_fibers: 1,
    });
    hmr.publish_custom_event("island:refresh", "v2").unwrap();
    assert_eq!(hmr.status().latest_seq, 3);

    // 1. Query parameter fallback (percent-encoded epoch%3Aseq) replays seq 2 and seq 3.
    let query_uri = format!("{HMR_EVENTS_ROUTE}?last_event_id={epoch}%3A1");
    let query_req = TestRequest::get()
        .uri(&query_uri)
        .header("host", "127.0.0.1:41234")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", cookie.as_str())
        .to_http_request();
    let mut query_body = control
        .handle_ntex_request(&query_req, Bytes::new())
        .await
        .take_body();
    let conn = String::from_utf8(next_stream_chunk(&mut query_body).await.to_vec()).unwrap();
    assert!(conn.contains("event: connected\n"), "got: {conn}");
    let replay_reloaded =
        String::from_utf8(next_stream_chunk(&mut query_body).await.to_vec()).unwrap();
    assert!(
        replay_reloaded.contains(&format!("id: {epoch}:2\n"))
            && replay_reloaded.contains("event: reloaded\n"),
        "expected replayed reloaded seq 2, got: {replay_reloaded}"
    );
    let replay_custom =
        String::from_utf8(next_stream_chunk(&mut query_body).await.to_vec()).unwrap();
    assert!(
        replay_custom.contains(&format!("id: {epoch}:3\n"))
            && replay_custom.contains("event: custom\n")
            && replay_custom.contains("island:refresh"),
        "expected replayed custom seq 3, got: {replay_custom}"
    );

    // 2. Empty/whitespace Last-Event-ID header falls back to last_event_id query parameter.
    let empty_hdr_req = TestRequest::get()
        .uri(&query_uri)
        .header("host", "127.0.0.1:41234")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", cookie.as_str())
        .header("last-event-id", "   ")
        .to_http_request();
    let mut empty_hdr_body = control
        .handle_ntex_request(&empty_hdr_req, Bytes::new())
        .await
        .take_body();
    let _ = next_stream_chunk(&mut empty_hdr_body).await;
    let first_replayed =
        String::from_utf8(next_stream_chunk(&mut empty_hdr_body).await.to_vec()).unwrap();
    assert!(
        first_replayed.contains(&format!("id: {epoch}:2\n")),
        "expected empty header to fall back to query param, got: {first_replayed}"
    );

    // 3. Present Last-Event-ID header takes precedence over last_event_id query parameter.
    let hdr_wins_req = TestRequest::get()
        .uri(&query_uri)
        .header("host", "127.0.0.1:41234")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", cookie.as_str())
        .header("last-event-id", format!("{epoch}:2"))
        .to_http_request();
    let mut hdr_wins_body = control
        .handle_ntex_request(&hdr_wins_req, Bytes::new())
        .await
        .take_body();
    let _ = next_stream_chunk(&mut hdr_wins_body).await;
    let only_seq3 =
        String::from_utf8(next_stream_chunk(&mut hdr_wins_body).await.to_vec()).unwrap();
    assert!(
        only_seq3.contains(&format!("id: {epoch}:3\n")) && only_seq3.contains("event: custom\n"),
        "expected header cursor to take precedence over query cursor, got: {only_seq3}"
    );

    // 4. Epoch mismatch via last_event_id query parameter triggers FullReload.
    let wrong_epoch_req = TestRequest::get()
        .uri(&format!("{HMR_EVENTS_ROUTE}?last_event_id=deadbeef%3A1"))
        .header("host", "127.0.0.1:41234")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", cookie.as_str())
        .to_http_request();
    let mut wrong_epoch_body = control
        .handle_ntex_request(&wrong_epoch_req, Bytes::new())
        .await
        .take_body();
    let _ = next_stream_chunk(&mut wrong_epoch_body).await;
    let fr_epoch =
        String::from_utf8(next_stream_chunk(&mut wrong_epoch_body).await.to_vec()).unwrap();
    assert!(
        fr_epoch.contains("event: full-reload\n"),
        "expected full-reload on mismatched query epoch, got: {fr_epoch}"
    );

    // 5. Evicted cursor via last_event_id query parameter triggers FullReload.
    hmr.publish_event(ReloadEvent::Failed {
        path: "/workspace/plugins/beta.wasm".to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "beta".to_owned(),
            path: "/workspace/plugins/beta.wasm".to_owned(),
            message: "beta error".to_owned(),
            fiber_ids: Vec::new(),
        },
    });
    hmr.publish_custom_event("island:refresh", "v3").unwrap();
    // latest_seq is now 5 with capacity 3 (oldest_seq = 3), so seq 1 is evicted.
    let evicted_req = TestRequest::get()
        .uri(&query_uri)
        .header("host", "127.0.0.1:41234")
        .header("accept", SSE_CONTENT_TYPE)
        .header("cookie", cookie.as_str())
        .to_http_request();
    let mut evicted_body = control
        .handle_ntex_request(&evicted_req, Bytes::new())
        .await
        .take_body();
    let _ = next_stream_chunk(&mut evicted_body).await;
    let fr_evicted =
        String::from_utf8(next_stream_chunk(&mut evicted_body).await.to_vec()).unwrap();
    assert!(
        fr_evicted.contains("event: full-reload\n"),
        "expected full-reload on evicted query cursor, got: {fr_evicted}"
    );

    // 6. Malformed or oversized last_event_id query values safely fall back to None (fresh snapshot).
    for bad_uri in [
        format!("{HMR_EVENTS_ROUTE}?last_event_id=%ZZ"),
        format!("{HMR_EVENTS_ROUTE}?last_event_id={}:1", "a".repeat(200)),
    ] {
        let bad_req = TestRequest::get()
            .uri(&bad_uri)
            .header("host", "127.0.0.1:41234")
            .header("accept", SSE_CONTENT_TYPE)
            .header("cookie", cookie.as_str())
            .to_http_request();
        let mut bad_body = control
            .handle_ntex_request(&bad_req, Bytes::new())
            .await
            .take_body();
        let conn = String::from_utf8(next_stream_chunk(&mut bad_body).await.to_vec()).unwrap();
        assert!(conn.contains("event: connected\n"), "got: {conn}");
        let active_err =
            String::from_utf8(next_stream_chunk(&mut bad_body).await.to_vec()).unwrap();
        assert!(
            active_err.contains("event: failed\n")
                && active_err.contains("\"plugin_name\":\"beta\""),
            "expected fresh active_errors snapshot for malformed query {bad_uri}, got: {active_err}"
        );
    }
}
