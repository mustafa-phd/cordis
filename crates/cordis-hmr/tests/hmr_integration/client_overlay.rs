use std::time::Duration;

use cordis_core::Context;
use cordis_hmr::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME,
    HMR_STATUS_ROUTE, HmrError, HmrErrorEnvelope, HmrEventEnvelope, HmrHttpControl,
    JS_CONTENT_TYPE, MAX_CUSTOM_EVENT_NAME_LEN, MAX_CUSTOM_EVENT_PAYLOAD_BYTES,
    POSTCARD_CONTENT_TYPE, ReloadError, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr,
    decode_postcard, decode_postcard_frame,
};
use cordis_wasm_host::{WasmPluginLoader, WasmTrustPolicy};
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

    // 1. Initial `connected` frame.
    let connected = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(connected.contains("event: connected\n"), "got: {connected}");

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
    assert!(failed_frame.contains("id: 1\n"), "got: {failed_frame}");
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
    assert!(reloaded_frame.contains("id: 2\n"), "got: {reloaded_frame}");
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
    assert!(full_frame.contains("id: 3\n"), "got: {full_frame}");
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
    assert_eq!(
        status
            .last_error
            .as_ref()
            .map(|err| err.plugin_name.as_str()),
        Some("alpha")
    );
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
        ReloadEvent::Connected { latest_seq: 0 }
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
    assert!(sse_custom.contains("id: 1\n"), "got: {sse_custom}");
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
