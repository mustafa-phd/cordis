use std::sync::Arc;
use std::time::Duration;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_hmr::{
    HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_STATUS_ROUTE, HmrConfig, HmrErrorEnvelope,
    HmrEventEnvelope, HmrHttpControl, HmrReloadRequest, HmrReloadResponse, HmrStatusResponse,
    POSTCARD_CONTENT_TYPE, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr, decode_postcard,
    decode_postcard_frame, encode_postcard, loopback_bind_addr,
};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmTrustPolicy,
};
use ntex::http::StatusCode;
use ntex::http::body::{Body, MessageBody, ResponseBody};
use ntex::util::Bytes;
use ntex::web::test::TestRequest;

use super::common::{PluginVersion, TempDir, build_static_plugin_wasm, extract_body_bytes};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ntex_control_endpoint_uses_postcard_framing_with_zero_json() {
    // Loopback-only binding check.
    let addr = loopback_bind_addr(9400);
    assert!(addr.ip().is_loopback());
    assert_eq!(addr.to_string(), "127.0.0.1:9400");

    let temp = TempDir::new("ntex-control");
    let plugin_path = temp.path().join("svc.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
        Inject::empty(),
        Some(v1_observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx, loader);
    let canonical = hmr
        .register(
            &plugin_path,
            v1_comp,
            WasmPluginManifest::new("svc"),
            Some(v1_observer.clone()),
        )
        .unwrap();
    let control = HmrHttpControl::new(hmr.clone());
    assert_eq!(control.auth_token().len(), 64);
    let auth_header = format!("Bearer {}", control.auth_token());

    // Reject JSON content-type with 415 Unsupported Media Type (postcard error envelope).
    let json_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("content-type", "application/json")
        .to_http_request();
    let json_resp = control
        .handle_ntex_request(&json_req, Bytes::from_static(b"{}"))
        .await;
    assert_eq!(json_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        json_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let err_bytes = extract_body_bytes(json_resp);
    let err_env: HmrErrorEnvelope = decode_postcard(&err_bytes).unwrap();
    assert_eq!(err_env.code, "unsupported_media_type");

    // Write v2 and trigger reload via POST /hmr/reload with application/x-postcard.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-http".to_owned(),
        build: 2,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v2_payload, &v2_payload),
    )
    .unwrap();

    let reload_req_bytes = encode_postcard(&HmrReloadRequest {
        paths: vec![canonical.to_string_lossy().into_owned()],
    })
    .unwrap();
    let reload_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("content-type", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    let reload_resp = control
        .handle_ntex_request(&reload_req, Bytes::from(reload_req_bytes))
        .await;
    assert_eq!(reload_resp.status(), StatusCode::OK);
    assert_eq!(
        reload_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let reload_body = extract_body_bytes(reload_resp);
    let reload_decoded: HmrReloadResponse = decode_postcard(&reload_body).unwrap();
    assert_eq!(reload_decoded.results.len(), 1);
    assert!(matches!(
        reload_decoded.results[0],
        ReloadEvent::Reloaded {
            replaced_fibers: 1,
            ..
        }
    ));
    assert!(v1_observer.drop_tracker().all_dropped());

    // Query GET /hmr/status and verify postcard-encoded HmrStatusResponse.
    let status_req = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .to_http_request();
    let status_resp = control.handle_ntex_request(&status_req, Bytes::new()).await;
    assert_eq!(status_resp.status(), StatusCode::OK);
    assert_eq!(
        status_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let status_body = extract_body_bytes(status_resp);
    let status_decoded: HmrStatusResponse = decode_postcard(&status_body).unwrap();
    assert_eq!(status_decoded.reloaded_count, 1);
    assert_eq!(status_decoded.failed_count, 0);
    assert_eq!(
        status_decoded.watched_plugins,
        vec![canonical.to_string_lossy().into_owned()]
    );

    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_events_endpoint_streams_sse_postcard_replay_and_full_reload_on_eviction() {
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

    let temp = TempDir::new("hmr-events");
    let plugin_path = temp.path().join("streamed.wasm");
    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs = WasmPluginObserver::new();
    let comp = loader
        .into_component_with_manifest(
            loader.compile_file(&plugin_path).unwrap(),
            &WasmPluginManifest::new("streamed"),
            Some(obs.clone()),
        )
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Use tiny replay buffer (capacity = 2) to test both in-window replay and eviction FullReload.
    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            replay_buffer_capacity: 2,
            event_channel_capacity: 4,
            ..HmrConfig::default()
        },
    );
    let canonical = hmr
        .register(
            &plugin_path,
            comp,
            WasmPluginManifest::new("streamed"),
            Some(obs),
        )
        .unwrap();
    let control = HmrHttpControl::new(hmr.clone());
    let auth_header = format!("Bearer {}", control.auth_token());

    // 1. SSE stream with Accept: text/event-stream
    let sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("accept", SSE_CONTENT_TYPE)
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
    let first_sse = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(first_sse.contains("event: connected\n"), "got: {first_sse}");
    assert!(first_sse.contains("data: {"), "got: {first_sse}");

    // 2. Binary postcard stream (default when no Accept header)
    let bin_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .to_http_request();
    let mut bin_resp = control.handle_ntex_request(&bin_req, Bytes::new()).await;
    assert_eq!(bin_resp.status(), StatusCode::OK);
    assert_eq!(
        bin_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let mut bin_body = bin_resp.take_body();
    let first_bin = next_stream_chunk(&mut bin_body).await;
    let (conn_env, consumed): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&first_bin).unwrap();
    assert_eq!(consumed, first_bin.len());
    let epoch = hmr.server_epoch().to_owned();
    assert!(matches!(
        conn_env.event,
        ReloadEvent::Connected { latest_seq: 0, .. }
    ));

    // Trigger 1 live reload and verify both SSE and postcard streams receive it.
    let _ = hmr.reload_path(&canonical).await;
    let sse_reload = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        sse_reload.contains(&format!("id: {epoch}:1\n")),
        "got: {sse_reload}"
    );
    assert!(
        sse_reload.contains("event: reloaded\n"),
        "got: {sse_reload}"
    );
    assert!(
        sse_reload.contains("\"plugin_name\":\"streamed\""),
        "got: {sse_reload}"
    );

    let bin_reload = next_stream_chunk(&mut bin_body).await;
    let (reload_env, _): (HmrEventEnvelope, usize) = decode_postcard_frame(&bin_reload).unwrap();
    assert_eq!(reload_env.seq, 1);
    assert!(matches!(
        reload_env.event,
        ReloadEvent::Reloaded {
            replaced_fibers: 1,
            ..
        }
    ));

    // Trigger a 2nd event (corrupted compile failure) -> seq 2.
    std::fs::write(&plugin_path, b"BAD_WASM").unwrap();
    let _ = hmr.reload_path(&canonical).await;
    let sse_fail = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(
        sse_fail.contains(&format!("id: {epoch}:2\n")),
        "got: {sse_fail}"
    );
    assert!(sse_fail.contains("event: failed\n"), "got: {sse_fail}");
    assert!(
        sse_fail.contains("\"phase\":\"compile\""),
        "got: {sse_fail}"
    );

    // 3. Reconnect with Last-Event-ID: 1 (within replay capacity=2) -> replays seq 2 in order.
    let replay_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("accept", POSTCARD_CONTENT_TYPE)
        .header("last-event-id", "1")
        .to_http_request();
    let mut replay_body = control
        .handle_ntex_request(&replay_req, Bytes::new())
        .await
        .take_body();
    let (c_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut replay_body).await).unwrap();
    assert!(matches!(
        c_env.event,
        ReloadEvent::Connected { latest_seq: 2, .. }
    ));
    let (r_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut replay_body).await).unwrap();
    assert_eq!(r_env.seq, 2);
    assert!(matches!(r_env.event, ReloadEvent::Failed { .. }));

    // Produce 2 more events (seq 3, 4) so seq 1 & 2 are evicted from the capacity-2 ring buffer.
    let _ = hmr.reload_path(&canonical).await;
    let _ = hmr.reload_path(&canonical).await;
    assert_eq!(hmr.status().latest_seq, 4);

    // 4. Reconnect with evicted Last-Event-ID: 1 -> emits FullReload.
    let evicted_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("accept", POSTCARD_CONTENT_TYPE)
        .header("last-event-id", "1")
        .to_http_request();
    let mut evicted_body = control
        .handle_ntex_request(&evicted_req, Bytes::new())
        .await
        .take_body();
    let (ec_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut evicted_body).await).unwrap();
    assert!(matches!(
        ec_env.event,
        ReloadEvent::Connected { latest_seq: 4, .. }
    ));
    let (fr_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut evicted_body).await).unwrap();
    assert!(matches!(fr_env.event, ReloadEvent::FullReload { .. }));

    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ntex_http_control_enforces_bearer_auth_loopback_headers_and_mandatory_content_type() {
    let temp = TempDir::new("http-security-guards");
    let plugin_path = temp.path().join("guarded.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-guarded".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
        Inject::empty(),
        Some(obs.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx, loader);
    hmr.register(
        &plugin_path,
        comp,
        WasmPluginManifest::new("guarded"),
        Some(obs),
    )
    .unwrap();

    // Ephemeral tokens generated by `new` are 64-char lowercase hex and distinct per instance.
    let eph_a = HmrHttpControl::new(hmr.clone());
    let eph_b = HmrHttpControl::new(hmr.clone());
    assert_eq!(eph_a.auth_token().len(), 64);
    assert_eq!(eph_b.auth_token().len(), 64);
    assert_ne!(eph_a.auth_token(), eph_b.auth_token());

    // Deterministic credentials via `with_token`.
    let token = "deterministic-hmr-control-token-2026";
    let control = HmrHttpControl::with_token(hmr.clone(), token);
    assert_eq!(control.auth_token(), token);
    let valid_auth = format!("Bearer {token}");

    let assert_postcard_error =
        |resp: ntex::web::HttpResponse, expected_status: StatusCode, expected_code: &str| {
            assert_eq!(resp.status(), expected_status);
            assert_eq!(
                resp.headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some(POSTCARD_CONTENT_TYPE)
            );
            let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
            assert_eq!(env.code, expected_code);
        };

    // 1. Missing or wrong Authorization header on all 3 routes -> 401 Unauthorized.
    for (method_is_post, route) in [
        (true, HMR_RELOAD_ROUTE),
        (false, HMR_STATUS_ROUTE),
        (false, HMR_EVENTS_ROUTE),
    ] {
        let missing_req = if method_is_post {
            TestRequest::post()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .header("content-type", POSTCARD_CONTENT_TYPE)
                .to_http_request()
        } else {
            TestRequest::get()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .to_http_request()
        };
        assert_postcard_error(
            control
                .handle_ntex_request(&missing_req, Bytes::new())
                .await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );

        let wrong_req = if method_is_post {
            TestRequest::post()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .header("authorization", "Bearer wrong-token")
                .header("content-type", POSTCARD_CONTENT_TYPE)
                .to_http_request()
        } else {
            TestRequest::get()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .header("authorization", "Bearer wrong-token")
                .to_http_request()
        };
        assert_postcard_error(
            control.handle_ntex_request(&wrong_req, Bytes::new()).await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );
    }

    // 2. Non-loopback Host (both with and without valid token) and missing Host -> 403 forbidden_host.
    let evil_host_no_auth = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "evil.example:8080")
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&evil_host_no_auth, Bytes::new())
            .await,
        StatusCode::FORBIDDEN,
        "forbidden_host",
    );

    let evil_host_with_auth = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "evil.example:8080")
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&evil_host_with_auth, Bytes::new())
            .await,
        StatusCode::FORBIDDEN,
        "forbidden_host",
    );

    let missing_host = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&missing_host, Bytes::new())
            .await,
        StatusCode::FORBIDDEN,
        "forbidden_host",
    );

    // 3. Cross-site Sec-Fetch-Site and non-loopback Origin -> 403 forbidden_origin.
    for (header_name, header_val) in [
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-site", "same-site"),
        ("origin", "https://evil.example"),
        ("origin", "null"),
    ] {
        let req_no_auth = TestRequest::post()
            .uri(HMR_RELOAD_ROUTE)
            .header("host", "127.0.0.1:8080")
            .header(header_name, header_val)
            .to_http_request();
        assert_postcard_error(
            control
                .handle_ntex_request(&req_no_auth, Bytes::new())
                .await,
            StatusCode::FORBIDDEN,
            "forbidden_origin",
        );

        let req_with_auth = TestRequest::get()
            .uri(HMR_EVENTS_ROUTE)
            .header("host", "127.0.0.1:8080")
            .header(header_name, header_val)
            .header("authorization", valid_auth.as_str())
            .to_http_request();
        assert_postcard_error(
            control
                .handle_ntex_request(&req_with_auth, Bytes::new())
                .await,
            StatusCode::FORBIDDEN,
            "forbidden_origin",
        );
    }

    // 4. POST /hmr/reload without Content-Type (valid auth & loopback headers) -> 415 unsupported_media_type
    //    and reloaded_count remains 0.
    let missing_ct_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&missing_ct_req, Bytes::new())
            .await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
    );
    assert_eq!(hmr.status().reloaded_count, 0);

    // 5. Empty configured token fails closed with 401 Unauthorized.
    let empty_token_ctrl = HmrHttpControl::with_token(hmr.clone(), "");
    let empty_bearer_req = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", "Bearer ")
        .to_http_request();
    assert_postcard_error(
        empty_token_ctrl
            .handle_ntex_request(&empty_bearer_req, Bytes::new())
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );

    // 6. Valid loopback Host variants (127.0.0.1, localhost, [::1] with and without port) +
    //    valid loopback Origin + Sec-Fetch-Site same-origin/none succeed for status, reload, SSE, and postcard events.
    for (host, origin, fetch_site) in [
        ("127.0.0.1", "http://127.0.0.1", "same-origin"),
        ("127.0.0.1:8080", "http://127.0.0.1:8080", "none"),
        ("localhost", "https://localhost", "same-origin"),
        ("localhost:3000", "http://localhost:3000", "none"),
        ("[::1]", "http://[::1]", "same-origin"),
        ("[::1]:8080", "https://[::1]:8080", "none"),
    ] {
        let status_req = TestRequest::get()
            .uri(HMR_STATUS_ROUTE)
            .header("host", host)
            .header("origin", origin)
            .header("sec-fetch-site", fetch_site)
            .header("authorization", valid_auth.as_str())
            .to_http_request();
        let status_resp = control.handle_ntex_request(&status_req, Bytes::new()).await;
        assert_eq!(
            status_resp.status(),
            StatusCode::OK,
            "expected 200 OK for host={host}, origin={origin}, sec-fetch-site={fetch_site}"
        );
    }

    // Authenticated POST /hmr/reload with Content-Type parameter succeeds and increments reloaded_count.
    let reload_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "localhost:8080")
        .header("origin", "http://localhost:8080")
        .header("sec-fetch-site", "same-origin")
        .header("authorization", valid_auth.as_str())
        .header("content-type", "application/x-postcard; charset=utf-8")
        .to_http_request();
    let reload_resp = control.handle_ntex_request(&reload_req, Bytes::new()).await;
    assert_eq!(reload_resp.status(), StatusCode::OK);
    let reload_decoded: HmrReloadResponse =
        decode_postcard(&extract_body_bytes(reload_resp)).unwrap();
    assert_eq!(reload_decoded.results.len(), 1);
    assert_eq!(hmr.status().reloaded_count, 1);

    // Authenticated SSE and binary postcard event streams succeed.
    let sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "[::1]:8080")
        .header("origin", "http://[::1]:8080")
        .header("sec-fetch-site", "same-origin")
        .header("authorization", valid_auth.as_str())
        .header("accept", SSE_CONTENT_TYPE)
        .to_http_request();
    let sse_resp = control.handle_ntex_request(&sse_req, Bytes::new()).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(SSE_CONTENT_TYPE)
    );

    let bin_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    let bin_resp = control.handle_ntex_request(&bin_req, Bytes::new()).await;
    assert_eq!(bin_resp.status(), StatusCode::OK);
    assert_eq!(
        bin_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );

    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_events_concurrent_sse_and_postcard_subscribers_receive_byte_identical_frames() {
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

    let temp = TempDir::new("hmr-events-fanout-cache");
    let plugin_path = temp.path().join("fanout.wasm");
    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs = WasmPluginObserver::new();
    let comp = loader
        .into_component_with_manifest(
            loader.compile_file(&plugin_path).unwrap(),
            &WasmPluginManifest::new("fanout"),
            Some(obs.clone()),
        )
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx, loader);
    let canonical = hmr
        .register(
            &plugin_path,
            comp,
            WasmPluginManifest::new("fanout"),
            Some(obs),
        )
        .unwrap();
    let control = HmrHttpControl::new(hmr.clone());
    let auth_header = format!("Bearer {}", control.auth_token());

    // Emit 2 replayable events (seq 1, 2) before subscribers connect.
    let _ = hmr.reload_path(&canonical).await;
    let _ = hmr.reload_path(&canonical).await;
    assert_eq!(hmr.status().latest_seq, 2);

    // Connect 4 concurrent SSE subscribers and 4 concurrent postcard subscribers requesting replay.
    let mut sse_bodies = Vec::with_capacity(4);
    let mut postcard_bodies = Vec::with_capacity(4);
    for _ in 0..4 {
        let sse_req = TestRequest::get()
            .uri(HMR_EVENTS_ROUTE)
            .header("host", "127.0.0.1:8080")
            .header("authorization", auth_header.as_str())
            .header("accept", SSE_CONTENT_TYPE)
            .header("last-event-id", "0")
            .to_http_request();
        sse_bodies.push(
            control
                .handle_ntex_request(&sse_req, Bytes::new())
                .await
                .take_body(),
        );

        let bin_req = TestRequest::get()
            .uri(HMR_EVENTS_ROUTE)
            .header("host", "127.0.0.1:8080")
            .header("authorization", auth_header.as_str())
            .header("accept", POSTCARD_CONTENT_TYPE)
            .header("last-event-id", "0")
            .to_http_request();
        postcard_bodies.push(
            control
                .handle_ntex_request(&bin_req, Bytes::new())
                .await
                .take_body(),
        );
    }

    // Drain initial Connected frames.
    for body in &mut sse_bodies {
        let connected = next_stream_chunk(body).await;
        assert!(
            std::str::from_utf8(&connected)
                .unwrap()
                .contains("event: connected\n")
        );
    }
    for body in &mut postcard_bodies {
        let connected = next_stream_chunk(body).await;
        let (env, _): (HmrEventEnvelope, usize) = decode_postcard_frame(&connected).unwrap();
        assert!(matches!(
            env.event,
            ReloadEvent::Connected { latest_seq: 2, .. }
        ));
    }

    // Verify replayed seq 1 and seq 2 are byte-identical across all subscribers of each format.
    let epoch = hmr.server_epoch();
    for expected_seq in [1u64, 2u64] {
        let mut sse_frames = Vec::with_capacity(4);
        for body in &mut sse_bodies {
            sse_frames.push(next_stream_chunk(body).await);
        }
        assert!(
            std::str::from_utf8(&sse_frames[0])
                .unwrap()
                .contains(&format!("id: {epoch}:{expected_seq}\n"))
        );
        for frame in &sse_frames[1..] {
            assert_eq!(frame, &sse_frames[0]);
        }

        let mut bin_frames = Vec::with_capacity(4);
        for body in &mut postcard_bodies {
            bin_frames.push(next_stream_chunk(body).await);
        }
        let (decoded, _): (HmrEventEnvelope, usize) =
            decode_postcard_frame(&bin_frames[0]).unwrap();
        assert_eq!(decoded.seq, expected_seq);
        for frame in &bin_frames[1..] {
            assert_eq!(frame, &bin_frames[0]);
        }
    }

    // Emit 2 live events (seq 3, 4) and verify byte-identical live frames per format.
    for expected_seq in [3u64, 4u64] {
        let _ = hmr.reload_path(&canonical).await;

        let mut sse_frames = Vec::with_capacity(4);
        for body in &mut sse_bodies {
            sse_frames.push(next_stream_chunk(body).await);
        }
        assert!(
            std::str::from_utf8(&sse_frames[0])
                .unwrap()
                .contains(&format!("id: {epoch}:{expected_seq}\n"))
        );
        for frame in &sse_frames[1..] {
            assert_eq!(frame, &sse_frames[0]);
        }

        let mut bin_frames = Vec::with_capacity(4);
        for body in &mut postcard_bodies {
            bin_frames.push(next_stream_chunk(body).await);
        }
        let (decoded, _): (HmrEventEnvelope, usize) =
            decode_postcard_frame(&bin_frames[0]).unwrap();
        assert_eq!(decoded.seq, expected_seq);
        for frame in &bin_frames[1..] {
            assert_eq!(frame, &bin_frames[0]);
        }
    }

    fiber.dispose().await.unwrap();
}
