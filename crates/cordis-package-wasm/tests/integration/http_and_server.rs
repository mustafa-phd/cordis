use super::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmRpcService, WasmTrustPolicy,
    decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[cfg(feature = "ntex")]
async fn send_raw_http_request(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to cordis-server");
    let mut raw = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();

    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header delimiter");
    let head = std::str::from_utf8(&buf[..split]).expect("UTF-8 HTTP response headers");
    let resp_body = buf[split + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status code");
    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    (status, resp_headers, resp_body)
}

#[cfg(feature = "ntex")]
#[tokio::test]
async fn ntex_bridge_exchanges_postcard_http_envelopes() {
    use cordis_package_wasm::{HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, WasmHttpBridge};
    use cordis_server::{RouteOptions, Server, ServerConfig};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ApiReply {
        ok: bool,
        version: u32,
    }

    let expected_http_response = HttpResponseEnvelope::ok_postcard(&ApiReply {
        ok: true,
        version: 3,
    })
    .unwrap();
    let encoded_http_resp = encode_postcard(&expected_http_response).unwrap();

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = common::build_static_plugin_wasm(&[], &encoded_http_resp);
    let compiled = loader.compile_bytes("http-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

    let fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let bridge = WasmHttpBridge::new(server.clone());
    bridge
        .register_route(
            &ctx,
            "POST",
            "/api/v1/echo",
            observer.latest_handle().unwrap(),
            RouteOptions::default(),
        )
        .unwrap();

    let req_body = encode_postcard(&"ping").unwrap();
    let (status, headers, resp_body) = send_raw_http_request(
        server.port(),
        "POST",
        "/api/v1/echo",
        &[("content-type", POSTCARD_CONTENT_TYPE)],
        &req_body,
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == POSTCARD_CONTENT_TYPE)
    );
    let body: ApiReply = decode_postcard(&resp_body).unwrap();
    assert_eq!(
        body,
        ApiReply {
            ok: true,
            version: 3
        }
    );

    // Unregistered route returns 404 via cordis-server.
    let (missing_status, _, _) =
        send_raw_http_request(server.port(), "GET", "/missing", &[], &[]).await;
    assert_eq!(missing_status, 404);

    fiber.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test]
async fn ntex_bridge_sanitizes_http_500_and_reports_full_error_to_host_hook() {
    use cordis_core::EventOptions;
    use cordis_package_wasm::{WasmHttpBridge, WasmLifecycleStage, WasmTrapKind};
    use cordis_server::{RouteOptions, Server, ServerConfig, ServerErrorEvent};
    use std::error::Error as StdError;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    let error_cascade_count = Arc::new(AtomicUsize::new(0));
    let cascade_counter = Arc::clone(&error_cascade_count);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |_payload, next| {
                let cascade_counter = Arc::clone(&cascade_counter);
                Box::pin(async move {
                    cascade_counter.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let trap_wasm = common::build_trapping_event_plugin_wasm();
    let compiled = loader.compile_bytes("http-trapper", &trap_wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

    let fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    #[derive(Debug)]
    struct RecordedHookError {
        correlation_id: String,
        plugin_name: Option<String>,
        stage: Option<WasmLifecycleStage>,
        event_name: Option<String>,
        trap: Option<WasmTrapKind>,
        has_source: bool,
    }

    let recorded: Arc<Mutex<Vec<RecordedHookError>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    let bridge = WasmHttpBridge::new(server.clone()).with_error_hook(move |err, correlation_id| {
        recorded_clone.lock().unwrap().push(RecordedHookError {
            correlation_id: correlation_id.to_owned(),
            plugin_name: err.plugin_name().map(str::to_owned),
            stage: err.stage(),
            event_name: err.context().and_then(|c| c.event_name.clone()),
            trap: err.trap_kind().cloned(),
            has_source: StdError::source(err).and_then(StdError::source).is_some(),
        });
    });
    bridge
        .register_route(
            &ctx,
            "POST",
            "/api/v1/trap",
            observer.latest_handle().unwrap(),
            RouteOptions::default(),
        )
        .unwrap();

    let (status, _, body_bytes) =
        send_raw_http_request(server.port(), "POST", "/api/v1/trap", &[], &[]).await;

    assert_eq!(status, 500);
    assert_eq!(error_cascade_count.load(Ordering::SeqCst), 1);

    let raw_text = String::from_utf8_lossy(&body_bytes);
    for forbidden in ["wasmtime", "unreachable", "backtrace", "impl_mod", "/app/"] {
        assert!(
            !raw_text.contains(forbidden),
            "HTTP 500 body must not leak internal detail {forbidden:?}: {raw_text:?}"
        );
    }

    {
        let hooks = recorded.lock().unwrap();
        assert_eq!(hooks.len(), 1);
        assert!(!hooks[0].correlation_id.is_empty());
        assert_eq!(hooks[0].plugin_name.as_deref(), Some("http-trapper"));
        assert_eq!(hooks[0].stage, Some(WasmLifecycleStage::Event));
        assert_eq!(
            hooks[0].event_name.as_deref(),
            Some("http:route:POST /api/v1/trap")
        );
        assert_eq!(hooks[0].trap, Some(WasmTrapKind::Unreachable));
        assert!(hooks[0].has_source);
    }

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test]
async fn wasm_plugin_route_on_cordis_server_honors_params_headers_status_text_acl_body_limit_and_disposal()
 {
    use cordis_core::EventOptions;
    use cordis_package_wasm::{HttpRequestEnvelope, HttpResponseEnvelope, WasmHttpBridge};
    use cordis_server::{
        BodyLimit, RouteOptions, Server, ServerConfig, ServerRequestEvent, ServerRouteCheckEvent,
    };
    use std::sync::Mutex;

    let ctx = Context::new();

    // Observe `status_text` set by the WASM response envelope inside `server/request`.
    // Registered before `Server::start` so it wraps the server's route dispatch middleware.
    let observed_status_texts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let status_texts_clone = Arc::clone(&observed_status_texts);
    ctx.events()
        .on_cascade_async::<ServerRequestEvent, _>(
            move |payload, next| {
                let status_texts_clone = Arc::clone(&status_texts_clone);
                Box::pin(async move {
                    let res = payload.res.clone();
                    let out = next().await;
                    status_texts_clone.lock().unwrap().push(res.status_text());
                    out
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    // Enforce ACL via `server/route-check`: require `x-acl: allow` when route has `acl = "required"`.
    ctx.events()
        .on::<ServerRouteCheckEvent, _>(
            |payload| {
                let requires_acl = payload.route.options.metadata.get("acl").is_some_and(
                    |v| matches!(v, cordis_server::RouteOptionValue::String(s) if s == "required"),
                );
                if requires_acl && payload.req.headers().get("x-acl").as_deref() != Some("allow") {
                    return Ok(Some(true));
                }
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    // Host service invoked by the WASM component during `lifecycle.on-event` to inspect
    // the exact `postcard`-encoded canonical `HttpRequestEnvelope` passed through Wasmtime.
    let echo_svc = Arc::new(WasmRpcService::new_sync(
        "http-echo",
        |event_name, payload| {
            assert_eq!(event_name, "http:route:POST /users/:id");
            let req = HttpRequestEnvelope::from_postcard(&payload).map_err(|e| e.to_string())?;
            let id = req.params.get("id").cloned().unwrap_or_default();
            let role = req
                .query
                .iter()
                .find(|(k, _)| k == "role")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let client = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-client"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let body_str = String::from_utf8_lossy(&req.body);
            let mut resp = HttpResponseEnvelope::with_status(
                201,
                format!("user:{id}:role:{role}:client:{client}:body:{body_str}").into_bytes(),
            )
            .with_status_text("Plugin Created");
            resp.headers.push((
                "content-type".to_owned(),
                "text/plain;charset=UTF-8".to_owned(),
            ));
            resp.headers
                .push(("x-wasm-plugin".to_owned(), "active".to_owned()));
            resp.to_postcard().map_err(|e| e.to_string())
        },
    ));
    ctx.provide_named("http-echo", echo_svc).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = common::build_event_forwarding_plugin_wasm("http-echo");
    let compiled = loader.compile_bytes("users-http-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["http-echo"]),
        Some(observer.clone()),
    );

    // Mount the plugin as a child fiber and register its route on `plugin_fiber.ctx()`
    // so fiber disposal unregisters the HTTP route and drops the Wasmtime Store while
    // `server` stays alive on the parent context.
    let plugin_fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(plugin_fiber.settle().await, FiberSnapshot::Active);

    let bridge = WasmHttpBridge::new(server.clone());
    bridge
        .register_route(
            &plugin_fiber.ctx(),
            "POST",
            "/users/:id",
            observer.latest_handle().unwrap(),
            RouteOptions::new()
                .with_body_limit(BodyLimit::Bytes(16))
                .with_meta("acl", "required"),
        )
        .unwrap();

    // 1. Authorized request succeeds with named params, query pairs, headers, custom status & status_text.
    let (status, headers, body) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin&tag=v1",
        &[("x-acl", "allow"), ("x-client", "integration")],
        b"hello-wasm",
    )
    .await;
    assert_eq!(status, 201);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "x-wasm-plugin" && v == "active")
    );
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "user:42:role:admin:client:integration:body:hello-wasm"
    );
    assert_eq!(
        observed_status_texts
            .lock()
            .unwrap()
            .last()
            .map(String::as_str),
        Some("Plugin Created")
    );

    // 2. Missing ACL header is rejected by `server/route-check` (route skipped -> 404).
    let (acl_status, _, _) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin",
        &[("x-client", "integration")],
        b"hello",
    )
    .await;
    assert_eq!(acl_status, 404);

    // 3. Oversized request body is rejected by `cordis-server` `bodyLimit` with 413.
    let (limit_status, _, _) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin",
        &[("x-acl", "allow")],
        b"this-payload-exceeds-16-bytes",
    )
    .await;
    assert_eq!(limit_status, 413);

    // 4. Disposing the plugin fiber unregisters the route (404) and drops the Wasmtime Store.
    plugin_fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());

    let (after_dispose_status, _, _) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin",
        &[("x-acl", "allow")],
        b"hi",
    )
    .await;
    assert_eq!(after_dispose_status, 404);

    ctx.fiber().dispose().await.unwrap();
}
