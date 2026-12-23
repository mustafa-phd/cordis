use super::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmTrustPolicy,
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

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = common::build_static_http_plugin_wasm(&expected_http_response);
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
    let trap_wasm = common::build_trapping_http_plugin_wasm();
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
    use cordis_package_wasm::{HttpResponseEnvelope, WasmHttpBridge};
    use cordis_server::{
        BodyLimit, InjectRequest, RouteOptions, Server, ServerConfig, ServerRouteCheckEvent,
    };

    let ctx = Context::new();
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

    let mut resp = HttpResponseEnvelope::with_status(
        201,
        b"user:42:role:admin:client:integration:body:hello-wasm".to_vec(),
    )
    .with_status_text("Plugin Created");
    resp.headers.push((
        "content-type".to_owned(),
        "text/plain;charset=UTF-8".to_owned(),
    ));
    resp.headers
        .push(("x-wasm-plugin".to_owned(), "active".to_owned()));

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = common::build_static_http_plugin_wasm(&resp);
    let compiled = loader.compile_bytes("users-http-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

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
    let injected = server
        .inject(
            InjectRequest::post("/users/42?role=admin&tag=v1")
                .header("x-acl", "allow")
                .header("x-client", "integration")
                .body(b"hello-wasm".to_vec()),
        )
        .await;
    assert_eq!(injected.status(), 201);
    assert_eq!(injected.status_text, "Plugin Created");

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

#[cfg(feature = "ntex")]
#[tokio::test]
async fn ntex_bridge_maps_wasm_errors_and_unloaded_slots_to_semantic_http_statuses() {
    use cordis_package_wasm::{
        HttpResponseEnvelope, WasmHttpBridge, WasmPluginHandleSlot, WasmTrapKind,
    };
    use cordis_server::{InjectRequest, RouteOptions, Server, ServerConfig};
    use std::sync::Mutex;

    fn build_http_body_wat(on_http_body: &str) -> Vec<u8> {
        let v2_wat = format!(
            r#"
(component
{types}
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (unreachable))
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      {on_http_body}
      (unreachable)
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "on-ssr-slot") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose") (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  (func $lifted_init (param "config" (list $config-entry)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc)))
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc)))
  (func $lifted_on_http_request (param "event-name" string) (param "request" $http-request-envelope) (result (result $http-response-envelope (error string))) (canon lift (core func $impl_inst "on-http-request") (memory $memory) (realloc $realloc)))
  (func $lifted_on_fs_watch (param "event-name" string) (param "event" $watch-event) (result (result (error string))) (canon lift (core func $impl_inst "on-fs-watch") (memory $memory) (realloc $realloc)))
  (func $lifted_on_ssr_head (param "event-name" string) (param "page" $page-info) (result (result (list $head-element) (error string))) (canon lift (core func $impl_inst "on-ssr-head") (memory $memory) (realloc $realloc)))
  (func $lifted_on_ssr_slot (param "event-name" string) (param "slot-name" string) (param "props" (list $config-entry)) (result (result string (error string))) (canon lift (core func $impl_inst "on-ssr-slot") (memory $memory) (realloc $realloc)))
  (func $lifted_dispose (result (result (error string))) (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc)))
  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "on-http-request" (func $lifted_on_http_request))
    (export "on-fs-watch" (func $lifted_on_fs_watch))
    (export "on-ssr-head" (func $lifted_on_ssr_head))
    (export "on-ssr-slot" (func $lifted_on_ssr_slot))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))
)
"#,
            types = common::V2_TYPES_WAT,
        );
        wat::parse_str(&v2_wat).expect("valid v0.2.0 http test component")
    }

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    type HookRecord = (String, Option<WasmTrapKind>, bool);
    let hook_records: Arc<Mutex<Vec<HookRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_records_cb = Arc::clone(&hook_records);
    let bridge = WasmHttpBridge::new(server.clone()).with_error_hook(move |err, cid| {
        let mut inner = err;
        while let cordis_package_wasm::WasmHostError::Plugin { source, .. } = inner {
            inner = source;
        }
        let is_too_large = matches!(
            inner,
            cordis_package_wasm::WasmHostError::PayloadTooLarge { .. }
        );
        hook_records_cb.lock().unwrap().push((
            cid.to_owned(),
            err.trap_kind().cloned(),
            is_too_large,
        ));
    });

    // 1. Unloaded slot returns HTTP 503 on both typed and legacy bytes handlers.
    let empty_slot = WasmPluginHandleSlot::new();
    bridge
        .register_route_from_slot(
            &ctx,
            "GET",
            "/unloaded-typed",
            "http:unloaded",
            empty_slot.clone(),
            RouteOptions::new(),
        )
        .unwrap();
    let bytes_handler = bridge.handler_from_slot("http:unloaded", empty_slot);
    server
        .register_wasm_route(
            &ctx,
            "GET",
            "/unloaded-bytes",
            bytes_handler,
            RouteOptions::new(),
        )
        .unwrap();
    assert_eq!(
        server
            .inject(InjectRequest::get("/unloaded-typed"))
            .await
            .status(),
        503
    );
    assert_eq!(
        server
            .inject(InjectRequest::get("/unloaded-bytes"))
            .await
            .status(),
        503
    );

    // 2. PayloadTooLarge -> HTTP 413.
    let lim_413 = WasmResourceLimits {
        max_payload_bytes: 32,
        ..WasmResourceLimits::default()
    };
    let loader_413 = WasmPluginLoader::new(lim_413)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let big_resp = HttpResponseEnvelope::text("x".repeat(128));
    let obs_413 = WasmPluginObserver::new();
    let f_413 = ctx
        .components()
        .use_component_with(
            loader_413.into_component_with_observer(
                loader_413
                    .compile_bytes(
                        "http-413",
                        &common::build_static_http_plugin_wasm(&big_resp),
                    )
                    .unwrap(),
                Inject::empty(),
                Some(obs_413.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f_413.settle().await, FiberSnapshot::Active);
    bridge
        .register_route(
            &ctx,
            "GET",
            "/too-large",
            obs_413.latest_handle().unwrap(),
            RouteOptions::new(),
        )
        .unwrap();
    let r_413 = server.inject(InjectRequest::get("/too-large")).await;
    assert_eq!(r_413.status(), 413);
    let body_413 = String::from_utf8_lossy(r_413.body());
    assert!(body_413.contains("correlation_id:"), "{body_413}");

    // 3. OutOfFuel -> HTTP 503.
    let loop_wasm = build_http_body_wat("(loop $l (br $l))");
    let lim_fuel = WasmResourceLimits {
        initial_fuel: Some(500),
        epoch_deadline: None,
        ..WasmResourceLimits::default()
    };
    let loader_fuel = WasmPluginLoader::new(lim_fuel)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs_fuel = WasmPluginObserver::new();
    let f_fuel = ctx
        .components()
        .use_component_with(
            loader_fuel.into_component_with_observer(
                loader_fuel.compile_bytes("http-fuel", &loop_wasm).unwrap(),
                Inject::empty(),
                Some(obs_fuel.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f_fuel.settle().await, FiberSnapshot::Active);
    bridge
        .register_route(
            &ctx,
            "GET",
            "/out-of-fuel",
            obs_fuel.latest_handle().unwrap(),
            RouteOptions::new(),
        )
        .unwrap();
    let r_fuel = server.inject(InjectRequest::get("/out-of-fuel")).await;
    assert_eq!(r_fuel.status(), 503);

    // 4. EpochInterrupted -> HTTP 504.
    let lim_epoch = WasmResourceLimits {
        initial_fuel: None,
        epoch_deadline: Some(2),
        epoch_tick_interval: Some(std::time::Duration::from_millis(5)),
        ..WasmResourceLimits::default()
    };
    let loader_epoch = WasmPluginLoader::new(lim_epoch)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs_epoch = WasmPluginObserver::new();
    let f_epoch = ctx
        .components()
        .use_component_with(
            loader_epoch.into_component_with_observer(
                loader_epoch
                    .compile_bytes("http-epoch", &loop_wasm)
                    .unwrap(),
                Inject::empty(),
                Some(obs_epoch.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f_epoch.settle().await, FiberSnapshot::Active);
    bridge
        .register_route(
            &ctx,
            "GET",
            "/timeout",
            obs_epoch.latest_handle().unwrap(),
            RouteOptions::new(),
        )
        .unwrap();
    let r_epoch = server.inject(InjectRequest::get("/timeout")).await;
    assert_eq!(r_epoch.status(), 504);

    // 5. MemoryLimitExceeded -> HTTP 503.
    let mem_wasm = build_http_body_wat("(drop (memory.grow (i32.const 512)))");
    let lim_mem = WasmResourceLimits {
        max_memory_bytes: 256 * 1024,
        ..WasmResourceLimits::default()
    };
    let loader_mem = WasmPluginLoader::new(lim_mem)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs_mem = WasmPluginObserver::new();
    let f_mem = ctx
        .components()
        .use_component_with(
            loader_mem.into_component_with_observer(
                loader_mem.compile_bytes("http-mem", &mem_wasm).unwrap(),
                Inject::empty(),
                Some(obs_mem.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(f_mem.settle().await, FiberSnapshot::Active);
    bridge
        .register_route(
            &ctx,
            "GET",
            "/oom",
            obs_mem.latest_handle().unwrap(),
            RouteOptions::new(),
        )
        .unwrap();
    let r_mem = server.inject(InjectRequest::get("/oom")).await;
    assert_eq!(r_mem.status(), 503);

    {
        let hooks = hook_records.lock().unwrap();
        assert_eq!(hooks.len(), 4);
        assert!(hooks[0].2, "expected PayloadTooLarge for 413");
        assert!(matches!(hooks[1].1, Some(WasmTrapKind::OutOfFuel { .. })));
        assert!(matches!(
            hooks[2].1,
            Some(WasmTrapKind::EpochInterrupted { .. })
        ));
        assert!(matches!(
            hooks[3].1,
            Some(WasmTrapKind::MemoryLimitExceeded { .. })
        ));
        for (cid, _, _) in hooks.iter() {
            assert!(!cid.is_empty());
        }
    }

    f_413.dispose().await.unwrap();
    f_fuel.dispose().await.unwrap();
    f_epoch.dispose().await.unwrap();
    f_mem.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}
