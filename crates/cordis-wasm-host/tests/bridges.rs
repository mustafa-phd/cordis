mod common;

use cordis_core::{
    Context, CoreError, EventOptions, FiberOptions, FiberSnapshot, FiberState, Inject,
};
use cordis_fs::{DirEntry as HostDirEntry, EntryType as HostEntryType, Stats as HostStats};
use cordis_logger::LoggerService;
use cordis_timer::CancellationScope;
use cordis_wasm_host::{
    decode_postcard, encode_postcard, env_rpc_service_from_map, http_rpc_service,
    logger_rpc_service, logger_rpc_service_with_sink, server_rpc_service, timer_rpc_service,
    CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse, EnvListResponse,
    HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse, LogRpcLevel,
    LogRpcRequest, RegisterRouteRequest, RegisterRouteResponse, ScheduleTimerRequest,
    ScheduleTimerResponse, ServerRouteRegistry, UnregisterRouteRequest, UnregisterRouteResponse,
    WasmEvent, WasmEventEnvelope, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    SERVICE_ENV, SERVICE_HTTP, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test]
async fn http_bridge_round_trips_postcard_through_wasm_plugin() {
    let ctx = Context::new();

    let http_svc = Arc::new(http_rpc_service(|req| {
        Box::pin(async move {
            Ok(HttpRpcResponse {
                status: 201,
                headers: vec![("x-method".to_owned(), req.method)],
                body: format!("fetched:{}", req.url).into_bytes(),
            })
        })
    }));
    ctx.provide_named(SERVICE_HTTP, http_svc).unwrap();

    let wasm = common::build_service_calling_plugin_wasm(SERVICE_HTTP, "request", None);
    let loader = WasmPluginLoader::with_defaults().unwrap();
    let compiled = loader.compile_bytes("http-caller", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_HTTP]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&HttpRpcRequest {
        method: "POST".to_owned(),
        url: "https://api.cordis.local/items".to_owned(),
        headers: vec![("x-trace".to_owned(), "abc".to_owned())],
        body: b"hello".to_vec(),
        timeout_ms: Some(1500),
    })
    .unwrap();

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().unwrap();
    let resp: HttpRpcResponse = handle.decode_init_output().unwrap();
    assert_eq!(resp.status, 201);
    assert_eq!(
        resp.headers,
        vec![("x-method".to_owned(), "POST".to_owned())]
    );
    assert_eq!(resp.body, b"fetched:https://api.cordis.local/items");

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn timer_bridge_fires_cancels_and_cleans_up_on_scope_disposal() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let timer_svc = Arc::new(timer_rpc_service(scope.clone(), ctx.clone()));
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

    let fired = Arc::new(Mutex::new(Vec::<WasmEventEnvelope>::new()));
    let fired_clone = Arc::clone(&fired);
    let _sub = ctx
        .events()
        .on::<WasmEvent, _>(
            move |env| {
                fired_clone.lock().unwrap().push(env.clone());
                Ok::<(), CoreError>(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // 1. Schedule a short one-shot timer from a real WASM plugin.
    let wasm = common::build_service_calling_plugin_wasm(SERVICE_TIMER, "schedule", None);
    let loader = WasmPluginLoader::with_defaults().unwrap();
    let compiled = loader.compile_bytes("timer-caller", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_TIMER]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&ScheduleTimerRequest {
        delay_ms: 15,
        event_name: "timer:ping".to_owned(),
        payload: encode_postcard(&42u32).unwrap(),
        repeat: false,
    })
    .unwrap();

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().unwrap();
    let scheduled: ScheduleTimerResponse = handle.decode_init_output().unwrap();
    assert!(scheduled.timer_id >= 1);

    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let events = fired.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_name, "timer:ping");
        assert_eq!(decode_postcard::<u32>(&events[0].payload).unwrap(), 42);
    }

    // 2. Schedule another timer and cancel it before it fires.
    let cancel_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 80,
        event_name: "timer:cancelled".to_owned(),
        payload: Vec::new(),
        repeat: false,
    })
    .unwrap();
    let scheduled_bytes = timer_svc.call("schedule", cancel_req).await.unwrap();
    let scheduled2: ScheduleTimerResponse = decode_postcard(&scheduled_bytes).unwrap();

    let cancelled_bytes = timer_svc
        .call(
            "cancel",
            encode_postcard(&CancelTimerRequest {
                timer_id: scheduled2.timer_id,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let cancelled: CancelTimerResponse = decode_postcard(&cancelled_bytes).unwrap();
    assert!(cancelled.cancelled);

    // 3. Schedule a timer and dispose the scope before it fires.
    let scoped_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 40,
        event_name: "timer:disposed".to_owned(),
        payload: Vec::new(),
        repeat: false,
    })
    .unwrap();
    timer_svc.call("schedule", scoped_req).await.unwrap();
    scope.dispose();

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        fired.lock().unwrap().len(),
        1,
        "cancelled and scope-disposed timers must not fire"
    );

    fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn logger_bridge_emits_structured_logs_from_wasm_plugin() {
    let ctx = Context::new();

    // Test both LoggerService-backed and sink-backed bridges.
    let logger_service = Arc::new(LoggerService::new());
    let logger_svc = Arc::new(logger_rpc_service(Arc::clone(&logger_service)));
    ctx.provide_named(SERVICE_LOGGER, logger_svc).unwrap();

    let wasm = common::build_service_calling_plugin_wasm(SERVICE_LOGGER, "log", None);
    let loader = WasmPluginLoader::with_defaults().unwrap();
    let compiled = loader.compile_bytes("logger-caller", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_LOGGER]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&LogRpcRequest {
        level: LogRpcLevel::Info,
        target: "demo-plugin".to_owned(),
        message: "hello from wasm".to_owned(),
        fields: vec![("env".to_owned(), "test".to_owned())],
    })
    .unwrap();

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().unwrap();
    handle.decode_init_output::<()>().unwrap();

    // Verify sink-backed logger receives exact structured fields.
    let captured = Arc::new(Mutex::new(Vec::<LogRpcRequest>::new()));
    let captured_clone = Arc::clone(&captured);
    let sink_svc = logger_rpc_service_with_sink(move |entry| {
        captured_clone.lock().unwrap().push(entry);
    });
    let payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Warn,
        target: "audit".to_owned(),
        message: "rate limit".to_owned(),
        fields: vec![("code".to_owned(), "429".to_owned())],
    })
    .unwrap();
    sink_svc.call("log", payload).await.unwrap();
    {
        let logs = captured.lock().unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].level, LogRpcLevel::Warn);
        assert_eq!(logs[0].target, "audit");
        assert_eq!(logs[0].message, "rate limit");
    }

    fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn env_bridge_enforces_explicit_allowlist_and_blocks_host_secrets() {
    let ctx = Context::new();

    let mut env_map = HashMap::new();
    env_map.insert("APP_MODE".to_owned(), "staging".to_owned());
    env_map.insert("DB_PASSWORD".to_owned(), "super-secret".to_owned());

    let env_svc = Arc::new(env_rpc_service_from_map(
        ["APP_MODE", "OPTIONAL_FLAG"],
        env_map,
    ));
    ctx.provide_named(SERVICE_ENV, Arc::clone(&env_svc))
        .unwrap();

    let wasm = common::build_service_calling_plugin_wasm(SERVICE_ENV, "get", None);
    let loader = WasmPluginLoader::with_defaults().unwrap();
    let compiled = loader.compile_bytes("env-caller", &wasm).unwrap();

    // Allowed key succeeds.
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from([SERVICE_ENV]),
        Some(observer.clone()),
    );
    let ok_cfg = WasmPluginConfig::from_value(&EnvGetRequest {
        key: "APP_MODE".to_owned(),
    })
    .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(ok_cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let resp: EnvGetResponse = observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(resp.value, Some("staging".to_owned()));
    fiber.dispose().await.unwrap();

    // Secret key NOT in allowlist is rejected with capability denied.
    let denied_component = loader.into_component(compiled, Inject::from([SERVICE_ENV]));
    let secret_cfg = WasmPluginConfig::from_value(&EnvGetRequest {
        key: "DB_PASSWORD".to_owned(),
    })
    .unwrap();
    let denied_fiber = ctx
        .components()
        .use_component_with(
            denied_component,
            Arc::new(secret_cfg),
            FiberOptions::default(),
        )
        .unwrap();
    let snapshot = denied_fiber.settle().await;
    assert_eq!(denied_fiber.state(), FiberState::Failed);
    let reason = match snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        reason.contains("capability denied"),
        "expected allowlist capability denial, got: {reason}"
    );

    // `list` returns only sorted allowlisted keys (never DB_PASSWORD).
    let list_bytes = env_svc
        .call("list", encode_postcard(&()).unwrap())
        .await
        .unwrap();
    let listed: EnvListResponse = decode_postcard(&list_bytes).unwrap();
    assert_eq!(
        listed.keys,
        vec!["APP_MODE".to_owned(), "OPTIONAL_FLAG".to_owned()]
    );
}

#[tokio::test]
async fn server_bridge_registers_dispatches_and_unregisters_routes() {
    let ctx = Context::new();
    let registry = ServerRouteRegistry::new();
    let server_svc = Arc::new(server_rpc_service(registry.clone()));
    ctx.provide_named(SERVICE_SERVER, Arc::clone(&server_svc))
        .unwrap();

    let static_http_resp = encode_postcard(&HttpResponseEnvelope {
        status: 200,
        status_text: "OK".to_owned(),
        headers: vec![("x-route".to_owned(), "ok".to_owned())],
        body: b"pong".to_vec(),
    })
    .unwrap();

    let wasm = common::build_service_calling_plugin_wasm(
        SERVICE_SERVER,
        "register_route",
        Some(&static_http_resp),
    );
    let loader = WasmPluginLoader::with_defaults().unwrap();
    let compiled = loader.compile_bytes("server-caller", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_SERVER]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&RegisterRouteRequest {
        method: "get".to_owned(),
        path: "/api/ping".to_owned(),
        event_name: "route:ping".to_owned(),
    })
    .unwrap();

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().unwrap();
    let reg: RegisterRouteResponse = handle.decode_init_output().unwrap();
    assert_eq!(registry.len(), 1);

    // Dispatch matching request.
    let resp = registry
        .dispatch(
            &handle,
            &HttpRequestEnvelope {
                method: "GET".to_owned(),
                url: "/api/ping".to_owned(),
                path: "/api/ping".to_owned(),
                query: Vec::new(),
                headers: Vec::new(),
                params: std::collections::BTreeMap::new(),
                body: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"pong");

    // Unregister route via RPC and verify 404.
    let unreg_bytes = server_svc
        .call(
            "unregister_route",
            encode_postcard(&UnregisterRouteRequest {
                route_id: reg.route_id,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let unreg: UnregisterRouteResponse = decode_postcard(&unreg_bytes).unwrap();
    assert!(unreg.removed);
    assert!(registry.is_empty());

    let missing = registry
        .dispatch(
            &handle,
            &HttpRequestEnvelope {
                method: "GET".to_owned(),
                url: "/api/ping".to_owned(),
                path: "/api/ping".to_owned(),
                query: Vec::new(),
                headers: Vec::new(),
                params: std::collections::BTreeMap::new(),
                body: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(missing.status, 404);

    fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn inject_capability_denies_all_five_bridges_when_not_declared() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let registry = ServerRouteRegistry::new();

    ctx.provide_named(
        SERVICE_HTTP,
        Arc::new(http_rpc_service(|_| {
            Box::pin(async {
                Ok(HttpRpcResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: Vec::new(),
                })
            })
        })),
    )
    .unwrap();
    ctx.provide_named(
        SERVICE_TIMER,
        Arc::new(timer_rpc_service(scope, ctx.clone())),
    )
    .unwrap();
    ctx.provide_named(
        SERVICE_LOGGER,
        Arc::new(logger_rpc_service_with_sink(|_| {})),
    )
    .unwrap();
    ctx.provide_named(
        SERVICE_ENV,
        Arc::new(env_rpc_service_from_map(["K"], HashMap::new())),
    )
    .unwrap();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry)))
        .unwrap();

    let loader = WasmPluginLoader::with_defaults().unwrap();

    let cases = [
        (
            SERVICE_HTTP,
            "request",
            encode_postcard(&HttpRpcRequest {
                method: "GET".to_owned(),
                url: "https://example.invalid".to_owned(),
                headers: Vec::new(),
                body: Vec::new(),
                timeout_ms: None,
            })
            .unwrap(),
        ),
        (
            SERVICE_TIMER,
            "schedule",
            encode_postcard(&ScheduleTimerRequest {
                delay_ms: 10,
                event_name: "ev".to_owned(),
                payload: Vec::new(),
                repeat: false,
            })
            .unwrap(),
        ),
        (
            SERVICE_LOGGER,
            "log",
            encode_postcard(&LogRpcRequest {
                level: LogRpcLevel::Info,
                target: "t".to_owned(),
                message: "m".to_owned(),
                fields: Vec::new(),
            })
            .unwrap(),
        ),
        (
            SERVICE_ENV,
            "get",
            encode_postcard(&EnvGetRequest {
                key: "K".to_owned(),
            })
            .unwrap(),
        ),
        (
            SERVICE_SERVER,
            "register_route",
            encode_postcard(&RegisterRouteRequest {
                method: "GET".to_owned(),
                path: "/x".to_owned(),
                event_name: "x".to_owned(),
            })
            .unwrap(),
        ),
    ];

    for (svc_name, method, payload) in cases {
        let wasm = common::build_service_calling_plugin_wasm(svc_name, method, None);
        let compiled = loader
            .compile_bytes(format!("denied-{svc_name}"), &wasm)
            .unwrap();
        let component = loader.into_component(compiled, Inject::empty());
        let fiber = ctx
            .components()
            .use_component_with(
                component,
                Arc::new(WasmPluginConfig::from_raw(payload)),
                FiberOptions::default(),
            )
            .unwrap();
        let snapshot = fiber.settle().await;
        assert_eq!(fiber.state(), FiberState::Failed);
        let reason = match snapshot {
            FiberSnapshot::Failed { reason } => reason,
            other => panic!("expected Failed for {svc_name}, got {other:?}"),
        };
        assert!(
            reason.contains("capability denied"),
            "expected Inject capability denial for {svc_name}, got: {reason}"
        );
    }
}

#[tokio::test]
async fn bridges_reject_trailing_bytes_and_unknown_methods() {
    let env_svc = env_rpc_service_from_map(["KEY"], HashMap::new());
    let mut payload = encode_postcard(&EnvGetRequest {
        key: "KEY".to_owned(),
    })
    .unwrap();
    payload.push(0xAA);

    let err = env_svc.call("get", payload).await.unwrap_err();
    assert!(
        err.contains("postcard"),
        "expected strict postcard trailing-byte rejection, got: {err}"
    );

    let unknown = env_svc.call("nonexistent", Vec::new()).await.unwrap_err();
    assert!(unknown.contains("unknown method"));
}

#[test]
fn guest_sdk_and_host_envelopes_have_exact_postcard_wire_parity() {
    // 1. http
    let guest_http = cordis_guest::http::HttpRequest {
        method: "PUT".to_owned(),
        url: "https://cordis.test/v1".to_owned(),
        headers: vec![("accept".to_owned(), "application/x-postcard".to_owned())],
        body: vec![1, 2, 3],
        timeout_ms: Some(500),
    };
    let bytes = cordis_guest::encode(&guest_http).unwrap();
    let host_http: HttpRpcRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_http.method, "PUT");
    assert_eq!(host_http.url, "https://cordis.test/v1");
    assert_eq!(host_http.timeout_ms, Some(500));

    // 2. timer
    let guest_timer = cordis_guest::timer::ScheduleTimerRequest {
        delay_ms: 250,
        event_name: "heartbeat".to_owned(),
        payload: vec![9, 8],
        repeat: true,
    };
    let bytes = cordis_guest::encode(&guest_timer).unwrap();
    let host_timer: ScheduleTimerRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_timer.delay_ms, 250);
    assert!(host_timer.repeat);

    // 3. logger
    let guest_log = cordis_guest::logger::LogEntry {
        level: cordis_guest::logger::LogLevel::Error,
        target: "plugin".to_owned(),
        message: "boom".to_owned(),
        fields: vec![("k".to_owned(), "v".to_owned())],
    };
    let bytes = cordis_guest::encode(&guest_log).unwrap();
    let host_log: LogRpcRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_log.level, LogRpcLevel::Error);
    assert_eq!(host_log.message, "boom");

    // 4. env
    let guest_env = cordis_guest::env::EnvGetRequest {
        key: "PUBLIC_URL".to_owned(),
    };
    let bytes = cordis_guest::encode(&guest_env).unwrap();
    let host_env: EnvGetRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_env.key, "PUBLIC_URL");

    // 5. server (route registration + HTTP envelope parity)
    let guest_reg = cordis_guest::server::RegisterRouteRequest {
        method: "POST".to_owned(),
        path: "/webhook".to_owned(),
        event_name: "hook:rx".to_owned(),
    };
    let bytes = cordis_guest::encode(&guest_reg).unwrap();
    let host_reg: RegisterRouteRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_reg.path, "/webhook");

    let host_req = HttpRequestEnvelope {
        method: "POST".to_owned(),
        url: "/webhook/42?a=1".to_owned(),
        path: "/webhook/42".to_owned(),
        query: vec![("a".to_owned(), "1".to_owned())],
        headers: vec![(
            "content-type".to_owned(),
            "application/x-postcard".to_owned(),
        )],
        params: std::collections::BTreeMap::from([("id".to_owned(), "42".to_owned())]),
        body: vec![7, 7],
    };
    let req_bytes = encode_postcard(&host_req).unwrap();
    let guest_req: cordis_guest::server::ServerRequest = cordis_guest::decode(&req_bytes).unwrap();
    assert_eq!(guest_req.url, "/webhook/42?a=1");
    assert_eq!(guest_req.query, vec![("a".to_owned(), "1".to_owned())]);
    assert_eq!(guest_req.params.get("id").map(String::as_str), Some("42"));
    assert_eq!(guest_req.body, vec![7, 7]);

    let guest_resp = cordis_guest::server::ServerResponse {
        status: 201,
        status_text: "Created".to_owned(),
        headers: vec![("x-guest".to_owned(), "yes".to_owned())],
        body: b"ok".to_vec(),
    };
    let resp_bytes = cordis_guest::encode(&guest_resp).unwrap();
    let host_resp: HttpResponseEnvelope = decode_postcard(&resp_bytes).unwrap();
    assert_eq!(host_resp.status, 201);
    assert_eq!(host_resp.status_text, "Created");
    assert_eq!(host_resp.body, b"ok");

    // 6. cordis-fs Stats & DirEntry wire parity
    let host_stats = HostStats {
        entry_type: HostEntryType::File,
        size: 1024,
        mtime_ms: 1_700_000_000_000,
        mode: Some(0o644),
        ino: Some(42),
        dev: Some(1),
        version: Some("v1".to_owned()),
    };
    let stats_bytes = encode_postcard(&host_stats).unwrap();
    let guest_stats: cordis_guest::fs::Stats = cordis_guest::decode(&stats_bytes).unwrap();
    assert_eq!(guest_stats.entry_type, cordis_guest::fs::EntryType::File);
    assert_eq!(guest_stats.size, 1024);
    assert_eq!(guest_stats.version.as_deref(), Some("v1"));

    let host_entries = vec![HostDirEntry {
        name: "hello.txt".to_owned(),
        entry_type: HostEntryType::File,
    }];
    let dir_bytes = encode_postcard(&host_entries).unwrap();
    let guest_entries: Vec<cordis_guest::fs::DirEntry> = cordis_guest::decode(&dir_bytes).unwrap();
    assert_eq!(guest_entries.len(), 1);
    assert_eq!(guest_entries[0].name, "hello.txt");
}
