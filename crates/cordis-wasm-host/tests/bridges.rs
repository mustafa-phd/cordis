mod common;

use cordis_core::{
    Context, CoreError, EventOptions, FiberOptions, FiberSnapshot, FiberState, Inject,
};
use cordis_fs::{DirEntry as HostDirEntry, EntryType as HostEntryType, Stats as HostStats};
use cordis_logger::LoggerService;
use cordis_timer::CancellationScope;
use cordis_wasm_host::{
    CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse, EnvListResponse,
    HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse, LogRpcLevel,
    LogRpcRequest, RegisterRouteRequest, RegisterRouteResponse, SERVICE_ENV, SERVICE_HTTP,
    SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER, ScheduleTimerRequest, ScheduleTimerResponse,
    ServerRouteRegistry, UnregisterRouteRequest, UnregisterRouteResponse, WasmEvent,
    WasmEventEnvelope, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits,
    WasmRpcCallerContext, WasmTrustPolicy, decode_postcard, encode_postcard,
    env_rpc_service_from_map, http_rpc_service, logger_rpc_service, logger_rpc_service_with_sink,
    server_rpc_service, timer_rpc_service, timer_rpc_service_with_global_limit,
};
use std::collections::{HashMap, HashSet};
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
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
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

    // 1. Schedule a short one-shot timer from a real WASM plugin with explicit event allowlist.
    let wasm = common::build_service_calling_plugin_wasm(SERVICE_TIMER, "schedule", None);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:ping"]);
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
        assert_eq!(events[0].hops, 1);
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
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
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
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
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
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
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

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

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

#[tokio::test]
async fn server_bridge_prevents_cross_plugin_route_hijack_and_deletion() {
    let ctx = Context::new();
    let registry = ServerRouteRegistry::new();
    let server_svc = Arc::new(server_rpc_service(registry.clone()));
    ctx.provide_named(SERVICE_SERVER, server_svc).unwrap();

    let wasm = common::build_service_dispatch_plugin_wasm(SERVICE_SERVER);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_a = loader.compile_bytes("plugin-a", &wasm).unwrap();
    let compiled_b = loader.compile_bytes("plugin-b", &wasm).unwrap();

    let obs_a = WasmPluginObserver::new();
    let obs_b = WasmPluginObserver::new();
    let comp_a = loader.into_component_with_observer(
        compiled_a,
        Inject::from([SERVICE_SERVER]),
        Some(obs_a.clone()),
    );
    let comp_b = loader.into_component_with_observer(
        compiled_b,
        Inject::from([SERVICE_SERVER]),
        Some(obs_b.clone()),
    );

    let fiber_a = ctx
        .components()
        .use_component_with(
            comp_a,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let fiber_b = ctx
        .components()
        .use_component_with(
            comp_b,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    let handle_a = obs_a.latest_handle().unwrap();
    let handle_b = obs_b.latest_handle().unwrap();

    // 1. plugin-a registers GET /health.
    let reg_a: RegisterRouteResponse = handle_a
        .call_event_typed(
            "register_route",
            &RegisterRouteRequest {
                method: "GET".to_owned(),
                path: "/health".to_owned(),
                event_name: "a:health".to_owned(),
            },
        )
        .await
        .unwrap();
    let route = registry.lookup("GET", "/health").unwrap();
    assert_eq!(route.route_id, reg_a.route_id);
    assert_eq!(route.owner_id, Some(fiber_a.id()));
    assert_eq!(route.event_name, "a:health");

    // 2. plugin-b attempts to hijack GET /health (both exact and lowercase method).
    let hijack_err = handle_b
        .call_event_typed::<_, RegisterRouteResponse>(
            "register_route",
            &RegisterRouteRequest {
                method: "get".to_owned(),
                path: "/health".to_owned(),
                event_name: "b:evil".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        hijack_err.to_string().contains("permission denied"),
        "expected hijack rejection, got: {hijack_err}"
    );
    assert_eq!(
        registry.lookup("GET", "/health").unwrap().event_name,
        "a:health",
        "plugin-a's route must remain intact after hijack attempt"
    );

    // 3. plugin-b attempts to delete plugin-a's route_id.
    let delete_err = handle_b
        .call_event_typed::<_, UnregisterRouteResponse>(
            "unregister_route",
            &UnregisterRouteRequest {
                route_id: reg_a.route_id,
            },
        )
        .await
        .unwrap_err();
    assert!(
        delete_err.to_string().contains("permission denied"),
        "expected cross-plugin delete rejection, got: {delete_err}"
    );
    assert_eq!(registry.len(), 1);

    // 4. plugin-a can idempotently update its own route.
    let reg_a2: RegisterRouteResponse = handle_a
        .call_event_typed(
            "register_route",
            &RegisterRouteRequest {
                method: "GET".to_owned(),
                path: "/health".to_owned(),
                event_name: "a:health_v2".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(registry.len(), 1);
    assert_eq!(
        registry.lookup("GET", "/health").unwrap().event_name,
        "a:health_v2"
    );

    // 5. plugin-a can unregister its own route.
    let unreg_a: UnregisterRouteResponse = handle_a
        .call_event_typed(
            "unregister_route",
            &UnregisterRouteRequest {
                route_id: reg_a2.route_id,
            },
        )
        .await
        .unwrap();
    assert!(unreg_a.removed);
    assert!(registry.is_empty());

    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
}

#[tokio::test]
async fn server_bridge_enforces_route_caps_and_cleans_up_on_fiber_disposal() {
    // 1. Unit test: global cap (1024 default) rejects 1025th route across multiple plugins.
    let global_reg = ServerRouteRegistry::new();
    let global_svc = server_rpc_service(global_reg.clone());
    let generous_limits = WasmResourceLimits {
        max_routes_per_plugin: 2048,
        ..WasmResourceLimits::default()
    };
    let caller_big =
        WasmRpcCallerContext::for_plugin(100, Arc::new(HashSet::new()), &generous_limits);
    for i in 0..1024 {
        let req = encode_postcard(&RegisterRouteRequest {
            method: "GET".to_owned(),
            path: format!("/r/{i}"),
            event_name: format!("ev:{i}"),
        })
        .unwrap();
        global_svc
            .call_with_context(&caller_big, "register_route", req)
            .await
            .unwrap();
    }
    let overflow_req = encode_postcard(&RegisterRouteRequest {
        method: "GET".to_owned(),
        path: "/r/1024".to_owned(),
        event_name: "ev:1024".to_owned(),
    })
    .unwrap();
    let overflow_err = global_svc
        .call_with_context(&caller_big, "register_route", overflow_req)
        .await
        .unwrap_err();
    assert!(
        overflow_err.contains("route limit exceeded"),
        "expected global route cap error, got: {overflow_err}"
    );
    assert_eq!(global_reg.len(), 1024);

    // 2. Real WASM plugin test: per-plugin cap + automatic cleanup on fiber disposal.
    let ctx = Context::new();
    let registry = ServerRouteRegistry::with_limits(3, 5);
    ctx.provide_named(
        SERVICE_SERVER,
        Arc::new(server_rpc_service(registry.clone())),
    )
    .unwrap();

    let wasm = common::build_service_dispatch_plugin_wasm(SERVICE_SERVER);
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_routes_per_plugin: 3,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_bytes("route-cap-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from([SERVICE_SERVER]),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().unwrap();

    for i in 0..3 {
        handle
            .call_event_typed::<_, RegisterRouteResponse>(
                "register_route",
                &RegisterRouteRequest {
                    method: "GET".to_owned(),
                    path: format!("/p/{i}"),
                    event_name: format!("p:{i}"),
                },
            )
            .await
            .unwrap();
    }
    assert_eq!(registry.owner_route_count(fiber.id()), 3);

    // 4th distinct route is rejected by per-plugin cap.
    let cap_err = handle
        .call_event_typed::<_, RegisterRouteResponse>(
            "register_route",
            &RegisterRouteRequest {
                method: "GET".to_owned(),
                path: "/p/3".to_owned(),
                event_name: "p:3".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        cap_err.to_string().contains("route limit exceeded"),
        "expected per-plugin route cap error, got: {cap_err}"
    );

    // Same-owner update while at quota still succeeds.
    handle
        .call_event_typed::<_, RegisterRouteResponse>(
            "register_route",
            &RegisterRouteRequest {
                method: "GET".to_owned(),
                path: "/p/0".to_owned(),
                event_name: "p:0:updated".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(registry.len(), 3);

    // Disposing the plugin fiber removes all owned routes and frees quota.
    let old_fiber_id = fiber.id();
    fiber.dispose().await.unwrap();
    assert_eq!(registry.len(), 0);
    assert_eq!(registry.owner_route_count(old_fiber_id), 0);
    assert!(registry.lookup("GET", "/p/0").is_none());

    // A newly mounted plugin can now claim /p/0 freely.
    let observer2 = WasmPluginObserver::new();
    let comp2 = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_SERVER]),
        Some(observer2.clone()),
    );
    let fiber2 = ctx
        .components()
        .use_component_with(
            comp2,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber2.settle().await, FiberSnapshot::Active);
    observer2
        .latest_handle()
        .unwrap()
        .call_event_typed::<_, RegisterRouteResponse>(
            "register_route",
            &RegisterRouteRequest {
                method: "GET".to_owned(),
                path: "/p/0".to_owned(),
                event_name: "p2:0".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(registry.len(), 1);
    fiber2.dispose().await.unwrap();
    assert_eq!(registry.len(), 0);
}

#[tokio::test]
async fn timer_bridge_enforces_event_allowlist_for_empty_and_restricted_plugins() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let timer_svc = Arc::new(timer_rpc_service(scope.clone(), ctx.clone()));
    ctx.provide_named(SERVICE_TIMER, timer_svc).unwrap();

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

    let wasm = common::build_service_dispatch_plugin_wasm(SERVICE_TIMER);

    // 1. Plugin with empty allowed_events cannot schedule any timer event.
    let empty_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_empty = empty_loader.compile_bytes("timer-empty", &wasm).unwrap();
    let obs_empty = WasmPluginObserver::new();
    let comp_empty = empty_loader.into_component_with_observer(
        compiled_empty,
        Inject::from([SERVICE_TIMER]),
        Some(obs_empty.clone()),
    );
    let fiber_empty = ctx
        .components()
        .use_component_with(
            comp_empty,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_empty.settle().await, FiberSnapshot::Active);
    let err = obs_empty
        .latest_handle()
        .unwrap()
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 5,
                event_name: "secret:admin".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("capability denied"),
        "expected event capability denial for empty allowlist, got: {err}"
    );
    fiber_empty.dispose().await.unwrap();

    // 2. Plugin with restricted allowlist can schedule allowed events only.
    let restricted_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:allowed"]);
    let compiled_res = restricted_loader
        .compile_bytes("timer-restricted", &wasm)
        .unwrap();
    let obs_res = WasmPluginObserver::new();
    let comp_res = restricted_loader.into_component_with_observer(
        compiled_res,
        Inject::from([SERVICE_TIMER]),
        Some(obs_res.clone()),
    );
    let fiber_res = ctx
        .components()
        .use_component_with(
            comp_res,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_res.settle().await, FiberSnapshot::Active);
    let handle_res = obs_res.latest_handle().unwrap();

    let denied_err = handle_res
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 5,
                event_name: "timer:forbidden".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        denied_err.to_string().contains("capability denied"),
        "expected event capability denial for disallowed event, got: {denied_err}"
    );

    handle_res
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 10,
                event_name: "timer:allowed".to_owned(),
                payload: b"ok".to_vec(),
                repeat: false,
            },
        )
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let events = fired.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_name, "timer:allowed");
        assert_eq!(events[0].hops, 1);
    }

    fiber_res.dispose().await.unwrap();
    scope.dispose();
}

#[tokio::test]
async fn timer_bridge_propagates_event_hops_and_terminates_recursive_timer_loop() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let timer_svc = Arc::new(timer_rpc_service(scope.clone(), ctx.clone()));
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

    // 1. Unit check: hop limit enforced directly on timer_svc::call_with_context.
    let limits = WasmResourceLimits {
        max_event_hops: 3,
        ..WasmResourceLimits::default()
    };
    let allowed = Arc::new(HashSet::from(["timer:loop".to_owned()]));
    let at_limit_caller = WasmRpcCallerContext::for_plugin(77, Arc::clone(&allowed), &limits)
        .with_active_event_hops(3);
    let req_bytes = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: Vec::new(),
        repeat: false,
    })
    .unwrap();
    let hop_err = timer_svc
        .call_with_context(&at_limit_caller, "schedule", req_bytes)
        .await
        .unwrap_err();
    assert!(
        hop_err.contains("event hop limit exceeded"),
        "expected hop limit error, got: {hop_err}"
    );

    // 2. Real WASM Component Model plugin running recursive timer -> event -> timer loop.
    let observed_hops = Arc::new(Mutex::new(Vec::<u8>::new()));
    let observed_hops_clone = Arc::clone(&observed_hops);
    let _sub = ctx
        .events()
        .on::<WasmEvent, _>(
            move |env| {
                if env.event_name == "timer:loop" {
                    observed_hops_clone.lock().unwrap().push(env.hops);
                }
                Ok::<(), CoreError>(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let delivery_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let delivery_errors_clone = Arc::clone(&delivery_errors);
    let observer = WasmPluginObserver::new().with_on_error(move |err| {
        delivery_errors_clone.lock().unwrap().push(err.to_string());
    });

    let wasm = common::build_timer_hop_loop_plugin_wasm("timer:loop");
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:loop"]);
    let compiled = loader.compile_bytes("timer-hop-loop", &wasm).unwrap();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_TIMER]),
        Some(observer.clone()),
    );

    // Build nested payloads so each hop schedules the next timer with a valid ScheduleTimerRequest.
    let hop4_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: Vec::new(),
        repeat: false,
    })
    .unwrap();
    let hop3_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: hop4_req,
        repeat: false,
    })
    .unwrap();
    let hop2_req = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: hop3_req,
        repeat: false,
    })
    .unwrap();
    let hop1_req = ScheduleTimerRequest {
        delay_ms: 5,
        event_name: "timer:loop".to_owned(),
        payload: hop2_req,
        repeat: false,
    };

    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::from_value(&hop1_req).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Wait for the 3 hops to fire and the 4th attempt to be rejected.
    tokio::time::sleep(Duration::from_millis(120)).await;

    assert_eq!(
        *observed_hops.lock().unwrap(),
        vec![1, 2, 3],
        "emitted timer events must carry strictly incrementing hops (never 0)"
    );
    {
        let errs = delivery_errors.lock().unwrap();
        assert!(
            errs.iter().any(|e| e.contains("event hop limit exceeded")),
            "expected recursive timer loop to terminate with hop limit error, got: {errs:?}"
        );
    }

    fiber.dispose().await.unwrap();
    scope.dispose();
}

#[tokio::test]
async fn timer_bridge_enforces_quotas_min_interval_ownership_and_fiber_teardown() {
    let ctx = Context::new();
    let scope = CancellationScope::new();
    let timer_svc = Arc::new(timer_rpc_service_with_global_limit(
        scope.clone(),
        ctx.clone(),
        100,
    ));
    ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc))
        .unwrap();

    // 1. Unit test: scheduling 300 timers hits the default per-plugin cap (64).
    let default_limits = WasmResourceLimits::default();
    let allowed = Arc::new(HashSet::from(["timer:tick".to_owned()]));
    let caller_quota = WasmRpcCallerContext::for_plugin(501, Arc::clone(&allowed), &default_limits);
    let mut scheduled_ids = Vec::new();
    let mut hit_cap = false;
    for _ in 0..300 {
        let req = encode_postcard(&ScheduleTimerRequest {
            delay_ms: 60_000,
            event_name: "timer:tick".to_owned(),
            payload: Vec::new(),
            repeat: false,
        })
        .unwrap();
        match timer_svc
            .call_with_context(&caller_quota, "schedule", req)
            .await
        {
            Ok(bytes) => {
                let resp: ScheduleTimerResponse = decode_postcard(&bytes).unwrap();
                scheduled_ids.push(resp.timer_id);
            }
            Err(err) => {
                assert!(
                    err.contains("timer limit exceeded"),
                    "expected timer limit error, got: {err}"
                );
                hit_cap = true;
                break;
            }
        }
    }
    assert!(
        hit_cap,
        "expected scheduling 300 timers to hit active timer cap"
    );
    assert_eq!(scheduled_ids.len(), default_limits.max_active_timers);

    // 2. Unit test: 0ms repeating interval is rejected.
    let zero_interval = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 0,
        event_name: "timer:tick".to_owned(),
        payload: Vec::new(),
        repeat: true,
    })
    .unwrap();
    let interval_err = timer_svc
        .call_with_context(&caller_quota, "schedule", zero_interval)
        .await
        .unwrap_err();
    assert!(
        interval_err.contains("below minimum allowed"),
        "expected 0ms interval rejection, got: {interval_err}"
    );

    // Cancel all 64 unit-test timers to free global quota.
    for timer_id in scheduled_ids {
        let cancel_bytes = timer_svc
            .call_with_context(
                &caller_quota,
                "cancel",
                encode_postcard(&CancelTimerRequest { timer_id }).unwrap(),
            )
            .await
            .unwrap();
        let resp: CancelTimerResponse = decode_postcard(&cancel_bytes).unwrap();
        assert!(resp.cancelled);
    }

    // 3. Real WASM Component Model plugins: cross-plugin cancel rejection + one-shot quota
    //    decrement + automatic cancellation on fiber disposal.
    let fired = Arc::new(Mutex::new(Vec::<String>::new()));
    let fired_clone = Arc::clone(&fired);
    let _sub = ctx
        .events()
        .on::<WasmEvent, _>(
            move |env| {
                fired_clone.lock().unwrap().push(env.event_name.clone());
                Ok::<(), CoreError>(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let wasm = common::build_service_dispatch_plugin_wasm(SERVICE_TIMER);
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_active_timers: 2,
        min_timer_interval_ms: 15,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["timer:a", "timer:leaked"]);

    let compiled_a = loader.compile_bytes("timer-plugin-a", &wasm).unwrap();
    let compiled_b = loader.compile_bytes("timer-plugin-b", &wasm).unwrap();
    let obs_a = WasmPluginObserver::new();
    let obs_b = WasmPluginObserver::new();
    let fiber_a = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                compiled_a,
                Inject::from([SERVICE_TIMER]),
                Some(obs_a.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let fiber_b = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                compiled_b,
                Inject::from([SERVICE_TIMER]),
                Some(obs_b.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    let handle_a = obs_a.latest_handle().unwrap();
    let handle_b = obs_b.latest_handle().unwrap();

    // plugin-a schedules a short one-shot timer (quota 1/2) and a longer timer (quota 2/2).
    let t1: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 15,
                event_name: "timer:a".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap();
    let t2: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 60,
                event_name: "timer:leaked".to_owned(),
                payload: Vec::new(),
                repeat: true,
            },
        )
        .await
        .unwrap();

    // 3rd timer while 2 are active is rejected.
    let cap_err = handle_a
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 50,
                event_name: "timer:a".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        cap_err.to_string().contains("timer limit exceeded"),
        "expected per-plugin timer cap, got: {cap_err}"
    );

    // Repeating interval below min_timer_interval_ms (15ms) is rejected from WASM plugin.
    let min_err = handle_b
        .call_event_typed::<_, ScheduleTimerResponse>(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 0,
                event_name: "timer:a".to_owned(),
                payload: Vec::new(),
                repeat: true,
            },
        )
        .await
        .unwrap_err();
    assert!(
        min_err.to_string().contains("below minimum allowed"),
        "expected min interval error, got: {min_err}"
    );

    // Cross-plugin cancel: plugin-b cannot cancel plugin-a's timer.
    let cancel_err = handle_b
        .call_event_typed::<_, CancelTimerResponse>(
            "cancel",
            &CancelTimerRequest {
                timer_id: t1.timer_id,
            },
        )
        .await
        .unwrap_err();
    assert!(
        cancel_err.to_string().contains("permission denied"),
        "expected cross-plugin timer cancel rejection, got: {cancel_err}"
    );

    // Wait for t1 (15ms one-shot) to fire and decrement plugin-a's quota.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(*fired.lock().unwrap(), vec!["timer:a".to_owned()]);

    // Now plugin-a can schedule another timer because t1 freed its slot.
    let t3: ScheduleTimerResponse = handle_a
        .call_event_typed(
            "schedule",
            &ScheduleTimerRequest {
                delay_ms: 50,
                event_name: "timer:leaked".to_owned(),
                payload: Vec::new(),
                repeat: false,
            },
        )
        .await
        .unwrap();
    assert!(t3.timer_id > t2.timer_id);

    // Dispose plugin-a's fiber BEFORE t2 (60ms interval) and t3 (50ms timeout) fire.
    fiber_a.dispose().await.unwrap();

    // Wait past both deadlines: neither t2 nor t3 may fire after plugin-a's disposal.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        *fired.lock().unwrap(),
        vec!["timer:a".to_owned()],
        "disposed plugin's timers must be cancelled and never fire"
    );

    fiber_b.dispose().await.unwrap();
    scope.dispose();
}

#[cfg(feature = "package-manager-bridge")]
#[tokio::test]
async fn package_manager_bridge_uses_cached_package_index_for_get_list_and_resolve() {
    use cordis_package_manager::{PackageManager, PackageManagerConfig};
    use cordis_wasm_host::{
        GetPackageRequest, GetPackageResponse, ListPackagesResponse, ResolvePackageRequest,
        ResolvePackageResponse, package_manager_rpc_service,
    };

    let tmp =
        std::env::temp_dir().join(format!("cordis-wasm-pm-index-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let pkg_dir = tmp.join("node_modules").join("demo-lib");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        tmp.join("package.json"),
        r#"{"name":"root-app","version":"1.0.0","dependencies":{"demo-lib":"^1.2.3"}}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{"name":"demo-lib","version":"1.2.3"}"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("node_modules/.package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/demo-lib":{"version":"1.2.3"}}}"#,
    )
    .unwrap();

    let pm = Arc::new(
        PackageManager::new(&tmp, PackageManagerConfig::default())
            .await
            .unwrap(),
    );
    let svc = package_manager_rpc_service(pm);

    // 1. `list` returns packages from cached `PackageIndex`
    let list_bytes = svc
        .call("list", encode_postcard(&()).unwrap())
        .await
        .unwrap();
    let list: ListPackagesResponse = decode_postcard(&list_bytes).unwrap();
    assert!(
        list.packages
            .iter()
            .any(|p| p.name == "demo-lib" && p.version.as_deref() == Some("1.2.3")),
        "expected demo-lib in list, got: {:?}",
        list.packages
    );

    // 2. `get` performs O(1) lookup by name
    let get_bytes = svc
        .call(
            "get",
            encode_postcard(&GetPackageRequest {
                name: "demo-lib".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let got: GetPackageResponse = decode_postcard(&get_bytes).unwrap();
    let pkg = got.package.expect("demo-lib must be found");
    assert_eq!(pkg.name, "demo-lib");
    assert_eq!(pkg.version.as_deref(), Some("1.2.3"));

    // 3. `resolve` resolves via `PackageIndex` and rejects parent traversal
    let res_bytes = svc
        .call(
            "resolve",
            encode_postcard(&ResolvePackageRequest {
                specifier: "demo-lib".to_owned(),
                from_dir: None,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let resolved: ResolvePackageResponse = decode_postcard(&res_bytes).unwrap();
    assert!(resolved.resolved_path.is_some());

    let traversal_err = svc
        .call(
            "resolve",
            encode_postcard(&ResolvePackageRequest {
                specifier: "../escape".to_owned(),
                from_dir: None,
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        traversal_err.contains("parent traversal"),
        "expected traversal rejection, got: {traversal_err}"
    );

    // 4. Reject absolute paths inside pm.root(), absolute paths outside pm.root(),
    //    backslash-prefixed paths, NUL-containing specifiers, and CurDir components.
    let canary_path = tmp.join("canary-outside-node-modules.txt");
    std::fs::write(&canary_path, "canary").unwrap();
    let canary_abs = canary_path
        .canonicalize()
        .expect("canonicalize canary file");
    let bypass_inside = svc
        .call(
            "resolve",
            encode_postcard(&ResolvePackageRequest {
                specifier: canary_abs.to_string_lossy().into_owned(),
                from_dir: None,
            })
            .unwrap(),
        )
        .await;
    assert!(
        bypass_inside.is_err(),
        "absolute specifier inside pm.root() must be rejected, got: {bypass_inside:?}"
    );

    let outside_abs = std::env::temp_dir()
        .canonicalize()
        .unwrap_or_else(|_| std::env::temp_dir())
        .to_string_lossy()
        .into_owned();
    let bypass_outside = svc
        .call(
            "resolve",
            encode_postcard(&ResolvePackageRequest {
                specifier: outside_abs,
                from_dir: None,
            })
            .unwrap(),
        )
        .await;
    assert!(
        bypass_outside.is_err(),
        "absolute specifier outside pm.root() must be rejected, got: {bypass_outside:?}"
    );

    for bad_spec in [
        "\\canary-outside-node-modules.txt",
        "demo-lib\0evil",
        "./demo-lib",
    ] {
        let res = svc
            .call(
                "resolve",
                encode_postcard(&ResolvePackageRequest {
                    specifier: bad_spec.to_owned(),
                    from_dir: None,
                })
                .unwrap(),
            )
            .await;
        assert!(
            res.is_err(),
            "specifier {bad_spec:?} must be rejected, got: {res:?}"
        );
    }

    for bad_from_dir in ["/tmp", "\\sub", "a/../b", "./sub", "sub\0dir"] {
        let res = svc
            .call(
                "resolve",
                encode_postcard(&ResolvePackageRequest {
                    specifier: "unindexed-pkg".to_owned(),
                    from_dir: Some(bad_from_dir.to_owned()),
                })
                .unwrap(),
            )
            .await;
        assert!(
            res.is_err(),
            "from_dir {bad_from_dir:?} must be rejected, got: {res:?}"
        );
    }

    // 5. Valid scoped packages (`@scope/pkg`) inside node_modules still resolve.
    let scoped_dir = tmp.join("node_modules").join("@scope").join("pkg");
    std::fs::create_dir_all(&scoped_dir).unwrap();
    let scoped_res_bytes = svc
        .call(
            "resolve",
            encode_postcard(&ResolvePackageRequest {
                specifier: "@scope/pkg".to_owned(),
                from_dir: None,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let scoped_resolved: ResolvePackageResponse = decode_postcard(&scoped_res_bytes).unwrap();
    assert_eq!(
        scoped_resolved.resolved_path.as_deref(),
        Some(
            scoped_dir
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .as_ref()
        )
    );

    // 6. Workspace symlinks inside node_modules resolving within pm.root() still resolve.
    #[cfg(unix)]
    {
        let ws_pkg_dir = tmp.join("packages").join("workspace-pkg");
        std::fs::create_dir_all(&ws_pkg_dir).unwrap();
        let link_path = tmp.join("node_modules").join("workspace-pkg");
        std::os::unix::fs::symlink(&ws_pkg_dir, &link_path).unwrap();
        let ws_res_bytes = svc
            .call(
                "resolve",
                encode_postcard(&ResolvePackageRequest {
                    specifier: "workspace-pkg".to_owned(),
                    from_dir: None,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        let ws_resolved: ResolvePackageResponse = decode_postcard(&ws_res_bytes).unwrap();
        assert_eq!(
            ws_resolved.resolved_path.as_deref(),
            Some(
                ws_pkg_dir
                    .canonicalize()
                    .unwrap()
                    .to_string_lossy()
                    .as_ref()
            )
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
