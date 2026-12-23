use super::common;
use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventOptions, FiberOptions, FiberSnapshot,
    FiberState, Inject,
};
use cordis_fs::{DirEntry as HostDirEntry, EntryType as HostEntryType, Stats as HostStats};
use cordis_logger::LoggerService;
use cordis_package_wasm::{
    CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse, EnvListResponse,
    HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse, LogRpcLevel,
    LogRpcRequest, RegisterRouteRequest, SERVICE_ENV, SERVICE_HTTP, SERVICE_LOGGER, SERVICE_SERVER,
    SERVICE_TIMER, ScheduleTimerRequest, ScheduleTimerResponse, ServerRouteRegistry, WasmEvent,
    WasmEventEnvelope, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy,
    decode_postcard, encode_postcard, env_rpc_service_from_map, http_rpc_service,
    logger_rpc_service, logger_rpc_service_with_sink, server_rpc_service, timer_rpc_service,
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

    let init_payload = encode_postcard(&HttpRpcRequest {
        method: "POST".to_owned(),
        url: "https://api.cordis.local/items".to_owned(),
        headers: vec![("x-trace".to_owned(), "abc".to_owned())],
        body: b"hello".to_vec(),
        timeout_ms: Some(1500),
    })
    .unwrap();
    let wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_HTTP,
        "request",
        &init_payload,
        None,
    );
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

    let cfg = WasmPluginConfig::empty();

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

#[tokio::test(start_paused = true)]
async fn timer_bridge_fires_cancels_and_cleans_up_on_scope_disposal() {
    let ctx = Context::new();
    let timer_svc_slot = Arc::new(Mutex::new(None));
    let timer_svc_slot_clone = Arc::clone(&timer_svc_slot);
    let bridge_comp = Component::new(move |bridge_ctx| {
        let svc = Arc::new(timer_rpc_service(bridge_ctx.clone()));
        *timer_svc_slot_clone.lock().unwrap() = Some(Arc::clone(&svc));
        bridge_ctx.provide_named(SERVICE_TIMER, svc)?;
        Ok(EffectOutput::None)
    });
    let bridge_fiber = ctx.use_component(bridge_comp).unwrap();
    assert_eq!(bridge_fiber.settle().await, FiberSnapshot::Active);
    let timer_svc = timer_svc_slot.lock().unwrap().clone().unwrap();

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
    let init_payload = encode_postcard(&ScheduleTimerRequest {
        delay_ms: 15,
        event_name: "timer:ping".to_owned(),
        payload: encode_postcard(&42u32).unwrap(),
        repeat: false,
    })
    .unwrap();
    let wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_TIMER,
        "schedule",
        &init_payload,
        None,
    );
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

    let cfg = WasmPluginConfig::empty();

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().unwrap();
    let scheduled: ScheduleTimerResponse = handle.decode_init_output().unwrap();
    assert!(scheduled.timer_id >= 1);

    tokio::time::advance(Duration::from_millis(60)).await;
    tokio::task::yield_now().await;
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
    bridge_fiber.dispose().await.unwrap();

    tokio::time::advance(Duration::from_millis(120)).await;
    tokio::task::yield_now().await;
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

    let init_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Info,
        target: "demo-plugin".to_owned(),
        message: "hello from wasm".to_owned(),
        fields: vec![("env".to_owned(), "test".to_owned())],
    })
    .unwrap();
    let wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_LOGGER,
        "log",
        &init_payload,
        None,
    );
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

    let cfg = WasmPluginConfig::empty();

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

    let ok_payload = encode_postcard(&EnvGetRequest {
        key: "APP_MODE".to_owned(),
    })
    .unwrap();
    let wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_ENV,
        "get",
        &ok_payload,
        None,
    );
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_env(["APP_MODE", "OPTIONAL_FLAG"]);
    let compiled = loader.compile_bytes("env-caller", &wasm).unwrap();

    // Allowed key succeeds.
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_ENV]),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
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
    let secret_payload = encode_postcard(&EnvGetRequest {
        key: "DB_PASSWORD".to_owned(),
    })
    .unwrap();
    let secret_wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_ENV,
        "get",
        &secret_payload,
        None,
    );
    let secret_compiled = loader
        .compile_bytes("env-caller-secret", &secret_wasm)
        .unwrap();
    let denied_component = loader.into_component(secret_compiled, Inject::from([SERVICE_ENV]));
    let secret_cfg = WasmPluginConfig::empty();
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
async fn inject_capability_denies_all_five_bridges_when_not_declared() {
    let ctx = Context::new();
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
    ctx.provide_named(SERVICE_TIMER, Arc::new(timer_rpc_service(ctx.clone())))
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
    let guest_http = cordis_package_sdk::http::HttpRequest {
        method: "PUT".to_owned(),
        url: "https://cordis.test/v1".to_owned(),
        headers: vec![("accept".to_owned(), "application/x-postcard".to_owned())],
        body: vec![1, 2, 3],
        timeout_ms: Some(500),
    };
    let bytes = cordis_package_sdk::encode(&guest_http).unwrap();
    let host_http: HttpRpcRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_http.method, "PUT");
    assert_eq!(host_http.url, "https://cordis.test/v1");
    assert_eq!(host_http.timeout_ms, Some(500));

    // 2. timer
    let guest_timer = cordis_package_sdk::timer::ScheduleTimerRequest {
        delay_ms: 250,
        event_name: "heartbeat".to_owned(),
        payload: vec![9, 8],
        repeat: true,
    };
    let bytes = cordis_package_sdk::encode(&guest_timer).unwrap();
    let host_timer: ScheduleTimerRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_timer.delay_ms, 250);
    assert!(host_timer.repeat);

    // 3. logger
    let guest_log = cordis_package_sdk::logger::LogEntry {
        level: cordis_package_sdk::logger::LogLevel::Error,
        target: "plugin".to_owned(),
        message: "boom".to_owned(),
        fields: vec![("k".to_owned(), "v".to_owned())],
    };
    let bytes = cordis_package_sdk::encode(&guest_log).unwrap();
    let host_log: LogRpcRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_log.level, LogRpcLevel::Error);
    assert_eq!(host_log.message, "boom");

    // 4. env
    let guest_env = cordis_package_sdk::env::EnvGetRequest {
        key: "PUBLIC_URL".to_owned(),
    };
    let bytes = cordis_package_sdk::encode(&guest_env).unwrap();
    let host_env: EnvGetRequest = decode_postcard(&bytes).unwrap();
    assert_eq!(host_env.key, "PUBLIC_URL");

    // 5. server (route registration + HTTP envelope parity)
    let guest_reg = cordis_package_sdk::server::RegisterRouteRequest {
        method: "POST".to_owned(),
        path: "/webhook".to_owned(),
        event_name: "hook:rx".to_owned(),
    };
    let bytes = cordis_package_sdk::encode(&guest_reg).unwrap();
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
    let guest_req: cordis_package_sdk::server::HttpRequestEnvelope =
        cordis_package_sdk::decode(&req_bytes).unwrap();
    assert_eq!(guest_req.url, "/webhook/42?a=1");
    assert_eq!(guest_req.query, vec![("a".to_owned(), "1".to_owned())]);
    assert_eq!(guest_req.params.get("id").map(String::as_str), Some("42"));
    assert_eq!(guest_req.body, vec![7, 7]);

    let guest_resp = cordis_package_sdk::server::HttpResponseEnvelope {
        status: 201,
        status_text: "Created".to_owned(),
        headers: vec![("x-guest".to_owned(), "yes".to_owned())],
        body: b"ok".to_vec(),
    };
    let resp_bytes = cordis_package_sdk::encode(&guest_resp).unwrap();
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
    let guest_stats: cordis_package_sdk::fs::Stats =
        cordis_package_sdk::decode(&stats_bytes).unwrap();
    assert_eq!(
        guest_stats.entry_type,
        cordis_package_sdk::fs::EntryType::File
    );
    assert_eq!(guest_stats.size, 1024);
    assert_eq!(guest_stats.version.as_deref(), Some("v1"));

    let host_entries = vec![HostDirEntry {
        name: "hello.txt".to_owned(),
        entry_type: HostEntryType::File,
    }];
    let dir_bytes = encode_postcard(&host_entries).unwrap();
    let guest_entries: Vec<cordis_package_sdk::fs::DirEntry> =
        cordis_package_sdk::decode(&dir_bytes).unwrap();
    assert_eq!(guest_entries.len(), 1);
    assert_eq!(guest_entries[0].name, "hello.txt");
}

#[tokio::test]
async fn logger_bridge_stamps_host_plugin_identity_and_preserves_direct_host_calls() {
    use cordis_logger::LogValue;
    use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext};

    let logger_service = Arc::new(LoggerService::new());
    let logger_svc = Arc::new(logger_rpc_service(Arc::clone(&logger_service)));

    // 1. Plugin caller attempting to forge both `target` and `"plugin"` field.
    let plugin_caller = WasmRpcCallerContext::for_plugin(
        7,
        Arc::new(std::collections::HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("real-plugin");

    let forged_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Warn,
        target: "forged-target".to_owned(),
        message: "spoof attempt".to_owned(),
        fields: vec![
            ("plugin".to_owned(), "forged-plugin".to_owned()),
            ("request_id".to_owned(), "req-42".to_owned()),
        ],
    })
    .unwrap();
    logger_svc
        .call_with_context(&plugin_caller, "log", forged_payload)
        .await
        .unwrap();

    // 2. Plugin caller with empty target omits `"guest_target"` but still stamps `"plugin"`.
    let empty_target_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Info,
        target: String::new(),
        message: "no guest target".to_owned(),
        fields: vec![],
    })
    .unwrap();
    logger_svc
        .call_with_context(&plugin_caller, "log", empty_target_payload)
        .await
        .unwrap();

    // 3. Direct host caller preserves target and fields verbatim.
    let host_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Error,
        target: "host-audit".to_owned(),
        message: "host log".to_owned(),
        fields: vec![("plugin".to_owned(), "custom".to_owned())],
    })
    .unwrap();
    logger_svc
        .call_with_context(&WasmRpcCallerContext::host(), "log", host_payload)
        .await
        .unwrap();

    let records = logger_service.buffer_snapshot();
    assert_eq!(records.len(), 3);

    assert_eq!(records[0].name.as_ref(), "real-plugin");
    assert_eq!(
        records[0].bindings.get("plugin"),
        Some(&LogValue::String("real-plugin".to_owned()))
    );
    assert_eq!(
        records[0].bindings.get("guest_target"),
        Some(&LogValue::String("forged-target".to_owned()))
    );
    assert_eq!(
        records[0].bindings.get("request_id"),
        Some(&LogValue::String("req-42".to_owned()))
    );

    assert_eq!(records[1].name.as_ref(), "real-plugin");
    assert_eq!(
        records[1].bindings.get("plugin"),
        Some(&LogValue::String("real-plugin".to_owned()))
    );
    assert!(!records[1].bindings.contains_key("guest_target"));

    assert_eq!(records[2].name.as_ref(), "host-audit");
    assert_eq!(
        records[2].bindings.get("plugin"),
        Some(&LogValue::String("custom".to_owned()))
    );
    assert!(!records[2].bindings.contains_key("guest_target"));
}

#[tokio::test]
async fn logger_sink_bridge_stamps_host_plugin_identity_and_preserves_direct_host_calls() {
    use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext};

    let captured = Arc::new(Mutex::new(Vec::<LogRpcRequest>::new()));
    let captured_clone = Arc::clone(&captured);
    let sink_svc = Arc::new(logger_rpc_service_with_sink(move |entry| {
        captured_clone.lock().unwrap().push(entry);
    }));

    // 1. Plugin caller attempting to forge `target`, `"plugin"`, and `"guest_target"` fields.
    let plugin_caller = WasmRpcCallerContext::for_plugin(
        11,
        Arc::new(std::collections::HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("real-sink-plugin");

    let forged_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Warn,
        target: "forged-target".to_owned(),
        message: "spoof attempt".to_owned(),
        fields: vec![
            ("plugin".to_owned(), "forged-plugin".to_owned()),
            ("guest_target".to_owned(), "forged-guest-target".to_owned()),
            ("request_id".to_owned(), "req-42".to_owned()),
        ],
    })
    .unwrap();
    sink_svc
        .call_with_context(&plugin_caller, "log", forged_payload)
        .await
        .unwrap();

    // 2. Plugin caller with empty target omits `"guest_target"` while preserving fields and stamping `"plugin"`.
    let empty_target_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Info,
        target: String::new(),
        message: "no guest target".to_owned(),
        fields: vec![("env".to_owned(), "prod".to_owned())],
    })
    .unwrap();
    sink_svc
        .call_with_context(&plugin_caller, "log", empty_target_payload)
        .await
        .unwrap();

    // 3. Direct host caller preserves explicit `target` and `fields` unchanged.
    let host_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Error,
        target: "host-audit".to_owned(),
        message: "host log".to_owned(),
        fields: vec![
            ("plugin".to_owned(), "custom".to_owned()),
            ("trace".to_owned(), "t-1".to_owned()),
        ],
    })
    .unwrap();
    sink_svc
        .call_with_context(&WasmRpcCallerContext::host(), "log", host_payload)
        .await
        .unwrap();

    // 4. End-to-end sandboxed WASM plugin calling SERVICE_LOGGER backed by logger_rpc_service_with_sink.
    let ctx = Context::new();
    ctx.provide_named(SERVICE_LOGGER, Arc::clone(&sink_svc))
        .unwrap();
    let sink_payload = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Debug,
        target: "spoofed-wasm-target".to_owned(),
        message: "from wasm guest".to_owned(),
        fields: vec![
            ("plugin".to_owned(), "spoofed-plugin".to_owned()),
            ("tenant".to_owned(), "acme".to_owned()),
        ],
    })
    .unwrap();
    let wasm = common::build_service_calling_plugin_wasm_with_payload(
        SERVICE_LOGGER,
        "log",
        &sink_payload,
        None,
    );
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_bytes("wasm-sink-plugin", &wasm).unwrap();
    let component = loader.into_component(compiled, Inject::from([SERVICE_LOGGER]));
    let cfg = WasmPluginConfig::empty();
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    fiber.dispose().await.unwrap();

    let entries = captured.lock().unwrap();
    assert_eq!(entries.len(), 4);

    assert_eq!(entries[0].target, "real-sink-plugin");
    assert_eq!(entries[0].message, "spoof attempt");
    assert_eq!(
        entries[0]
            .fields
            .iter()
            .filter(|(k, _)| k == "plugin")
            .collect::<Vec<_>>(),
        vec![&("plugin".to_owned(), "real-sink-plugin".to_owned())]
    );
    assert_eq!(
        entries[0]
            .fields
            .iter()
            .filter(|(k, _)| k == "guest_target")
            .collect::<Vec<_>>(),
        vec![&("guest_target".to_owned(), "forged-target".to_owned())]
    );
    assert!(
        entries[0]
            .fields
            .contains(&("request_id".to_owned(), "req-42".to_owned()))
    );

    assert_eq!(entries[1].target, "real-sink-plugin");
    assert!(
        entries[1]
            .fields
            .contains(&("plugin".to_owned(), "real-sink-plugin".to_owned()))
    );
    assert!(
        entries[1]
            .fields
            .contains(&("env".to_owned(), "prod".to_owned()))
    );
    assert!(!entries[1].fields.iter().any(|(k, _)| k == "guest_target"));

    assert_eq!(entries[2].target, "host-audit");
    assert_eq!(
        entries[2].fields,
        vec![
            ("plugin".to_owned(), "custom".to_owned()),
            ("trace".to_owned(), "t-1".to_owned()),
        ]
    );

    assert_eq!(entries[3].target, "wasm-sink-plugin");
    assert_eq!(entries[3].level, LogRpcLevel::Debug);
    assert_eq!(
        entries[3]
            .fields
            .iter()
            .filter(|(k, _)| k == "plugin")
            .collect::<Vec<_>>(),
        vec![&("plugin".to_owned(), "wasm-sink-plugin".to_owned())]
    );
    assert_eq!(
        entries[3]
            .fields
            .iter()
            .filter(|(k, _)| k == "guest_target")
            .collect::<Vec<_>>(),
        vec![&("guest_target".to_owned(), "spoofed-wasm-target".to_owned())]
    );
    assert!(
        entries[3]
            .fields
            .contains(&("tenant".to_owned(), "acme".to_owned()))
    );
}

#[tokio::test]
async fn wasm_plugin_observer_records_invocation_fuel_and_latency_on_normal_and_trapped_calls() {
    use cordis_package_wasm::WasmResourceLimits;

    let ctx = Context::new();
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        initial_fuel: Some(50_000),
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Normal invocation records count, positive fuel consumed, and latency.
    let echo_wasm = common::build_static_plugin_wasm(b"", b"ok");
    let compiled_echo = loader.compile_bytes("metrics-echo", &echo_wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let comp =
        loader.into_component_with_observer(compiled_echo, Inject::empty(), Some(observer.clone()));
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

    assert_eq!(observer.invocation_count(), 0);
    assert_eq!(observer.total_fuel_consumed(), 0);
    assert_eq!(observer.last_fuel_consumed(), 0);

    let _ = handle.call_event("ping", b"one".to_vec()).await.unwrap();
    assert_eq!(observer.invocation_count(), 1);
    let first_fuel = observer.last_fuel_consumed();
    assert!(first_fuel > 0, "expected positive fuel consumption");
    assert_eq!(observer.total_fuel_consumed(), first_fuel);

    let _ = handle.call_event("ping", b"two".to_vec()).await.unwrap();
    assert_eq!(observer.invocation_count(), 2);
    assert!(observer.total_fuel_consumed() >= first_fuel * 2);
    assert!(observer.max_latency_us() <= observer.total_latency_us());
    fiber.dispose().await.unwrap();

    // 2. Out-of-fuel trap during on-event records full initial_fuel consumption on observer.
    let loop_wat = r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (loop $spin
        (br $spin)
      )
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )
  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;
    let loop_wasm = crate::common::parse_v2_component_wat(loop_wat);
    let compiled_loop = loader.compile_bytes("metrics-loop", &loop_wasm).unwrap();
    let trap_observer = WasmPluginObserver::new();
    let trap_comp = loader.into_component_with_observer(
        compiled_loop,
        Inject::empty(),
        Some(trap_observer.clone()),
    );
    let trap_fiber = ctx
        .components()
        .use_component_with(
            trap_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(trap_fiber.settle().await, FiberSnapshot::Active);
    let trap_handle = trap_observer.latest_handle().unwrap();

    let trap_err = trap_handle
        .call_event("spin", Vec::new())
        .await
        .expect_err("infinite loop must trap out of fuel");
    assert!(trap_err.to_string().contains("fuel"), "{trap_err}");
    assert_eq!(trap_observer.invocation_count(), 1);
    assert_eq!(trap_observer.last_fuel_consumed(), 50_000);
    assert_eq!(trap_observer.total_fuel_consumed(), 50_000);
    trap_fiber.dispose().await.unwrap();
}
