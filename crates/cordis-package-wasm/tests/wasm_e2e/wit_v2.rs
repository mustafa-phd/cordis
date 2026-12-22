use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::memory::MemoryFs;
use cordis_fs::{Fs, WriteOptions, WriteSource};
use cordis_package_wasm::{
    HttpRequestEnvelope, KvStore, SERVICE_ENV, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER,
    SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES,
    ServerRouteRegistry, VariablesStore, WasmConfigEntry, WasmConfigField, WasmConfigValue,
    WasmFsScope, WasmPluginAbiVersion, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmResourceLimits, WasmRpcService, WasmTrustPolicy,
    env_rpc_service_from_map, kv_rpc_service, logger_rpc_service_with_sink, server_rpc_service,
    variables_rpc_service,
};
use url::Url;

use super::harness::{E2eConfig, compiled_e2e_guest_v2_wasm, compiled_e2e_guest_wasm};

#[tokio::test]
async fn dual_world_0_1_0_and_0_2_0_coexist_on_single_loader_with_typed_config_fs_logger_env_http_and_watch()
 {
    let (Some(v1_path), Some(v2_path)) = (compiled_e2e_guest_wasm(), compiled_e2e_guest_v2_wasm())
    else {
        return;
    };

    let fs_service = Fs::new();
    let _mem_guard = fs_service
        .mount("memory:", Arc::new(MemoryFs::new()))
        .unwrap();
    let root_url = Url::parse("memory:///workspace/").unwrap();
    fs_service
        .mkdir(
            root_url.clone(),
            cordis_fs::MkdirOptions { recursive: true },
        )
        .await
        .unwrap();
    let scope = WasmFsScope::new(fs_service.clone(), root_url.clone()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope)
        .with_allowed_events(super::harness::e2e_allowed_events())
        .with_allowed_events(["http:v2_item", "timer:tick", "custom:event"]);

    // Compile BOTH 0.1.0 and 0.2.0 artifacts on the same dual-world loader.
    let compiled_v1 = loader.compile_file(&v1_path).expect("compile v1");
    let compiled_v2 = loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(compiled_v1.abi_version(), WasmPluginAbiVersion::V0_1_0);
    assert_eq!(compiled_v2.abi_version(), WasmPluginAbiVersion::V0_2_0);

    // Probe 0.2.0 config-schema export.
    let schema = loader
        .inspect_guest_schema(&compiled_v2)
        .await
        .expect("inspect v2 schema")
        .expect("v2 schema present");
    assert!(schema.fields.contains_key("greeting"));
    assert!(schema.fields.contains_key("retries"));

    let ctx = Context::new();
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_sink = Arc::clone(&logs);
    ctx.provide_named(
        SERVICE_LOGGER,
        Arc::new(logger_rpc_service_with_sink(move |req| {
            logs_sink
                .lock()
                .unwrap()
                .push(format!("{}:{}", req.target, req.message));
        })),
    )
    .unwrap();

    let mut env_map = HashMap::new();
    env_map.insert("APP_MODE".to_owned(), "typed-v2".to_owned());
    env_map.insert("SECRET".to_owned(), "hidden".to_owned());
    ctx.provide_named(
        SERVICE_ENV,
        Arc::new(env_rpc_service_from_map(["APP_MODE", "SECRET"], env_map)),
    )
    .unwrap();

    let route_registry = ServerRouteRegistry::new();
    ctx.provide_named(
        SERVICE_SERVER,
        Arc::new(server_rpc_service(route_registry.clone())),
    )
    .unwrap();

    let kv_store = KvStore::new();
    ctx.provide_named(SERVICE_KV, Arc::new(kv_rpc_service(kv_store)))
        .unwrap();

    let vars_store = VariablesStore::new();
    vars_store.set("tenant", "acme");
    ctx.provide_named(
        SERVICE_VARIABLES,
        Arc::new(variables_rpc_service(vars_store)),
    )
    .unwrap();

    // Load 0.1.0 plugin on the same Context.
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        compiled_v1,
        Inject::from([SERVICE_SERVER]),
        Some(v1_observer.clone()),
    );
    let v1_cfg = WasmPluginConfig::from_value(&E2eConfig {
        mount_init_route: false,
        init_route_path: "/unused".to_owned(),
        register_ssr_hook: false,
    })
    .unwrap();
    let v1_fiber = ctx
        .components()
        .use_component_with(v1_comp, Arc::new(v1_cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(v1_fiber.settle().await, FiberSnapshot::Active);
    let v1_handle = v1_observer.latest_handle().expect("v1 handle");
    assert_eq!(v1_handle.abi_version(), WasmPluginAbiVersion::V0_1_0);

    // Load 0.2.0 plugin with typed declarative config entries (including nested object & array).
    let mut v2_manifest = WasmPluginManifest::new("e2e-v2");
    v2_manifest.inject = HashSet::from([
        SERVICE_LOGGER.to_owned(),
        SERVICE_ENV.to_owned(),
        SERVICE_SERVER.to_owned(),
        SERVICE_KV.to_owned(),
        SERVICE_VARIABLES.to_owned(),
    ]);
    v2_manifest.allowed_events = HashSet::from(["fs:watch".to_owned()]);
    v2_manifest.allowed_env = HashSet::from(["APP_MODE".to_owned()]);
    v2_manifest.allowed_kv_stores = HashSet::from(["default".to_owned()]);
    v2_manifest.allowed_variables = HashSet::from(["tenant".to_owned()]);

    let v2_observer = WasmPluginObserver::new();
    let v2_comp = loader
        .into_component_with_manifest(compiled_v2, &v2_manifest, Some(v2_observer.clone()))
        .expect("v2 component");

    let typed_config = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("greeting", WasmConfigValue::String("hello".to_owned())),
        WasmConfigEntry::scalar("retries", WasmConfigValue::Int(3)),
        WasmConfigEntry::scalar(
            "mount_route",
            WasmConfigValue::String("/v2/items".to_owned()),
        ),
        WasmConfigEntry {
            key: "nested".to_owned(),
            value: WasmConfigValue::Object(vec![WasmConfigField {
                key: "tags".to_owned(),
                node: 0,
            }]),
            nodes: vec![
                WasmConfigValue::Array(vec![1, 2]),
                WasmConfigValue::String("alpha".to_owned()),
                WasmConfigValue::Bool(true),
            ],
        },
    ]);

    let v2_fiber = ctx
        .components()
        .use_component_with(v2_comp, Arc::new(typed_config), FiberOptions::default())
        .unwrap();
    assert_eq!(v2_fiber.settle().await, FiberSnapshot::Active);
    let v2_handle = v2_observer.latest_handle().expect("v2 handle");
    assert_eq!(v2_handle.abi_version(), WasmPluginAbiVersion::V0_2_0);

    // 1. Verify typed declarative config received directly in `init` without postcard.
    let init_summary = String::from_utf8(v2_handle.init_output_bytes().to_vec()).unwrap();
    assert_eq!(
        init_summary,
        "greeting=hello;retries=3;mount_route=/v2/items;nested={tags=[alpha,true]}"
    );

    // 2. Verify typed `fs.stat`, `fs.read-dir`, `fs.mkdir`, `fs.rename`, `fs.remove`.
    let fs_out = String::from_utf8(
        v2_handle
            .call_event("cmd:fs_workflow", Vec::new())
            .await
            .expect("v2 fs workflow"),
    )
    .unwrap();
    assert_eq!(
        fs_out,
        "content=typed-v2-fs;size=11;type=EntryType::File;entries=final.txt:EntryType::File;exists=false"
    );

    // 3. Verify typed `logger.log`.
    let log_res = v2_handle
        .call_event("cmd:logger", b"hello-typed-logger".to_vec())
        .await
        .expect("v2 logger");
    assert_eq!(log_res, b"logged");
    assert_eq!(
        logs.lock().unwrap().as_slice(),
        &["e2e-v2:hello-typed-logger"]
    );

    // 4. Verify typed `env.get` + `env.list-keys` with allowlist enforcement.
    let env_val = v2_handle
        .call_event("cmd:env_get", b"APP_MODE".to_vec())
        .await
        .expect("allowed env");
    assert_eq!(env_val, b"typed-v2");
    let env_denied = v2_handle
        .call_event("cmd:env_get", b"SECRET".to_vec())
        .await;
    assert!(env_denied.is_err(), "unlisted env key must be denied");
    let env_keys = v2_handle
        .call_event("cmd:env_list", Vec::new())
        .await
        .expect("env list");
    assert_eq!(env_keys, b"APP_MODE");

    // 5. Verify typed `kv` and `variables`.
    v2_handle
        .call_event("cmd:kv_set", b"v2-kv-val".to_vec())
        .await
        .expect("kv set");
    assert_eq!(
        v2_handle
            .call_event("cmd:kv_get", Vec::new())
            .await
            .unwrap(),
        b"v2-kv-val"
    );
    assert_eq!(
        v2_handle
            .call_event("cmd:variables_get", b"tenant".to_vec())
            .await
            .unwrap(),
        b"acme"
    );

    // 6. Verify typed `server.register-route` + typed `on-http-request` dispatch.
    let mut http_req = HttpRequestEnvelope {
        method: "GET".to_owned(),
        url: "/v2/items".to_owned(),
        path: "/v2/items".to_owned(),
        query: Default::default(),
        headers: Vec::new(),
        params: Default::default(),
        body: b"ping".to_vec(),
    };
    http_req.params.insert("id".to_owned(), "42".to_owned());
    let http_resp = route_registry
        .dispatch(&v2_handle, &http_req)
        .await
        .expect("typed HTTP dispatch");
    assert_eq!(http_resp.status, 200);
    assert!(
        http_resp
            .headers
            .iter()
            .any(|(k, v)| k == "x-cordis-abi" && v == "0.2.0")
    );
    assert_eq!(
        String::from_utf8(http_resp.body).unwrap(),
        "v2:http:v2_item:GET /v2/items id=42 body=ping"
    );

    // 7. Verify typed `fs.watch` -> `lifecycle.on-fs-watch` delivery (no postcard).
    let watch_id_bytes = v2_handle
        .call_event("cmd:fs_watch", Vec::new())
        .await
        .expect("fs watch");
    let watched_url = root_url.join("watched.txt").unwrap();
    fs_service
        .file(watched_url)
        .unwrap()
        .write(
            WriteSource::Bytes(b"changed".to_vec()),
            WriteOptions::default(),
        )
        .await
        .unwrap();

    let mut received = String::new();
    for _ in 0..40 {
        let out = String::from_utf8(
            v2_handle
                .call_event("cmd:take_watch_events", Vec::new())
                .await
                .unwrap(),
        )
        .unwrap();
        if !out.is_empty() {
            received = out;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        received.contains("fs:watch:") && received.contains("watched.txt"),
        "expected typed on-fs-watch delivery for watched.txt, got: {received:?}"
    );
    v2_handle
        .call_event("cmd:fs_unwatch", watch_id_bytes)
        .await
        .expect("fs unwatch");

    v1_fiber.dispose().await.unwrap();
    v2_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn v0_2_0_enforces_capability_denial_and_payload_limits_on_every_interface() {
    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    // 1. Capability denial with empty Inject / empty allowed_events / no fs_scope.
    let deny_loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_deny = deny_loader.compile_file(&v2_path).expect("compile v2");
    let deny_ctx = Context::new();
    let deny_observer = WasmPluginObserver::new();
    let deny_comp = deny_loader.into_component_with_observer(
        compiled_deny,
        Inject::empty(),
        Some(deny_observer.clone()),
    );
    let deny_fiber = deny_ctx
        .components()
        .use_component_with(
            deny_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(deny_fiber.settle().await, FiberSnapshot::Active);
    let deny_handle = deny_observer.latest_handle().expect("handle");

    let capability_cases: &[(&str, &[u8], &str)] = &[
        ("cmd:fs_workflow", b"", "fs_root"),
        ("cmd:http_request", b"http://127.0.0.1/", "http"),
        ("cmd:timer_schedule", b"tick", "timer"),
        ("cmd:logger", b"msg", "logger"),
        ("cmd:env_get", b"HOME", "env"),
        ("cmd:server_register", b"/denied", "server"),
        ("cmd:ssr_render_template", b"props", "ssr"),
        ("cmd:pm_get", b"pkg", "package_manager"),
        ("cmd:kv_set", b"val", "kv"),
        ("cmd:variables_get", b"var", "variables"),
        ("cmd:service_call", b"hi", "custom_svc"),
        ("cmd:events_emit", b"hi", "allowed_events"),
    ];

    for &(cmd, payload, expected_hint) in capability_cases {
        let err = deny_handle
            .call_event(cmd, payload.to_vec())
            .await
            .expect_err(&format!("{cmd} must fail when capability is not granted"));
        let msg = err.to_string();
        assert!(
            msg.contains("denied") || msg.contains(expected_hint),
            "{cmd} error should mention capability denial ({expected_hint}), got: {msg}"
        );
    }
    deny_fiber.dispose().await.unwrap();

    // 2. Payload limit enforcement with tight `max_payload_bytes = 32` across all interfaces.
    let fs_service = Fs::new();
    let _mem_guard = fs_service
        .mount("memory:", Arc::new(MemoryFs::new()))
        .unwrap();
    let root_url = Url::parse("memory:///limits/").unwrap();
    fs_service
        .mkdir(
            root_url.clone(),
            cordis_fs::MkdirOptions { recursive: true },
        )
        .await
        .unwrap();

    let limits = WasmResourceLimits {
        max_payload_bytes: 32,
        ..WasmResourceLimits::default()
    };
    let limit_loader = WasmPluginLoader::new(limits)
        .expect("limit loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(WasmFsScope::new(fs_service, root_url).unwrap())
        .with_allowed_events(["custom:event", "timer:tick"]);
    let compiled_limit = limit_loader.compile_file(&v2_path).expect("compile v2");

    let limit_ctx = Context::new();
    let route_registry = ServerRouteRegistry::new();
    limit_ctx
        .provide_named(
            SERVICE_LOGGER,
            Arc::new(logger_rpc_service_with_sink(|_| {})),
        )
        .unwrap();
    limit_ctx
        .provide_named(
            SERVICE_ENV,
            Arc::new(env_rpc_service_from_map(
                std::iter::empty::<&str>(),
                HashMap::new(),
            )),
        )
        .unwrap();
    limit_ctx
        .provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(route_registry)))
        .unwrap();
    limit_ctx
        .provide_named(SERVICE_KV, Arc::new(kv_rpc_service(KvStore::new())))
        .unwrap();
    limit_ctx
        .provide_named(
            SERVICE_VARIABLES,
            Arc::new(variables_rpc_service(VariablesStore::new())),
        )
        .unwrap();
    limit_ctx
        .provide_named(
            SERVICE_TIMER,
            Arc::new(WasmRpcService::new_sync(SERVICE_TIMER, |_m, p| Ok(p))),
        )
        .unwrap();
    limit_ctx
        .provide_named(
            SERVICE_HTTP,
            Arc::new(WasmRpcService::new_sync(SERVICE_HTTP, |_m, p| Ok(p))),
        )
        .unwrap();
    limit_ctx
        .provide_named(
            SERVICE_SSR,
            Arc::new(WasmRpcService::new_sync(SERVICE_SSR, |_m, p| Ok(p))),
        )
        .unwrap();
    limit_ctx
        .provide_named(
            SERVICE_PACKAGE_MANAGER,
            Arc::new(WasmRpcService::new_sync(
                SERVICE_PACKAGE_MANAGER,
                |_m, p| Ok(p),
            )),
        )
        .unwrap();
    limit_ctx
        .provide_named(
            "custom_svc",
            Arc::new(WasmRpcService::new_sync("custom_svc", |_m, p| Ok(p))),
        )
        .unwrap();

    let all_inject = Inject::from([
        SERVICE_HTTP,
        SERVICE_TIMER,
        SERVICE_LOGGER,
        SERVICE_ENV,
        SERVICE_SERVER,
        SERVICE_SSR,
        SERVICE_PACKAGE_MANAGER,
        SERVICE_KV,
        SERVICE_VARIABLES,
        "custom_svc",
    ]);

    // Oversized typed config in init must be rejected before instantiation.
    let bad_cfg_comp = limit_loader.into_component(compiled_limit.clone(), all_inject.clone());
    let oversized_cfg = WasmPluginConfig::from_entries(vec![WasmConfigEntry::scalar(
        "big",
        WasmConfigValue::String("x".repeat(64)),
    )]);
    let bad_cfg_fiber = limit_ctx
        .components()
        .use_component_with(
            bad_cfg_comp,
            Arc::new(oversized_cfg),
            FiberOptions::default(),
        )
        .unwrap();
    assert_ne!(
        bad_cfg_fiber.settle().await,
        FiberSnapshot::Active,
        "oversized typed config must fail max_payload_bytes check"
    );

    let limit_observer = WasmPluginObserver::new();
    let limit_comp = limit_loader.into_component_with_observer(
        compiled_limit,
        all_inject,
        Some(limit_observer.clone()),
    );
    let limit_fiber = limit_ctx
        .components()
        .use_component_with(
            limit_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(limit_fiber.settle().await, FiberSnapshot::Active);
    let limit_handle = limit_observer.latest_handle().expect("limit handle");

    let oversized = vec![b'a'; 64];
    let payload_limit_cases = [
        "cmd:fs_write",
        "cmd:http_request_body",
        "cmd:timer_schedule",
        "cmd:logger",
        "cmd:env_get",
        "cmd:server_register",
        "cmd:ssr_render_template",
        "cmd:pm_get",
        "cmd:kv_set",
        "cmd:variables_get",
        "cmd:service_call",
        "cmd:events_emit",
    ];
    for cmd in payload_limit_cases {
        let err = limit_handle
            .call_event(cmd, oversized.clone())
            .await
            .expect_err(&format!("{cmd} must reject oversized payload"));
        let msg = err.to_string();
        assert!(
            msg.contains("exceeds maximum allowed"),
            "{cmd} should report payload limit exceeded, got: {msg}"
        );
    }

    limit_fiber.dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test]
async fn v0_2_0_live_http_bridge_routes_to_typed_on_http_request() {
    use cordis_package_wasm::{WasmHttpBridge, server_rpc_service_with_bridge};
    use cordis_server::{Server, ServerConfig};

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };
    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let bridge = WasmHttpBridge::new(server.clone());
    ctx.provide_named(
        SERVICE_SERVER,
        Arc::new(server_rpc_service_with_bridge(bridge)),
    )
    .unwrap();

    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_SERVER]),
        Some(observer.clone()),
    );
    let cfg = WasmPluginConfig::from_entries(vec![WasmConfigEntry::scalar(
        "mount_route",
        WasmConfigValue::String("/live-v2/:id".to_owned()),
    )]);
    let fiber = ctx
        .components()
        .use_component_with(comp, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let (status, headers, body) =
        super::harness::send_raw_http_request(server.port(), "GET", "/live-v2/99", &[], b"").await;
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "x-cordis-abi" && v == "0.2.0")
    );
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "v2:http:v2_item:GET /live-v2/99 id=99 body="
    );

    fiber.dispose().await.unwrap();
    drop(server);
}
