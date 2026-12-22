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

#[cfg(feature = "http-bridge")]
#[tokio::test]
async fn v0_2_0_positive_http_bridge_loopback_request() {
    use cordis_http::{Http, HttpConfig};
    use cordis_package_wasm::{WasmHttpPolicy, http_client_rpc_service_with_policy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]);
            let first_line = raw.lines().next().unwrap_or("");
            let (status_line, extra_hdr, body) = if first_line.starts_with("POST /echo") {
                let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let abi_hdr = raw
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("x-guest-abi").then(|| v.trim())
                    })
                    .unwrap_or("missing");
                (
                    "HTTP/1.1 201 Created",
                    format!("x-loopback-echo: {abi_hdr}\r\n"),
                    format!("echo:{body_part}"),
                )
            } else {
                (
                    "HTTP/1.1 200 OK",
                    String::new(),
                    "hello-loopback".to_owned(),
                )
            };
            let resp = format!(
                "{status_line}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let ctx = Context::new();
    let http_client = Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap());
    let policy = WasmHttpPolicy::new().with_allow_loopback(true);
    ctx.provide_named(
        SERVICE_HTTP,
        Arc::new(http_client_rpc_service_with_policy(http_client, policy)),
    )
    .unwrap();

    let origin = format!("http://127.0.0.1:{port}");
    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_outbound_hosts([origin.as_str()])
        .unwrap();
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_HTTP]),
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
    let handle = observer.latest_handle().expect("v2 http handle");

    let get_out = String::from_utf8(
        handle
            .call_event("cmd:http_request", format!("{origin}/ping").into_bytes())
            .await
            .expect("v2 http GET"),
    )
    .unwrap();
    assert_eq!(get_out, "200:hello-loopback");

    let post_out = String::from_utf8(
        handle
            .call_event(
                "cmd:http_post_echo",
                format!("{origin}/echo|payload-v2").into_bytes(),
            )
            .await
            .expect("v2 http POST"),
    )
    .unwrap();
    assert_eq!(post_out, "201|0.2.0|echo:payload-v2");

    let denied = handle
        .call_event("cmd:http_request", b"http://127.0.0.1:1/blocked".to_vec())
        .await;
    assert!(denied.is_err(), "disallowed loopback port must be rejected");

    fiber.dispose().await.unwrap();
    server_task.abort();
}

#[tokio::test]
async fn v0_2_0_positive_timer_service_and_events_bridges() {
    use cordis_core::EventOptions;
    use cordis_package_wasm::timer_rpc_service;

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let ctx = Context::new();
    ctx.provide_named(SERVICE_TIMER, Arc::new(timer_rpc_service(ctx.clone())))
        .unwrap();
    ctx.provide_named(
        "custom_svc",
        Arc::new(WasmRpcService::new_sync("custom_svc", |method, payload| {
            if method != "transform" {
                return Err(format!("unknown method: {method}"));
            }
            let text = std::str::from_utf8(&payload).map_err(|e| e.to_string())?;
            let transformed: String = text.chars().rev().collect::<String>().to_ascii_uppercase();
            Ok(format!("svc:{transformed}").into_bytes())
        })),
    )
    .unwrap();

    let host_observed = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let host_observed_clone = Arc::clone(&host_observed);
    let _host_sub = ctx
        .events()
        .on_raw(
            "custom:event",
            move |bytes| {
                host_observed_clone.lock().unwrap().push(bytes.to_vec());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["timer:tick", "timer:cancelled", "custom:event"]);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_TIMER, "custom_svc"]),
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
    let handle = observer.latest_handle().expect("v2 handle");

    // 1. Positive `service.{has_service, call}` against non-echo host service.
    let svc_out = String::from_utf8(
        handle
            .call_event("cmd:service_workflow", b"cordis".to_vec())
            .await
            .expect("v2 service workflow"),
    )
    .unwrap();
    assert_eq!(
        svc_out,
        "has_custom=true;has_missing=false;reply=svc:SIDROC"
    );

    // 2. Positive `timer.{schedule, cancel}` with guest-side delivery & cancellation verification.
    let timer_sub_id = handle
        .call_event("cmd:events_subscribe", b"timer:tick".to_vec())
        .await
        .expect("subscribe timer:tick");
    let _cancel_sub_id = handle
        .call_event("cmd:events_subscribe", b"timer:cancelled".to_vec())
        .await
        .expect("subscribe timer:cancelled");
    let timer_summary = String::from_utf8(
        handle
            .call_event("cmd:timer_schedule_and_cancel", Vec::new())
            .await
            .expect("timer schedule and cancel"),
    )
    .unwrap();
    assert!(
        timer_summary.contains("cancelled=true;cancel_again=false"),
        "unexpected timer summary: {timer_summary}"
    );

    let mut timer_delivered = String::new();
    for _ in 0..40 {
        let out = String::from_utf8(
            handle
                .call_event("cmd:take_timer_events", Vec::new())
                .await
                .unwrap(),
        )
        .unwrap();
        if !out.is_empty() {
            timer_delivered = out;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(timer_delivered, "timer:tick:fired-tick");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let after_cancel_window = String::from_utf8(
        handle
            .call_event("cmd:take_timer_events", Vec::new())
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        after_cancel_window.is_empty(),
        "cancelled timer must never fire, got: {after_cancel_window:?}"
    );
    handle
        .call_event("cmd:events_unsubscribe", timer_sub_id)
        .await
        .expect("unsubscribe timer:tick");

    // 3. Positive `events.{subscribe, emit, unsubscribe}` with host listener + guest delivery.
    let custom_sub_id = handle
        .call_event("cmd:events_subscribe", b"custom:event".to_vec())
        .await
        .expect("subscribe custom:event");
    handle
        .call_event("cmd:events_emit", b"from-guest".to_vec())
        .await
        .expect("emit custom:event");
    assert!(
        host_observed
            .lock()
            .unwrap()
            .iter()
            .any(|body| body.as_slice() == b"from-guest"),
        "host Context::events listener must receive guest-emitted event"
    );

    ctx.events()
        .emit_raw("custom:event", Arc::from(b"from-host".to_vec()))
        .unwrap();
    let mut custom_delivered = String::new();
    for _ in 0..40 {
        let out = String::from_utf8(
            handle
                .call_event("cmd:take_custom_events", Vec::new())
                .await
                .unwrap(),
        )
        .unwrap();
        if out.contains("custom:event:from-host") {
            custom_delivered = out;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        custom_delivered.contains("custom:event:from-host"),
        "expected subscribed guest to receive custom:event, got: {custom_delivered:?}"
    );

    handle
        .call_event("cmd:events_unsubscribe", custom_sub_id)
        .await
        .expect("unsubscribe custom:event");
    ctx.events()
        .emit_raw("custom:event", Arc::from(b"after-unsub".to_vec()))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let after_unsub = String::from_utf8(
        handle
            .call_event("cmd:take_custom_events", Vec::new())
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        after_unsub.is_empty(),
        "unsubscribed guest must not receive subsequent events, got: {after_unsub:?}"
    );

    fiber.dispose().await.unwrap();
}

#[cfg(feature = "ssr-bridge")]
#[tokio::test]
async fn v0_2_0_positive_ssr_bridge_all_six_methods() {
    use cordis_package_wasm::{
        RenderFragmentResponse, SsrBridge, SsrFragmentBody, SsrHeadElement, decode_postcard,
        ssr_rpc_service,
    };
    use cordis_ssr::{HeadElement as SsrNativeHeadElement, PageInfo};

    #[derive(serde::Deserialize)]
    enum FragmentPropValue {
        Null,
        Bool(bool),
        Int(i64),
        Float(f64),
        String(String),
        List(Vec<FragmentPropValue>),
        Map(HashMap<String, FragmentPropValue>),
    }

    impl FragmentPropValue {
        fn display(&self) -> String {
            match self {
                Self::Null => "null".to_owned(),
                Self::Bool(b) => b.to_string(),
                Self::Int(i) => i.to_string(),
                Self::Float(f) => f.to_string(),
                Self::String(s) => s.clone(),
                Self::List(items) => format!("[{}]", items.len()),
                Self::Map(map) => format!("{{{}}}", map.len()),
            }
        }
    }

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let ctx = Context::new();
    let ssr_bridge = {
        let base = SsrBridge::new().with_fragment("v2-card", |req| {
            Box::pin(async move {
                let props: HashMap<String, FragmentPropValue> =
                    decode_postcard(&req.props).map_err(|e| e.to_string())?;
                let label = props
                    .get("label")
                    .map(FragmentPropValue::display)
                    .unwrap_or_else(|| "missing".to_owned());
                let count = props
                    .get("count")
                    .map(FragmentPropValue::display)
                    .unwrap_or_else(|| "-1".to_owned());
                Ok(RenderFragmentResponse {
                    head: vec![SsrHeadElement::Style(".v2-card{padding:4px}".to_owned())],
                    body: SsrFragmentBody::Markup(format!(
                        "<article data-path=\"{}\">{label}:{count}</article>",
                        req.path
                    )),
                })
            })
        });
        #[cfg(feature = "template-bridge")]
        {
            let tpl = Arc::new(cordis_template::TemplateService::new());
            tpl.register_template("tpl", "<p>{props.raw}</p>")
                .expect("register template");
            base.with_template_service(tpl)
        }
        #[cfg(not(feature = "template-bridge"))]
        {
            base
        }
    };
    ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(ssr_bridge.clone())))
        .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_SSR]),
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
    let handle = observer.latest_handle().expect("v2 ssr handle");

    // 1. `render_fragment`
    let frag_out = String::from_utf8(
        handle
            .call_event("cmd:ssr_render_fragment", b"HelloV2".to_vec())
            .await
            .expect("ssr render_fragment"),
    )
    .unwrap();
    assert_eq!(
        frag_out,
        "head=1;body=markup:<article data-path=\"/v2/home\">HelloV2:7</article>"
    );

    // 2. `render_template` (when template-bridge feature is enabled)
    #[cfg(feature = "template-bridge")]
    {
        let tpl_out = String::from_utf8(
            handle
                .call_event("cmd:ssr_render_template", b"v2-tpl-body".to_vec())
                .await
                .expect("ssr render_template"),
        )
        .unwrap();
        assert_eq!(tpl_out, "<p>v2-tpl-body</p>");
    }

    // 3. `register_head_hook` + `unregister_head_hook`
    let hook_id = handle
        .call_event("cmd:ssr_register_head_hook", Vec::new())
        .await
        .expect("register head hook");
    assert_eq!(ssr_bridge.hook_count(), 1);
    let head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/v2", "V2"))
        .await;
    assert!(head_els.iter().any(|el| matches!(
        el,
        SsrNativeHeadElement::Meta { name, content }
            if name == "x-v2-hook" && content == "ssr:v2_head:/v2:V2"
    )));
    let removed_hook = handle
        .call_event("cmd:ssr_unregister_head_hook", hook_id)
        .await
        .expect("unregister head hook");
    assert_eq!(removed_hook, b"true");
    assert_eq!(ssr_bridge.hook_count(), 0);

    // 4. `register_slot_provider` + `unregister_slot_provider`
    let slot_id = handle
        .call_event("cmd:ssr_register_slot_provider", Vec::new())
        .await
        .expect("register slot provider");
    let rendered_slot = ssr_bridge
        .render_slot_with_props(
            "sidebar",
            &[WasmConfigEntry::scalar(
                "mode",
                WasmConfigValue::String("compact".to_owned()),
            )],
        )
        .await
        .expect("render slot");
    assert_eq!(
        rendered_slot,
        "&lt;b&gt;slot:ssr:v2_slot:sidebar:mode=compact&lt;/b&gt;"
    );
    let removed_slot = handle
        .call_event("cmd:ssr_unregister_slot_provider", slot_id)
        .await
        .expect("unregister slot provider");
    assert_eq!(removed_slot, b"true");
    assert!(
        ssr_bridge
            .render_slot_with_props("sidebar", &[])
            .await
            .unwrap()
            .is_empty()
    );

    fiber.dispose().await.unwrap();
}

#[cfg(feature = "package-manager-bridge")]
#[tokio::test]
async fn v0_2_0_positive_package_manager_bridge_all_four_methods() {
    use cordis_package_manager::{
        InstallState, PackageManager, PackageManagerConfig, PackageState,
    };
    use cordis_package_wasm::package_manager_rpc_service;

    let Some(v2_path) = compiled_e2e_guest_v2_wasm() else {
        return;
    };

    let tmp_ws = std::env::temp_dir().join(format!("cordis-wasm-v2-pm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_ws);
    let pkg_dir = tmp_ws.join("plugins").join("v2-demo-pkg");
    std::fs::create_dir_all(&pkg_dir).unwrap();

    let pm = Arc::new(
        PackageManager::new(&tmp_ws, PackageManagerConfig::default())
            .await
            .unwrap(),
    );
    let mut state = InstallState::new();
    state.insert(
        "plugins/v2-demo-pkg".to_owned(),
        PackageState {
            name: "v2-demo-pkg".to_owned(),
            version: Some("2.4.0".to_owned()),
            resolution: "v2-demo-pkg@2.4.0".to_owned(),
            local: true,
            realpath: pkg_dir
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        },
    );
    pm.set_state(state).await;

    let ctx = Context::new();
    ctx.provide_named(
        SERVICE_PACKAGE_MANAGER,
        Arc::new(package_manager_rpc_service(pm)),
    )
    .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&v2_path).expect("compile v2");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_PACKAGE_MANAGER]),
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
    let handle = observer.latest_handle().expect("v2 pm handle");

    let pm_out = String::from_utf8(
        handle
            .call_event("cmd:pm_workflow", b"v2-demo-pkg".to_vec())
            .await
            .expect("v2 pm workflow"),
    )
    .unwrap();
    assert!(
        pm_out.starts_with("found=v2-demo-pkg@2.4.0;list=v2-demo-pkg;resolved=true;agent="),
        "unexpected package_manager workflow output: {pm_out}"
    );
    let agent_name = pm_out.rsplit("agent=").next().unwrap_or("");
    assert!(
        !agent_name.is_empty(),
        "expected non-empty package manager agent name: {pm_out}"
    );

    fiber.dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&tmp_ws);
}
