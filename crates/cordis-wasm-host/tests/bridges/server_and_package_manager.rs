use super::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_wasm_host::{
    HttpRequestEnvelope, HttpResponseEnvelope, RegisterRouteRequest, RegisterRouteResponse,
    SERVICE_SERVER, ServerRouteRegistry, UnregisterRouteRequest, UnregisterRouteResponse,
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits,
    WasmRpcCallerContext, WasmTrustPolicy, decode_postcard, encode_postcard, server_rpc_service,
};
use std::collections::HashSet;
use std::sync::Arc;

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

#[cfg(feature = "ntex")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_route_registry_late_binds_mounts_detaches_and_reattaches() {
    use cordis_server::{Server, ServerConfig};
    use cordis_wasm_host::WasmHttpBridge;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_get(base_url: &str, path: &str) -> (u16, String) {
        let host_port = base_url.strip_prefix("http://").expect("http:// base url");
        let mut stream = TcpStream::connect(host_port).await.expect("tcp connect");
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_owned())
            .unwrap_or_default();
        (status, body)
    }

    let ctx = Context::new();
    let registry = ServerRouteRegistry::new();
    let server_svc = Arc::new(server_rpc_service(registry.clone()));
    ctx.provide_named(SERVICE_SERVER, server_svc).unwrap();

    let static_http_resp = encode_postcard(&HttpResponseEnvelope {
        status: 200,
        status_text: "OK".to_owned(),
        headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
        body: b"late-bound-ok".to_vec(),
    })
    .unwrap();

    // 1. Preload WASM plugin BEFORE any Server / WasmHttpBridge exists.
    let wasm = common::build_service_calling_plugin_wasm(
        SERVICE_SERVER,
        "register_route",
        Some(&static_http_resp),
    );
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_bytes("late-server-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from([SERVICE_SERVER]),
        Some(observer.clone()),
    );
    let cfg = WasmPluginConfig::from_value(&RegisterRouteRequest {
        method: "GET".to_owned(),
        path: "/api/late".to_owned(),
        event_name: "route:late".to_owned(),
    })
    .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(registry.len(), 1);
    assert!(!registry.has_http_bridge());
    assert_eq!(registry.mounted_len(), 0);

    // 2. Start live ntex Server #1 and attach WasmHttpBridge after registration.
    let server_ctx1 = Context::new();
    let server1 = Server::start(
        &server_ctx1,
        ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .expect("start server #1");
    let url1 = server1.public_url();
    let bridge1 = WasmHttpBridge::new(server1);
    let token1 = registry
        .attach_http_bridge(bridge1)
        .expect("attach bridge #1");
    assert!(registry.has_http_bridge());
    assert_eq!(registry.mounted_len(), 1);

    let (status1, body1) = http_get(&url1, "/api/late").await;
    assert_eq!(status1, 200);
    assert_eq!(body1, "late-bound-ok");

    // 3. Detach bridge #1 and verify route is cleanly unmounted (404) while registration persists.
    assert_eq!(registry.detach_http_bridge_if(token1), 1);
    assert!(!registry.has_http_bridge());
    assert_eq!(registry.mounted_len(), 0);
    assert_eq!(registry.len(), 1);

    let (status_after_detach, _) = http_get(&url1, "/api/late").await;
    assert_eq!(status_after_detach, 404);

    // 4. Attach Server #2 (simulating reload) and verify route mounts cleanly on Server #2.
    let server_ctx2 = Context::new();
    let server2 = Server::start(
        &server_ctx2,
        ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .expect("start server #2");
    let url2 = server2.public_url();
    let bridge2 = WasmHttpBridge::new(server2);
    let token2 = registry
        .attach_http_bridge(bridge2)
        .expect("attach bridge #2");
    assert_eq!(registry.mounted_len(), 1);
    // Stale detach with token1 must be a no-op.
    assert_eq!(registry.detach_http_bridge_if(token1), 0);
    assert_eq!(registry.mounted_len(), 1);

    let (status2, body2) = http_get(&url2, "/api/late").await;
    assert_eq!(status2, 200);
    assert_eq!(body2, "late-bound-ok");

    assert_eq!(registry.detach_http_bridge_if(token2), 1);
    fiber.dispose().await.unwrap();
    assert_eq!(registry.len(), 0);
    server_ctx2.fiber().dispose().await.unwrap();
    server_ctx1.fiber().dispose().await.unwrap();
}
