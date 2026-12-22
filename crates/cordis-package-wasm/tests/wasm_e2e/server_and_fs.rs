use super::harness::*;
use std::sync::Arc;
use std::time::Duration;

use cordis_core::{Context, EventOptions, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::memory::MemoryFs;
use cordis_fs::{Fs, MkdirOptions, WriteOptions, WriteSource};
use cordis_package_wasm::{
    FsWatchEvent, WasmFsScope, WasmPluginConfig, WasmPluginObserver, decode_postcard,
    encode_postcard,
};
use url::Url;

#[cfg(feature = "ntex")]
#[tokio::test]
async fn e2e_wasm32_wasip2_live_server_routes_acls_body_limit_and_disposal() {
    use cordis_package_wasm::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
    use cordis_server::{BodyLimit, RouteOptions, Server, ServerConfig, ServerRouteCheckEvent};

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    // Enforce ACL via `server/route-check`: block `/api/v1/admin/*` unless `x-acl: allow`.
    ctx.events()
        .on::<ServerRouteCheckEvent, _>(
            |payload| {
                if payload.req.path().starts_with("/api/v1/admin/")
                    && payload.req.headers().get("x-acl").as_deref() != Some("allow")
                {
                    return Ok(Some(true));
                }
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    let http_bridge = WasmHttpBridge::new(server.clone());
    let route_registry = ServerRouteRegistry::with_http_bridge(http_bridge)
        .with_default_route_options(RouteOptions::new().with_body_limit(BodyLimit::Bytes(16)));
    ctx.provide_named(
        "server",
        Arc::new(server_rpc_service(route_registry.clone())),
    )
    .unwrap();

    let Some(wasm_path) = compiled_e2e_guest_wasm() else {
        return;
    };
    let loader = shared_e2e_loader();
    let compiled = loader.compile_file_async(&wasm_path).await.unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["server"]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&E2eConfig {
        mount_init_route: true,
        init_route_path: "/api/v1/items/:id".to_owned(),
        register_ssr_hook: false,
    })
    .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("plugin handle");

    // 1. Live route registered during `lifecycle.init` serves live HTTP requests with `:id` path params.
    let (status, headers, body) =
        send_raw_http_request(server.port(), "GET", "/api/v1/items/42", &[], &[]).await;
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "x-wasm-e2e" && v == "init-route"),
        "expected x-wasm-e2e header, got: {headers:?}"
    );
    assert_eq!(body, b"item:42");

    // 2. Live route registered dynamically during `lifecycle.on-event` honors body_limit (16 bytes).
    let dynamic_route_id: u64 = decode_postcard(
        &handle
            .call_event(
                "cmd:mount_dynamic",
                encode_postcard(&(
                    "POST".to_owned(),
                    "/api/v1/echo".to_owned(),
                    "http:dynamic_post".to_owned(),
                ))
                .unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();

    let (post_status, post_headers, post_body) =
        send_raw_http_request(server.port(), "POST", "/api/v1/echo", &[], b"small-body").await;
    assert_eq!(post_status, 201);
    assert!(
        post_headers
            .iter()
            .any(|(k, v)| k == "x-wasm-e2e" && v == "dynamic-route")
    );
    assert_eq!(post_body, b"small-body");

    let (too_big_status, _, _) = send_raw_http_request(
        server.port(),
        "POST",
        "/api/v1/echo",
        &[],
        b"this-body-exceeds-sixteen-bytes",
    )
    .await;
    assert_eq!(too_big_status, 413);

    // 3. ACL check blocks `/api/v1/admin/secret` unless `x-acl: allow` is provided.
    let _admin_id: u64 = decode_postcard(
        &handle
            .call_event(
                "cmd:mount_dynamic",
                encode_postcard(&(
                    "POST".to_owned(),
                    "/api/v1/admin/secret".to_owned(),
                    "http:dynamic_post".to_owned(),
                ))
                .unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let (blocked_status, _, _) =
        send_raw_http_request(server.port(), "POST", "/api/v1/admin/secret", &[], b"hi").await;
    assert_eq!(blocked_status, 404);
    let (allowed_status, _, allowed_body) = send_raw_http_request(
        server.port(),
        "POST",
        "/api/v1/admin/secret",
        &[("x-acl", "allow")],
        b"hi",
    )
    .await;
    assert_eq!(allowed_status, 201);
    assert_eq!(allowed_body, b"hi");

    // 4. Explicit `unregister_route` immediately unmounts the live route.
    let removed: bool = decode_postcard(
        &handle
            .call_event(
                "cmd:unmount_route",
                encode_postcard(&dynamic_route_id).unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(removed);
    let (gone_status, _, _) =
        send_raw_http_request(server.port(), "POST", "/api/v1/echo", &[], b"hi").await;
    assert_eq!(gone_status, 404);

    // 5. Disposing the fiber unmounts all remaining live routes and drops the Wasmtime store.
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    assert!(route_registry.is_empty());
    let (after_dispose_status, _, _) =
        send_raw_http_request(server.port(), "GET", "/api/v1/items/42", &[], &[]).await;
    assert_eq!(after_dispose_status, 404);
}

#[tokio::test]
async fn e2e_wasm32_wasip2_wit_fs_mutations_watch_unwatch_and_escape_rejection() {
    // Part A: MemoryFs full WIT fs mutation + watch/unwatch + fiber teardown test.
    let ctx = Context::new();
    let fs = Fs::new();
    let _mem_guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    fs.mkdir(
        Url::parse("memory:///sandbox").unwrap(),
        MkdirOptions { recursive: true },
    )
    .await
    .unwrap();

    let Some(wasm_path) = compiled_e2e_guest_wasm() else {
        return;
    };
    let scope = WasmFsScope::new(fs.clone(), Url::parse("memory:///sandbox/").unwrap()).unwrap();
    let loader = shared_e2e_loader().with_fs_scope(scope);
    let compiled = loader.compile_file_async(&wasm_path).await.unwrap();
    let observer = WasmPluginObserver::new();
    let component =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

    let cfg = WasmPluginConfig::from_value(&E2eConfig {
        mount_init_route: false,
        init_route_path: String::new(),
        register_ssr_hook: false,
    })
    .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("plugin handle");

    // 1. Run full WIT fs mutation workflow (`mkdir`, `write_file`, `rename`, `read_file`, `stat`, `read_dir`, `remove`).
    let summary: FsWorkflowSummary = decode_postcard(
        &handle
            .call_event("cmd:fs_workflow", encode_postcard(&()).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(summary.content, b"hello-wit-fs");
    assert_eq!(summary.size, 12);
    assert_eq!(summary.dir_entries, vec!["final.txt".to_owned()]);
    assert!(!summary.removed_exists);

    // 2. Start a sandboxed `fs.watch`, write a file via host `Fs`, verify guest receives `FsWatchEvent`,
    //    then `fs.unwatch` cleanly.
    fs.mkdir(
        Url::parse("memory:///sandbox/watched").unwrap(),
        MkdirOptions { recursive: true },
    )
    .await
    .unwrap();
    let watch_id: u64 = decode_postcard(
        &handle
            .call_event(
                "cmd:fs_watch",
                encode_postcard(&("watched".to_owned(), "fs:watch".to_owned())).unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(watch_id >= 1);

    fs.file(Url::parse("memory:///sandbox/watched/ping.txt").unwrap())
        .unwrap()
        .write(
            WriteSource::Bytes(b"ping".to_vec()),
            WriteOptions::default(),
        )
        .await
        .unwrap();

    let mut seen_events: Vec<FsWatchEvent> = Vec::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let batch: Vec<FsWatchEvent> = decode_postcard(
            &handle
                .call_event("cmd:take_watch_events", encode_postcard(&()).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        seen_events.extend(batch);
        if !seen_events.is_empty() {
            break;
        }
    }
    assert!(
        seen_events.iter().any(|ev| ev.path.contains("ping.txt")),
        "expected fs:watch event for ping.txt, got: {seen_events:?}"
    );

    // Unwatch and verify clean teardown.
    let _: () = decode_postcard(
        &handle
            .call_event("cmd:fs_unwatch", encode_postcard(&watch_id).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();

    // 3. Path traversal escapes must be rejected across mkdir, remove, rename, watch.
    for (op, path, target) in [
        ("mkdir", "../escaped-dir", ""),
        ("remove", "../outside.txt", ""),
        ("rename", "../a.txt", "b.txt"),
        ("rename", "watched", "../escaped-rename"),
        ("watch", "../outside", ""),
    ] {
        let err = handle
            .call_event(
                "cmd:fs_escape",
                encode_postcard(&FsEscapeRequest {
                    op: op.to_owned(),
                    path: path.to_owned(),
                    target: target.to_owned(),
                })
                .unwrap(),
            )
            .await
            .expect_err(&format!(
                "expected traversal escape rejection for {op} {path}"
            ));
        assert!(
            err.to_string().contains("access denied"),
            "expected access denied for {op}, got: {err}"
        );
    }

    // Start one more watcher to verify fiber disposal cancels active watchers cleanly.
    let _leaked_watch: u64 = decode_postcard(
        &handle
            .call_event(
                "cmd:fs_watch",
                encode_postcard(&("watched".to_owned(), "fs:watch".to_owned())).unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());

    // Part B: LocalFs symlink escape rejection on Unix.
    #[cfg(unix)]
    {
        use cordis_fs::local::LocalFs;

        let base =
            std::env::temp_dir().join(format!("cordis-wasm-e2e-fs-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sandbox_dir = base.join("sandbox");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&sandbox_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("secret.txt"), b"top-secret").unwrap();
        std::os::unix::fs::symlink(&outside_dir, sandbox_dir.join("escape_link")).unwrap();

        let local_ctx = Context::new();
        let local_fs = Fs::new();
        let _local_guard = local_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
        let root_url = Url::from_directory_path(sandbox_dir.canonicalize().unwrap()).unwrap();
        let local_scope = WasmFsScope::new(local_fs, root_url).unwrap();

        let local_loader = shared_e2e_loader().with_fs_scope(local_scope);
        let compiled_local = local_loader.compile_file_async(&wasm_path).await.unwrap();
        let local_observer = WasmPluginObserver::new();
        let local_component = local_loader.into_component_with_observer(
            compiled_local,
            Inject::empty(),
            Some(local_observer.clone()),
        );
        let local_cfg = WasmPluginConfig::from_value(&E2eConfig {
            mount_init_route: false,
            init_route_path: String::new(),
            register_ssr_hook: false,
        })
        .unwrap();
        let local_fiber = local_ctx
            .components()
            .use_component_with(
                local_component,
                Arc::new(local_cfg),
                FiberOptions::default(),
            )
            .unwrap();
        assert_eq!(local_fiber.settle().await, FiberSnapshot::Active);
        let local_handle = local_observer.latest_handle().expect("local handle");

        for (op, path, target) in [
            ("mkdir", "escape_link/new_dir", ""),
            ("remove", "escape_link/secret.txt", ""),
            ("rename", "escape_link/secret.txt", "stolen.txt"),
            ("watch", "escape_link", ""),
        ] {
            let err = local_handle
                .call_event(
                    "cmd:fs_escape",
                    encode_postcard(&FsEscapeRequest {
                        op: op.to_owned(),
                        path: path.to_owned(),
                        target: target.to_owned(),
                    })
                    .unwrap(),
                )
                .await
                .expect_err(&format!(
                    "expected symlink escape rejection for {op} {path}"
                ));
            assert!(
                err.to_string().contains("access denied"),
                "expected access denied for symlink {op}, got: {err}"
            );
        }
        assert!(outside_dir.join("secret.txt").exists());
        local_fiber.dispose().await.unwrap();
        assert!(local_observer.drop_tracker().all_dropped());
        let _ = std::fs::remove_dir_all(&base);
    }
}
