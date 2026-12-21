#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use cordis_core::{Context, EventOptions, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::memory::MemoryFs;
use cordis_fs::{Fs, MkdirOptions, WriteOptions, WriteSource};
use cordis_wasm_host::{
    FsWatchEvent, WasmFsScope, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    WasmTrustPolicy, decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct E2eConfig {
    mount_init_route: bool,
    init_route_path: String,
    register_ssr_hook: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FsWorkflowSummary {
    content: Vec<u8>,
    size: u64,
    dir_entries: Vec<String>,
    removed_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FsEscapeRequest {
    op: String,
    path: String,
    target: String,
}

#[cfg(feature = "package-manager-bridge")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PmQueryResponse {
    list: Vec<cordis_wasm_host::PackageInfo>,
    found: Option<cordis_wasm_host::PackageInfo>,
    resolved: Option<String>,
}

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static E2E_WASM_PATH: OnceLock<PathBuf> = OnceLock::new();

fn compiled_e2e_guest_wasm() -> PathBuf {
    if let Some(path) = E2E_WASM_PATH.get() {
        return path.clone();
    }
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(path) = E2E_WASM_PATH.get() {
        return path.clone();
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guest_dir = manifest_dir.join("tests").join("e2e_guest");
    let guest_manifest = guest_dir.join("Cargo.toml");
    let target_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("target")
        .join("e2e-guest-target");

    let status = Command::new("cargo")
        .arg("build")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .expect("spawn cargo build for e2e_guest");
    assert!(
        status.success(),
        "failed to build e2e_guest for wasm32-wasip2: {status}"
    );

    let wasm_path = target_dir
        .join("wasm32-wasip2")
        .join("debug")
        .join("cordis_wasm_e2e_guest.wasm");
    assert!(
        wasm_path.exists(),
        "expected compiled e2e_guest wasm at {}",
        wasm_path.display()
    );

    let _ = E2E_WASM_PATH.set(wasm_path.clone());
    wasm_path
}

fn e2e_allowed_events() -> [&'static str; 14] {
    [
        "http:init_item",
        "http:dynamic_post",
        "cmd:mount_dynamic",
        "cmd:unmount_route",
        "cmd:http_get",
        "cmd:ssr_render",
        "ssr:head",
        "cmd:pm_query",
        "cmd:fs_workflow",
        "cmd:fs_watch",
        "cmd:fs_unwatch",
        "fs:watch",
        "cmd:take_watch_events",
        "cmd:fs_escape",
    ]
}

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
        .expect("connect to live cordis-server");
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header boundary");
    let head = std::str::from_utf8(&raw[..header_end]).expect("UTF-8 HTTP headers");
    let resp_body = raw[header_end + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status code");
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
async fn e2e_wasm32_wasip2_live_server_routes_acls_body_limit_and_disposal() {
    use cordis_server::{BodyLimit, RouteOptions, Server, ServerConfig, ServerRouteCheckEvent};
    use cordis_wasm_host::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};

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

    let wasm_path = compiled_e2e_guest_wasm();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(e2e_allowed_events());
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

#[cfg(all(
    feature = "http-bridge",
    feature = "ssr-bridge",
    feature = "package-manager-bridge"
))]
#[tokio::test]
async fn e2e_wasm32_wasip2_builtin_http_ssr_and_package_manager_bridges() {
    use cordis_http::{Http, HttpConfig, HttpFetchEvent, HttpResponse};
    use cordis_package_manager::{PackageManager, PackageManagerConfig};
    use cordis_ssr::{HeadElement as SsrNativeHeadElement, PageInfo};
    use cordis_wasm_host::{
        HttpRpcResponse, RenderFragmentResponse, SsrBridge, SsrFragmentBody, SsrHeadElement,
        WasmResourceLimits, http_client_rpc_service, package_manager_rpc_service, ssr_rpc_service,
    };

    let ctx = Context::new();

    // 1. Live `cordis-http::Http` bridge with deterministic in-process `http/fetch` cascade hook.
    let http_client = Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap());
    ctx.events()
        .on_cascade_async::<HttpFetchEvent, _>(
            |payload, _next| {
                let url = payload.url.to_string();
                Box::pin(async move {
                    if url.ends_with("/oversized") {
                        Ok(Ok(HttpResponse::new(200, "OK", vec![b'x'; 2048])))
                    } else {
                        Ok(Ok(HttpResponse::new(200, "OK", format!("fetched:{url}"))
                            .with_header("x-bridge", "cordis-http")))
                    }
                })
            },
            EventOptions {
                prepend: true,
                ..EventOptions::default()
            },
        )
        .unwrap();
    ctx.provide_named("http", Arc::new(http_client_rpc_service(http_client)))
        .unwrap();

    // 2. Live `SsrBridge` + `ssr_rpc_service`.
    let ssr_bridge = SsrBridge::new().with_fragment("greeting-card", |req| {
        Box::pin(async move {
            let label: String = decode_postcard(&req.props).map_err(|e| e.to_string())?;
            Ok(RenderFragmentResponse {
                head: vec![SsrHeadElement::Style(".card{color:blue}".to_owned())],
                body: SsrFragmentBody::Markup(format!(
                    "<section data-path=\"{}\">{label}</section>",
                    req.path
                )),
            })
        })
    });
    ctx.provide_named("ssr", Arc::new(ssr_rpc_service(ssr_bridge.clone())))
        .unwrap();

    // 3. Live `cordis-package-manager::PackageManager` bridge on a temporary workspace.
    let tmp_ws = std::env::temp_dir().join(format!("cordis-wasm-e2e-pm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_ws);
    std::fs::create_dir_all(tmp_ws.join("node_modules").join("demo-pkg")).unwrap();
    std::fs::write(
        tmp_ws.join("package.json"),
        r#"{"name":"e2e-ws","version":"1.0.0","dependencies":{"demo-pkg":"1.2.3"}}"#,
    )
    .unwrap();
    std::fs::write(
        tmp_ws
            .join("node_modules")
            .join("demo-pkg")
            .join("package.json"),
        r#"{"name":"demo-pkg","version":"1.2.3"}"#,
    )
    .unwrap();
    std::fs::write(
        tmp_ws.join("node_modules").join(".package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/demo-pkg":{"version":"1.2.3","resolved":"https://registry.npmjs.org/demo-pkg/-/demo-pkg-1.2.3.tgz"}}}"#,
    )
    .unwrap();
    let pm = Arc::new(
        PackageManager::new(&tmp_ws, PackageManagerConfig::default())
            .await
            .unwrap(),
    );
    ctx.provide_named("package_manager", Arc::new(package_manager_rpc_service(pm)))
        .unwrap();

    let wasm_path = compiled_e2e_guest_wasm();
    let limits = WasmResourceLimits {
        max_payload_bytes: 1024,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(e2e_allowed_events());
    let compiled = loader.compile_file_async(&wasm_path).await.unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from(["http", "ssr", "package_manager"]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&E2eConfig {
        mount_init_route: false,
        init_route_path: String::new(),
        register_ssr_hook: true,
    })
    .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("plugin handle");

    // Verify `cordis-http` bridge + max_payload_bytes enforcement.
    let http_resp: HttpRpcResponse = decode_postcard(
        &handle
            .call_event(
                "cmd:http_get",
                encode_postcard(&"https://93.184.216.34/hello".to_owned()).unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(http_resp.status, 200);
    assert_eq!(http_resp.body, b"fetched:https://93.184.216.34/hello");
    assert!(
        http_resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-bridge") && v == "cordis-http")
    );

    let too_big_err = handle
        .call_event(
            "cmd:http_get",
            encode_postcard(&"https://93.184.216.34/oversized".to_owned()).unwrap(),
        )
        .await
        .expect_err("oversized HTTP response must be rejected");
    assert!(
        too_big_err.to_string().contains("max_payload_bytes"),
        "unexpected error: {too_big_err}"
    );

    // Verify `ssr` fragment rendering + `<head>` hook invocation & teardown.
    let ssr_resp: RenderFragmentResponse = decode_postcard(
        &handle
            .call_event(
                "cmd:ssr_render",
                encode_postcard(&(
                    "greeting-card".to_owned(),
                    "/home".to_owned(),
                    "Hello SSR".to_owned(),
                ))
                .unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ssr_resp.body,
        SsrFragmentBody::Markup("<section data-path=\"/home\">Hello SSR</section>".to_owned())
    );
    assert_eq!(ssr_bridge.hook_count(), 1);
    let head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/dashboard", "Dash"))
        .await;
    assert_eq!(
        head_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/dashboard".to_owned(),
        }]
    );

    // Register a second plugin instance on the same SsrBridge to verify multi-plugin
    // concurrent head hook collection and canonical deduplication of `x-guest-path`.
    let observer_second = WasmPluginObserver::new();
    let component_second = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from_names([
            cordis_wasm_host::SERVICE_HTTP,
            cordis_wasm_host::SERVICE_SSR,
            cordis_wasm_host::SERVICE_PACKAGE_MANAGER,
        ]),
        Some(observer_second.clone()),
    );
    let cfg_second = WasmPluginConfig::from_value(&E2eConfig {
        mount_init_route: false,
        init_route_path: String::new(),
        register_ssr_hook: true,
    })
    .unwrap();
    let fiber_second = ctx
        .components()
        .use_component_with(
            component_second,
            Arc::new(cfg_second),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_second.settle().await, FiberSnapshot::Active);
    assert_eq!(ssr_bridge.hook_count(), 2);

    let deduped_head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/multi", "Multi"))
        .await;
    assert_eq!(
        deduped_head_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/multi".to_owned(),
        }]
    );
    fiber_second.dispose().await.unwrap();
    assert!(observer_second.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 1);

    // Verify `package_manager` bridge queries.
    let pm_resp: PmQueryResponse = decode_postcard(
        &handle
            .call_event(
                "cmd:pm_query",
                encode_postcard(&"demo-pkg".to_owned()).unwrap(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        pm_resp
            .found
            .as_ref()
            .is_some_and(|p| p.name == "demo-pkg" && p.version.as_deref() == Some("1.2.3")),
        "expected demo-pkg in pm_resp: {pm_resp:?}"
    );
    assert!(pm_resp.resolved.is_some());

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 0);
    let _ = std::fs::remove_dir_all(&tmp_ws);
}

#[cfg(feature = "ssr-bridge")]
#[tokio::test]
async fn e2e_wasm32_wasip2_ssr_multi_plugin_head_collection_and_dedupe() {
    use cordis_ssr::{HeadElement as SsrNativeHeadElement, PageInfo};
    use cordis_wasm_host::{SsrBridge, WasmResourceLimits, ssr_rpc_service};

    let ctx = Context::new();
    let ssr_bridge = SsrBridge::new();
    ctx.provide_named("ssr", Arc::new(ssr_rpc_service(ssr_bridge.clone())))
        .unwrap();

    let wasm_path = compiled_e2e_guest_wasm();
    let loader = WasmPluginLoader::new(WasmResourceLimits::default())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(e2e_allowed_events());
    let compiled = loader.compile_file_async(&wasm_path).await.unwrap();

    let cfg: Arc<dyn std::any::Any + Send + Sync> = Arc::new(
        WasmPluginConfig::from_value(&E2eConfig {
            mount_init_route: false,
            init_route_path: String::new(),
            register_ssr_hook: true,
        })
        .unwrap(),
    );

    let observer_a = WasmPluginObserver::new();
    let component_a = loader.into_component_with_observer(
        compiled.clone(),
        Inject::from(["ssr"]),
        Some(observer_a.clone()),
    );
    let fiber_a = ctx
        .components()
        .use_component_with(component_a, Arc::clone(&cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);

    let observer_b = WasmPluginObserver::new();
    let component_b = loader.into_component_with_observer(
        compiled,
        Inject::from(["ssr"]),
        Some(observer_b.clone()),
    );
    let fiber_b = ctx
        .components()
        .use_component_with(component_b, cfg, FiberOptions::default())
        .unwrap();
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    assert_eq!(ssr_bridge.hook_count(), 2);
    assert_eq!(ssr_bridge.hooks().len(), 2);

    let head_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/multi", "Multi"))
        .await;
    assert_eq!(
        head_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/multi".to_owned(),
        }]
    );

    fiber_b.dispose().await.unwrap();
    assert!(observer_b.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 1);

    let remaining_els = ssr_bridge
        .collect_head_elements(&PageInfo::new("/single", "Single"))
        .await;
    assert_eq!(
        remaining_els,
        vec![SsrNativeHeadElement::Meta {
            name: "x-guest-path".to_owned(),
            content: "/single".to_owned(),
        }]
    );

    fiber_a.dispose().await.unwrap();
    assert!(observer_a.drop_tracker().all_dropped());
    assert_eq!(ssr_bridge.hook_count(), 0);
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

    let wasm_path = compiled_e2e_guest_wasm();
    let scope = WasmFsScope::new(fs.clone(), Url::parse("memory:///sandbox/").unwrap()).unwrap();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope)
        .with_allowed_events(e2e_allowed_events());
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

        let local_loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
            .with_fs_scope(local_scope)
            .with_allowed_events(e2e_allowed_events());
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
