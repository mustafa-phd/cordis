use std::time::Duration;

use cordis_cli::{NativeRuntime, WorkerConfig};
use cordis_core::FiberState;
use cordis_logger::LoggerService;
use cordis_wasm_host::encode_postcard;

use crate::harness::{TempWorkspace, build_live_server_route_wasm, build_static_rpc_calling_wasm};

#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_resolves_builtin_server_and_rejects_unknown_specifier() {
    let ws = TempWorkspace::new("builtin-server");
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        concat!(
            "- id: server\n",
            "  name: \"@cordisjs/server\"\n",
            "  config:\n",
            "    host: 127.0.0.1\n",
            "    port: 0\n",
            "- id: env\n",
            "  name: \"@cordisjs/env\"\n",
            "- id: logger\n",
            "  name: \"@cordisjs/logger\"\n",
        ),
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("built-in @cordisjs/server, @cordisjs/env, @cordisjs/logger should boot");

    let children = runtime.include().children();
    assert_eq!(children.len(), 3);
    for (_, fiber) in &children {
        assert_eq!(fiber.state(), FiberState::Active);
    }
    assert!(
        runtime
            .ctx()
            .get_service::<cordis_server::Server>()
            .is_some(),
        "expected @cordisjs/server to provide cordis_server::Server on Context"
    );

    runtime.shutdown(None).await;

    // Unknown non-`.wasm` specifier must still fail with MODULE_NOT_FOUND.
    let bad_ws = TempWorkspace::new("unknown-spec");
    std::fs::write(
        bad_ws.path().join("cordis.yml"),
        "- id: bogus\n  name: \"@cordisjs/nonexistent-plugin\"\n",
    )
    .unwrap();
    let bad_config = WorkerConfig {
        base_url: Some(bad_ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };
    let err = match NativeRuntime::boot(&bad_config, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("unknown non-.wasm specifier must fail boot");
        }
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("MODULE_NOT_FOUND"),
        "expected MODULE_NOT_FOUND error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_rpc_bridges_enforce_capabilities_env_allowlist_and_preserve_inject_on_reload() {
    let ws = TempWorkspace::new("rpc-bridges");
    let config_path = ws.path().join("cordis.yml");
    let log_plugin = ws.path().join("logger_caller.wasm");
    let env_plugin = ws.path().join("env_caller.wasm");

    std::fs::write(&config_path, "[]\n").unwrap();

    // 1. Plugin calling `logger#log` over postcard.
    let v1_log_req = cordis_wasm_host::LogRpcRequest {
        level: cordis_wasm_host::LogRpcLevel::Info,
        target: "wasm-test".to_owned(),
        message: "hello-from-wasm-v1".to_owned(),
        fields: Vec::new(),
    };
    std::fs::write(
        &log_plugin,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_LOGGER,
            "log",
            &encode_postcard(&v1_log_req).unwrap(),
        ),
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    // Without `--wasm-inject logger`, calling `logger#log` must be denied.
    let denied_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./logger_caller.wasm".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let denied_err = match NativeRuntime::boot(&denied_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("calling ungranted logger RPC service must fail");
        }
        Err(err) => err,
    };
    assert!(
        !denied_err.to_string().is_empty(),
        "expected non-empty capability denial error"
    );

    // 2. Plugin calling `env#get` for `PATH` (always present in process env):
    //    empty `env_allow` must deny access (return None), while explicit `env_allow` permits it.
    let env_req = cordis_wasm_host::EnvGetRequest {
        key: "PATH".to_owned(),
    };
    std::fs::write(
        &env_plugin,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_ENV,
            "get",
            &encode_postcard(&env_req).unwrap(),
        ),
    )
    .unwrap();

    let blocked_env_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./env_caller.wasm".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        allow_unsigned_wasm: true,
        env_allow: Vec::new(),
        ..WorkerConfig::default()
    };
    let blocked_err = match NativeRuntime::boot(&blocked_env_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("unallowlisted host env key must be denied by env RPC bridge");
        }
        Err(err) => err,
    };
    let blocked_msg = blocked_err.to_string();
    assert!(
        blocked_msg.contains("capability denied") && blocked_msg.contains("allowed_env"),
        "expected per-plugin env capability denial error, got: {blocked_msg}"
    );

    // Even when host `env_allow` permits `PATH`, a plugin without `allowed_env: ["PATH"]`
    // in its manifest must still be denied (deny-by-default per-plugin policy).
    let host_only_env_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./env_caller.wasm".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        allow_unsigned_wasm: true,
        env_allow: vec!["PATH".to_owned()],
        ..WorkerConfig::default()
    };
    let host_only_err = match NativeRuntime::boot(&host_only_env_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("plugin without manifest allowed_env must still be denied");
        }
        Err(err) => err,
    };
    assert!(
        host_only_err.to_string().contains("allowed_env"),
        "expected manifest allowed_env denial error, got: {host_only_err}"
    );

    // Providing BOTH manifest `allowed_env: ["PATH"]` AND host `env_allow: ["PATH"]` succeeds.
    let env_manifest = cordis_wasm_host::WasmPluginManifest::new("env-caller")
        .with_inject(vec!["env".to_owned()])
        .with_allowed_env(vec!["PATH".to_owned()]);
    let env_manifest_path = ws.path().join("env_caller.manifest.json");
    std::fs::write(
        &env_manifest_path,
        serde_json::to_string(&env_manifest).unwrap(),
    )
    .unwrap();

    let allowed_env_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./env_caller.wasm".to_owned()],
        wasm_manifests: vec!["./env_caller.manifest.json".to_owned()],
        wasm_inject: vec!["env".to_owned()],
        allow_unsigned_wasm: true,
        env_allow: vec!["PATH".to_owned()],
        ..WorkerConfig::default()
    };
    let rt_allowed = NativeRuntime::boot(&allowed_env_cfg, &logger)
        .await
        .expect("env caller should boot with explicit manifest allowed_env and host env_allow");
    let allowed_resp: cordis_wasm_host::EnvGetResponse = rt_allowed.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert!(
        allowed_resp.value.is_some(),
        "allowlisted host env key PATH should be readable via env RPC bridge"
    );
    rt_allowed.shutdown(None).await;

    // 3. With `--watch` and `--wasm-inject logger`, hot-reloading must preserve `Inject`.
    let watch_logger_svc = LoggerService::new();
    let watch_logger = watch_logger_svc.logger("test");
    let watch_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./logger_caller.wasm".to_owned()],
        wasm_inject: vec!["logger".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let mut rt_watch = NativeRuntime::boot(&watch_cfg, &watch_logger)
        .await
        .expect("logger caller should boot with inject=[logger]");

    assert!(
        watch_logger_svc
            .buffer_snapshot()
            .iter()
            .any(|r| format!("{:?}", r.args).contains("hello-from-wasm-v1")),
        "expected initial WASM logger RPC message in buffer"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    let v2_log_req = cordis_wasm_host::LogRpcRequest {
        level: cordis_wasm_host::LogRpcLevel::Info,
        target: "wasm-test".to_owned(),
        message: "hello-from-wasm-v2-reloaded".to_owned(),
        fields: Vec::new(),
    };
    std::fs::write(
        &log_plugin,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_LOGGER,
            "log",
            &encode_postcard(&v2_log_req).unwrap(),
        ),
    )
    .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while rt_watch.wasm_reload_count() < 1 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::timeout(remaining, rt_watch.next_watch_event(&watch_logger))
            .await
            .expect("timed out waiting for WASM RPC reload");
    }

    assert!(
        watch_logger_svc
            .buffer_snapshot()
            .iter()
            .any(|r| format!("{:?}", r.args).contains("hello-from-wasm-v2-reloaded")),
        "expected hot-reloaded WASM plugin to retain logger capability"
    );

    rt_watch.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_wasm_rpc_bridges_mount_server_routes_stream_http_and_call_ssr_and_pm() {
    let ws = TempWorkspace::new("live-rpc-bridges");
    let route_wasm = ws.path().join("route_plugin.wasm");
    let ssr_wasm = ws.path().join("ssr_plugin.wasm");
    let pm_wasm = ws.path().join("pm_plugin.wasm");

    std::fs::write(
        &route_wasm,
        build_live_server_route_wasm("/wasm-hello", "route:hello", "hello-from-live-wasm"),
    )
    .unwrap();

    let head_req = cordis_wasm_host::RegisterHeadHookRequest {
        event_name: "ssr:head".to_owned(),
        priority: 10,
    };
    std::fs::write(
        &ssr_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_SSR,
            "register_head_hook",
            &encode_postcard(&head_req).unwrap(),
        ),
    )
    .unwrap();

    std::fs::write(
        &pm_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_PACKAGE_MANAGER,
            "agent",
            &encode_postcard(&()).unwrap(),
        ),
    )
    .unwrap();

    // Create a minimal package.json so PackageManager detects workspace cleanly.
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"rpc-bridge-test","version":"0.1.0","packageManager":"pnpm@10.0.0"}"#,
    )
    .unwrap();

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        r#"
- id: srv
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    port: 0
- id: http
  name: '@cordisjs/http'
  config:
    timeout: 5000
- id: ssr
  name: '@cordisjs/ssr'
- id: pm
  name: '@cordisjs/package-manager'
- id: route-plugin
  name: ./route_plugin.wasm
  inject: ["server"]
- id: ssr-plugin
  name: ./ssr_plugin.wasm
  inject: ["ssr"]
- id: pm-plugin
  name: ./pm_plugin.wasm
  inject: ["package_manager"]
"#,
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("live-rpc");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("runtime with live server/http/ssr/pm bridges should boot");

    // 1. Verify live HTTP 200 response from the WASM route mounted on the ntex Server.
    let server = runtime
        .ctx()
        .get_service::<cordis_server::Server>()
        .expect("@cordisjs/server should be active");
    let base_url = server.public_url();

    // Also add a native route that echoes duplicate headers & serves an oversized body for HTTP RPC test.
    let _echo_route = server
        .get(
            runtime.ctx(),
            "/echo-headers",
            std::sync::Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let vals: Vec<String> = req
                        .headers()
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("x-dup"))
                        .map(|(_, v)| v.to_owned())
                        .collect();
                    Ok(Some(cordis_server::HttpResponseData::text(
                        200,
                        vals.join(","),
                    )))
                })
            }),
            cordis_server::RouteOptions::default(),
        )
        .unwrap();
    let _big_route = server
        .get(
            runtime.ctx(),
            "/big",
            std::sync::Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    // Deterministic low-compressibility 4096-byte ASCII payload so gzip
                    // compression stays well under the 100x expansion-ratio guard and
                    // `http_client_rpc_service` exercises its `max_payload_bytes` check.
                    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
                    let body: String = (0..4096)
                        .map(|_| {
                            state = state
                                .wrapping_mul(6_364_136_223_846_793_005)
                                .wrapping_add(1_442_695_040_888_963_407);
                            (b'!' + ((state >> 33) % 94) as u8) as char
                        })
                        .collect();
                    Ok(Some(cordis_server::HttpResponseData::text(200, body)))
                })
            }),
            cordis_server::RouteOptions::default(),
        )
        .unwrap();

    let http_client = runtime
        .ctx()
        .get_service::<cordis_http::Http>()
        .expect("@cordisjs/http should be active");
    let live_resp = http_client
        .request(
            &format!("{base_url}/wasm-hello"),
            cordis_http::RequestConfig::default(),
        )
        .await
        .expect("HTTP GET /wasm-hello should succeed");
    assert_eq!(live_resp.status, 200);
    assert_eq!(
        live_resp.text().await.unwrap(),
        "hello-from-live-wasm",
        "live ntex Server must serve response from WASM plugin registered via server#register_route"
    );

    // 2. Verify SSR head hook was registered on the live SsrBridge.
    let ssr_bridge = runtime
        .ctx()
        .get_named::<cordis_wasm_host::SsrBridge>(cordis_cli::builtin_registry::SSR_BRIDGE_SERVICE)
        .expect("@cordisjs/ssr should provide SsrBridge");
    assert!(
        !ssr_bridge.hooks().is_empty(),
        "ssr#register_head_hook RPC must register hook on live SsrBridge"
    );

    // 3. Verify bounded http_client_rpc_service preserves duplicate headers AND enforces max_payload_bytes.
    let http_dup_wasm = ws.path().join("http_dup.wasm");
    let dup_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: format!("{base_url}/echo-headers"),
        headers: vec![
            ("x-dup".to_owned(), "first".to_owned()),
            ("x-dup".to_owned(), "second".to_owned()),
        ],
        body: Vec::new(),
        timeout_ms: Some(5000),
    };
    std::fs::write(
        &http_dup_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&dup_req).unwrap(),
        ),
    )
    .unwrap();

    let http_big_wasm = ws.path().join("http_big.wasm");
    let big_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: format!("{base_url}/big"),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(5000),
    };
    std::fs::write(
        &http_big_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&big_req).unwrap(),
        ),
    )
    .unwrap();

    // Run http_dup with `--wasm-inject http` (standalone without @cordisjs/http in config):
    // 3a. Without manifest `allowed_outbound_hosts`, NativeRuntime must deny the request by default.
    std::fs::write(ws.path().join("empty.yml"), "[]\n").unwrap();
    let dup_denied_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_dup.wasm".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let dup_denied_err = match NativeRuntime::boot(&dup_denied_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("http_dup without allowed_outbound_hosts must be denied by default");
        }
        Err(err) => err,
    };
    assert!(
        dup_denied_err
            .to_string()
            .contains("allowed_outbound_hosts"),
        "expected allowed_outbound_hosts denial, got: {dup_denied_err}"
    );

    // 3b. Even with `allowed_outbound_hosts` matching 127.0.0.1, NativeRuntime's default
    //     WasmHttpPolicy must deny loopback targets (SSRF protection).
    let loopback_host = base_url.trim_start_matches("http://").to_owned();
    let dup_manifest = cordis_wasm_host::WasmPluginManifest::new("http-dup")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec![loopback_host.clone()]);
    let dup_manifest_path = ws.path().join("http_dup.manifest.json");
    std::fs::write(
        &dup_manifest_path,
        serde_json::to_string(&dup_manifest).unwrap(),
    )
    .unwrap();
    let dup_ssrf_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_dup.wasm".to_owned()],
        wasm_manifests: vec!["./http_dup.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let dup_ssrf_err = match NativeRuntime::boot(&dup_ssrf_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("loopback target must be blocked by default SSRF policy");
        }
        Err(err) => err,
    };
    assert!(
        dup_ssrf_err.to_string().contains("ssrf protection denied")
            && dup_ssrf_err.to_string().contains("loopback"),
        "expected loopback SSRF denial, got: {dup_ssrf_err}"
    );

    // 3c. With opt-in `allow_loopback_http: true` and explicit manifest `allowed_outbound_hosts`,
    //     verify duplicate headers are preserved AND `max_payload_bytes` is enforced via NativeRuntime.
    let dup_ws_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_dup.wasm".to_owned()],
        wasm_manifests: vec!["./http_dup.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        allow_loopback_http: true,
        ..WorkerConfig::default()
    };
    let dup_rt = NativeRuntime::boot(&dup_ws_cfg, &logger)
        .await
        .expect("http_dup should succeed with allow_loopback_http and allowed_outbound_hosts");
    let dup_resp: cordis_wasm_host::HttpRpcResponse = dup_rt.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(dup_resp.status, 200);
    let echoed = String::from_utf8(dup_resp.body).unwrap();
    assert!(
        echoed.contains("first") && echoed.contains("second"),
        "http_client_rpc_service must preserve duplicate request headers, got: {echoed:?}"
    );
    dup_rt.shutdown(None).await;

    // Run http_big with a tiny max_payload_bytes manifest (256 bytes) against 4096-byte response -> must fail!
    let tiny_manifest = cordis_wasm_host::WasmPluginManifest::new("http-big")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec![loopback_host])
        .with_limits(cordis_wasm_host::WasmManifestLimits {
            max_payload_bytes: Some(256),
            ..Default::default()
        });
    let tiny_manifest_path = ws.path().join("http_big.manifest.json");
    std::fs::write(
        &tiny_manifest_path,
        serde_json::to_string(&tiny_manifest).unwrap(),
    )
    .unwrap();
    let big_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./empty.yml".to_owned(),
        wasm_plugins: vec!["./http_big.wasm".to_owned()],
        wasm_manifests: vec!["./http_big.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        allow_loopback_http: true,
        ..WorkerConfig::default()
    };
    let big_err = match NativeRuntime::boot(&big_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("oversized upstream HTTP body must be rejected by http_client_rpc_service");
        }
        Err(err) => err.to_string(),
    };
    assert!(
        big_err.contains("max_payload_bytes"),
        "expected max_payload_bytes error, got: {big_err}"
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_http_bridge_blocks_file_scheme_and_metadata_ssrf() {
    use cordis_wasm_host::encode_postcard;

    let ws = TempWorkspace::new("http-ssrf-policy");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("http-ssrf");

    // 1. Reject `file://` scheme (local file read attempt).
    let file_wasm = ws.path().join("file_probe.wasm");
    let file_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: "file:///etc/passwd".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(1000),
    };
    std::fs::write(
        &file_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&file_req).unwrap(),
        ),
    )
    .unwrap();
    let file_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./file_probe.wasm".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let file_err = match NativeRuntime::boot(&file_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("file:// scheme must be blocked by SSRF policy");
        }
        Err(err) => err,
    };
    assert!(
        file_err.to_string().contains("forbidden scheme") && file_err.to_string().contains("file"),
        "expected forbidden scheme error for file://, got: {file_err}"
    );

    // 2. Reject cloud metadata link-local IP (169.254.169.254) even if listed in allowed_outbound_hosts.
    let meta_wasm = ws.path().join("meta_probe.wasm");
    let meta_req = cordis_wasm_host::HttpRpcRequest {
        method: "GET".to_owned(),
        url: "http://169.254.169.254/latest/meta-data/".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(1000),
    };
    std::fs::write(
        &meta_wasm,
        build_static_rpc_calling_wasm(
            cordis_wasm_host::SERVICE_HTTP,
            "request",
            &encode_postcard(&meta_req).unwrap(),
        ),
    )
    .unwrap();
    let meta_manifest = cordis_wasm_host::WasmPluginManifest::new("meta-probe")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec!["169.254.169.254".to_owned()]);
    std::fs::write(
        ws.path().join("meta_probe.manifest.json"),
        serde_json::to_string(&meta_manifest).unwrap(),
    )
    .unwrap();
    let meta_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./meta_probe.wasm".to_owned()],
        wasm_manifests: vec!["./meta_probe.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let meta_err = match NativeRuntime::boot(&meta_cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("169.254.169.254 metadata endpoint must be blocked by SSRF policy");
        }
        Err(err) => err,
    };
    assert!(
        meta_err.to_string().contains("ssrf protection denied")
            && meta_err.to_string().contains("link-local"),
        "expected link-local SSRF denial for 169.254.169.254, got: {meta_err}"
    );
}
