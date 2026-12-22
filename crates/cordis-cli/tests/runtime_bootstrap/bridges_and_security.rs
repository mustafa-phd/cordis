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
        sonic_rs::to_string(&env_manifest).unwrap(),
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
        sonic_rs::to_string(&dup_manifest).unwrap(),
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
        sonic_rs::to_string(&tiny_manifest).unwrap(),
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
        sonic_rs::to_string(&meta_manifest).unwrap(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_provisions_root_fs_and_logger_and_enforces_fs_intercept() {
    use cordis_fs::{Fs, PathInput, WriteOptions};
    use cordis_logger::Logger;

    let ws = TempWorkspace::new("root-fs-and-intercept");
    let sandbox_dir = ws.path().join("sandbox");
    std::fs::create_dir_all(&sandbox_dir).unwrap();
    std::fs::write(sandbox_dir.join("hello.txt"), "hello-from-sandbox").unwrap();
    std::fs::write(ws.path().join("secret.txt"), "top-secret").unwrap();

    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: fs-service\n",
            "  name: \"@cordisjs/fs\"\n",
            "  config:\n",
            "    root: ./sandbox\n",
            "    readonly: true\n",
        ),
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("root-fs-test");

    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("NativeRuntime must boot with top-level @cordisjs/fs override");

    // 1. Root Context must provide both std:fs and std:logger.
    assert_eq!(
        runtime
            .ctx()
            .get_named::<Logger>("std:logger")
            .expect("root Context must provide std:logger")
            .name,
        "root-fs-test"
    );

    // 2. Declarative @cordisjs/fs fiber must be Active and override root std:fs directly
    //    (without manual intercept_named).
    let children = runtime.include().children();
    assert_eq!(children.len(), 1);
    let (_, fs_fiber) = &children[0];
    assert_eq!(fs_fiber.state(), FiberState::Active);

    let root_scoped_fs = runtime
        .ctx()
        .get_service::<Fs>()
        .expect("root Context must provide overridden std:fs");
    let root_fs = Fs::from_scoped(&root_scoped_fs).unwrap();

    assert_eq!(
        root_fs
            .file(PathInput::from("hello.txt"))
            .unwrap()
            .text(None)
            .await
            .expect("reading hello.txt inside sandbox must succeed"),
        "hello-from-sandbox"
    );
    assert!(
        root_fs
            .file(PathInput::from(
                url::Url::from_file_path(ws.path().join("secret.txt"))
                    .unwrap()
                    .as_str()
            ))
            .unwrap()
            .text(None)
            .await
            .is_err(),
        "reading secret.txt outside sandbox must be denied"
    );
    assert!(
        root_fs
            .file(PathInput::from("denied.txt"))
            .unwrap()
            .write("nope", WriteOptions::default())
            .await
            .is_err(),
        "writing inside readonly sandbox must be denied"
    );

    // 3. Removing @cordisjs/fs restores the default unrestricted root std:fs.
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();
    runtime.include().refresh().await.unwrap();
    runtime.include().settle().await.unwrap();

    let restored_scoped_fs = runtime
        .ctx()
        .get_service::<Fs>()
        .expect("root Context must restore default std:fs after disposal");
    let restored_fs = Fs::from_scoped(&restored_scoped_fs).unwrap();
    assert_eq!(
        restored_fs
            .file(PathInput::from("secret.txt"))
            .unwrap()
            .text(None)
            .await
            .expect("restored default std:fs must read workspace secret.txt"),
        "top-secret"
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_logger_override_fallback_defaults_and_duplicate_fail_closed() {
    use cordis_fs::{Fs, PathInput};
    use cordis_logger::Logger;

    let ws = TempWorkspace::new("root-logger-and-defaults");
    std::fs::write(ws.path().join("note.txt"), "workspace-default").unwrap();

    // 1. Omitting @cordisjs/fs and @cordisjs/logger keeps fallback defaults available.
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("default-runtime-logger");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("NativeRuntime must boot with empty cordis.yml");

    assert_eq!(
        runtime
            .ctx()
            .get_named::<Logger>("std:logger")
            .expect("default std:logger must be present")
            .name,
        "default-runtime-logger"
    );
    let default_fs =
        Fs::from_scoped(&runtime.ctx().get_service::<Fs>().expect("default std:fs")).unwrap();
    assert_eq!(
        default_fs
            .file(PathInput::from("note.txt"))
            .unwrap()
            .text(None)
            .await
            .expect("default std:fs must read workspace file"),
        "workspace-default"
    );

    // 2. Adding top-level @cordisjs/logger overrides root std:logger namespace.
    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: logger-service\n",
            "  name: \"@cordisjs/logger\"\n",
            "  config:\n",
            "    namespace: declarative-app\n",
        ),
    )
    .unwrap();
    runtime.include().refresh().await.unwrap();
    runtime.include().settle().await.unwrap();

    assert_eq!(
        runtime
            .ctx()
            .get_named::<Logger>("std:logger")
            .expect("overridden std:logger must be present")
            .name,
        "declarative-app"
    );

    // 3. Removing @cordisjs/logger restores the default root std:logger namespace.
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();
    runtime.include().refresh().await.unwrap();
    runtime.include().settle().await.unwrap();

    assert_eq!(
        runtime
            .ctx()
            .get_named::<Logger>("std:logger")
            .expect("restored std:logger must be present")
            .name,
        "default-runtime-logger"
    );

    runtime.shutdown(None).await;

    // 4. Duplicate top-level @cordisjs/fs must fail closed during boot.
    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: fs-one\n",
            "  name: \"@cordisjs/fs\"\n",
            "  config:\n",
            "    readonly: true\n",
            "- id: fs-two\n",
            "  name: \"@cordisjs/fs\"\n",
            "  config:\n",
            "    readonly: false\n",
        ),
    )
    .unwrap();
    let dup_fs_err = match NativeRuntime::boot(&cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("duplicate top-level @cordisjs/fs must fail closed");
        }
        Err(err) => err,
    };
    assert!(
        dup_fs_err.to_string().contains("duplicate top-level"),
        "expected duplicate top-level @cordisjs/fs error, got: {dup_fs_err}"
    );

    // 5. Duplicate top-level @cordisjs/logger must fail closed during boot.
    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: logger-one\n",
            "  name: \"@cordisjs/logger\"\n",
            "  config:\n",
            "    namespace: first\n",
            "- id: logger-two\n",
            "  name: \"@cordisjs/logger\"\n",
            "  config:\n",
            "    namespace: second\n",
        ),
    )
    .unwrap();
    let dup_logger_err = match NativeRuntime::boot(&cfg, &logger).await {
        Ok(rt) => {
            rt.shutdown(None).await;
            panic!("duplicate top-level @cordisjs/logger must fail closed");
        }
        Err(err) => err,
    };
    assert!(
        dup_logger_err.to_string().contains("duplicate top-level"),
        "expected duplicate top-level @cordisjs/logger error, got: {dup_logger_err}"
    );
}

#[cfg(all(feature = "server", feature = "http"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preloaded_wasm_server_route_mounts_after_declarative_server_starts_and_unmounts_on_dispose()
 {
    let ws = TempWorkspace::new("late-bind-server");
    let wasm_path = ws.path().join("preloaded_route.wasm");
    std::fs::write(
        &wasm_path,
        build_live_server_route_wasm("/api/preloaded", "route:preloaded", "hello-late-server"),
    )
    .unwrap();

    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: server\n",
            "  name: \"@cordisjs/server\"\n",
            "  config:\n",
            "    host: 127.0.0.1\n",
            "    port: 0\n",
        ),
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("late-server-test");

    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./preloaded_route.wasm".to_owned()],
        wasm_inject: vec!["server".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("preloaded --wasm-inject server + declarative @cordisjs/server must boot");

    let server = runtime
        .ctx()
        .get_service::<cordis_server::Server>()
        .expect("declarative @cordisjs/server must provide Server");
    let base_url = server.public_url();

    let http_ctx = cordis_core::Context::new();
    let http = cordis_http::Http::register(&http_ctx, cordis_http::HttpConfig::default()).unwrap();
    let resp = http
        .request(
            &format!("{base_url}/api/preloaded"),
            cordis_http::RequestConfig::default(),
        )
        .await
        .expect("GET /api/preloaded through live ntex server");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "hello-late-server");

    // Reload config to replace @cordisjs/server -> old route unmounts, new server mounts it cleanly.
    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: server-v2\n",
            "  name: \"@cordisjs/server\"\n",
            "  config:\n",
            "    host: 127.0.0.1\n",
            "    port: 0\n",
        ),
    )
    .unwrap();
    runtime.include().refresh().await.unwrap();
    runtime.include().settle().await.unwrap();

    let server_v2 = runtime
        .ctx()
        .get_service::<cordis_server::Server>()
        .expect("reloaded @cordisjs/server must provide Server");
    let base_url_v2 = server_v2.public_url();
    let resp_v2 = http
        .request(
            &format!("{base_url_v2}/api/preloaded"),
            cordis_http::RequestConfig::default(),
        )
        .await
        .expect("GET /api/preloaded after @cordisjs/server reload");
    assert_eq!(resp_v2.status, 200);
    assert_eq!(resp_v2.text().await.unwrap(), "hello-late-server");

    http_ctx.fiber().dispose().await.unwrap();
    runtime.shutdown(None).await;
}

#[cfg(all(feature = "server", feature = "http"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preloaded_wasm_http_uses_declarative_http_client_and_honors_allow_loopback() {
    use crate::harness::build_on_event_rpc_calling_wasm;
    use cordis_wasm_host::{HttpRpcRequest, HttpRpcResponse, decode_postcard};

    // 1. Start a local loopback target server that echoes the `x-declarative-client` header.
    let target_ctx = cordis_core::Context::new();
    let target_server = cordis_server::Server::start(
        &target_ctx,
        cordis_server::ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            ..cordis_server::ServerConfig::default()
        },
    )
    .await
    .expect("start loopback echo server");
    target_server
        .get(
            &target_ctx,
            "/echo-header",
            std::sync::Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let hdr = req
                        .headers()
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-declarative-client"))
                        .map(|(_, v)| v.to_owned())
                        .unwrap_or_else(|| "missing".to_owned());
                    Ok(Some(cordis_server::HttpResponseData::text(200, hdr)))
                })
            }),
            cordis_server::RouteOptions::default(),
        )
        .unwrap();
    let target_base_url = target_server.public_url();
    let target_url = format!("{target_base_url}/echo-header");
    let loopback_host = target_base_url.trim_start_matches("http://").to_owned();

    let ws = TempWorkspace::new("late-bind-http");
    let wasm_path = ws.path().join("http_caller.wasm");
    std::fs::write(
        &wasm_path,
        build_on_event_rpc_calling_wasm(cordis_wasm_host::SERVICE_HTTP, "request"),
    )
    .unwrap();
    let manifest = cordis_wasm_host::WasmPluginManifest::new("http-caller")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec![loopback_host]);
    std::fs::write(
        ws.path().join("http_caller.manifest.json"),
        sonic_rs::to_string(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: http\n",
            "  name: \"@cordisjs/http\"\n",
            "  config:\n",
            "    headers:\n",
            "      x-declarative-client: from-config-v1\n",
        ),
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("late-http-test");

    let req_bytes = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: target_url.clone(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(5000),
    })
    .unwrap();

    // 2. With allow_loopback_http = false (default), declarative @cordisjs/http must still deny loopback.
    let denied_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./http_caller.wasm".to_owned()],
        wasm_manifests: vec!["./http_caller.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        allow_loopback_http: false,
        ..WorkerConfig::default()
    };
    let denied_rt = NativeRuntime::boot(&denied_cfg, &logger)
        .await
        .expect("boot with allow_loopback_http=false");
    let denied_handle = denied_rt.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap();
    let denied_err = denied_handle
        .call_event("fetch", req_bytes.clone())
        .await
        .expect_err("loopback must be denied when allow_loopback_http=false");
    assert!(
        denied_err.to_string().contains("loopback")
            && denied_err.to_string().contains("ssrf protection denied"),
        "expected loopback SSRF denial, got: {denied_err}"
    );
    denied_rt.shutdown(None).await;

    // 3. With allow_loopback_http = true, preloaded --wasm-inject http must transparently use
    //    declarative @cordisjs/http's configured default headers, and pick up reloaded config.
    let allowed_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./http_caller.wasm".to_owned()],
        wasm_manifests: vec!["./http_caller.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        allow_loopback_http: true,
        ..WorkerConfig::default()
    };
    let rt = NativeRuntime::boot(&allowed_cfg, &logger)
        .await
        .expect("boot with allow_loopback_http=true");
    let handle = rt.preloaded_plugins()[0].observer.latest_handle().unwrap();

    let resp_v1_bytes = handle
        .call_event("fetch", req_bytes.clone())
        .await
        .expect("request via declarative @cordisjs/http v1");
    let resp_v1: HttpRpcResponse = decode_postcard(&resp_v1_bytes).unwrap();
    assert_eq!(resp_v1.status, 200);
    assert_eq!(String::from_utf8(resp_v1.body).unwrap(), "from-config-v1");

    // Reload @cordisjs/http with updated headers -> preloaded plugin sees v2 without restarting!
    std::fs::write(
        ws.path().join("cordis.yml"),
        concat!(
            "- id: http\n",
            "  name: \"@cordisjs/http\"\n",
            "  config:\n",
            "    headers:\n",
            "      x-declarative-client: from-config-v2\n",
        ),
    )
    .unwrap();
    rt.include().refresh().await.unwrap();
    rt.include().settle().await.unwrap();

    let resp_v2_bytes = handle
        .call_event("fetch", req_bytes.clone())
        .await
        .expect("request via reloaded @cordisjs/http v2");
    let resp_v2: HttpRpcResponse = decode_postcard(&resp_v2_bytes).unwrap();
    assert_eq!(resp_v2.status, 200);
    assert_eq!(String::from_utf8(resp_v2.body).unwrap(), "from-config-v2");

    // Remove @cordisjs/http -> late-binding bridge cleanly restores fallback client (no custom header).
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();
    rt.include().refresh().await.unwrap();
    rt.include().settle().await.unwrap();

    let resp_fallback_bytes = handle
        .call_event("fetch", req_bytes)
        .await
        .expect("request after @cordisjs/http dispose falls back cleanly");
    let resp_fallback: HttpRpcResponse = decode_postcard(&resp_fallback_bytes).unwrap();
    assert_eq!(resp_fallback.status, 200);
    assert_eq!(String::from_utf8(resp_fallback.body).unwrap(), "missing");

    rt.shutdown(None).await;
    target_ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", feature = "http"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_http_bridge_allow_loopback_still_blocks_private_and_metadata_ips() {
    use crate::harness::build_on_event_rpc_calling_wasm;
    use cordis_wasm_host::{HttpRpcRequest, HttpRpcResponse, decode_postcard};

    // Start a local loopback target server to confirm 127.0.0.1 succeeds when allowed.
    let target_ctx = cordis_core::Context::new();
    let target_server = cordis_server::Server::start(
        &target_ctx,
        cordis_server::ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            ..cordis_server::ServerConfig::default()
        },
    )
    .await
    .expect("start loopback target server");
    target_server
        .get(
            &target_ctx,
            "/ping",
            std::sync::Arc::new(|_req, _res, _next| {
                Box::pin(async move { Ok(Some(cordis_server::HttpResponseData::text(200, "ok"))) })
            }),
            cordis_server::RouteOptions::default(),
        )
        .unwrap();
    let target_base_url = target_server.public_url();
    let loopback_url = format!("{target_base_url}/ping");
    let loopback_host = target_base_url.trim_start_matches("http://").to_owned();

    let ws = TempWorkspace::new("http-loopback-ssrf");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();
    std::fs::write(
        ws.path().join("http_caller.wasm"),
        build_on_event_rpc_calling_wasm(cordis_wasm_host::SERVICE_HTTP, "request"),
    )
    .unwrap();
    // Explicitly allowlist loopback, RFC 1918 private, and cloud metadata hosts in the manifest
    // so only SSRF IP policy governs whether each request is permitted.
    let manifest = cordis_wasm_host::WasmPluginManifest::new("http-loopback-ssrf-caller")
        .with_inject(vec!["http".to_owned()])
        .with_allowed_outbound_hosts(vec![
            loopback_host,
            "10.0.0.1".to_owned(),
            "169.254.169.254".to_owned(),
        ]);
    std::fs::write(
        ws.path().join("http_caller.manifest.json"),
        sonic_rs::to_string(&manifest).unwrap(),
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("http-loopback-ssrf");

    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./http_caller.wasm".to_owned()],
        wasm_manifests: vec!["./http_caller.manifest.json".to_owned()],
        wasm_inject: vec!["http".to_owned()],
        allow_unsigned_wasm: true,
        allow_loopback_http: true,
        ..WorkerConfig::default()
    };
    let rt = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot with allow_loopback_http=true");
    let handle = rt.preloaded_plugins()[0].observer.latest_handle().unwrap();

    // 1. Loopback target (127.0.0.1) passes under allow_loopback_http=true.
    let loopback_req = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: loopback_url,
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(5000),
    })
    .unwrap();
    let loopback_resp_bytes = handle
        .call_event("fetch", loopback_req)
        .await
        .expect("loopback request should succeed when allow_loopback_http=true");
    let loopback_resp: HttpRpcResponse = decode_postcard(&loopback_resp_bytes).unwrap();
    assert_eq!(loopback_resp.status, 200);
    assert_eq!(String::from_utf8(loopback_resp.body).unwrap(), "ok");

    // 2. RFC 1918 private IP (10.0.0.0/8) remains blocked by SSRF protection.
    let private_req = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "http://10.0.0.1/".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(1000),
    })
    .unwrap();
    let private_err = handle
        .call_event("fetch", private_req)
        .await
        .expect_err("10.0.0.1 must remain blocked under allow_loopback_http=true");
    assert!(
        private_err.to_string().contains("ssrf protection denied")
            && private_err.to_string().contains("private"),
        "expected private-IP SSRF denial for 10.0.0.1, got: {private_err}"
    );

    // 3. Link-local / cloud metadata IP (169.254.169.254) remains blocked by SSRF protection.
    let metadata_req = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "http://169.254.169.254/latest/meta-data/".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(1000),
    })
    .unwrap();
    let metadata_err = handle
        .call_event("fetch", metadata_req)
        .await
        .expect_err("169.254.169.254 must remain blocked under allow_loopback_http=true");
    assert!(
        metadata_err.to_string().contains("ssrf protection denied")
            && metadata_err.to_string().contains("link-local"),
        "expected link-local SSRF denial for 169.254.169.254, got: {metadata_err}"
    );

    rt.shutdown(None).await;
    target_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_logger_bridge_enforces_host_attribution_and_forwards_structured_fields() {
    use crate::harness::build_on_event_rpc_calling_wasm;
    use cordis_logger::{LogValue, LoggerType};
    use cordis_wasm_host::{LogRpcLevel, LogRpcRequest, SERVICE_LOGGER, WasmPluginManifest};

    let ws = TempWorkspace::new("cli-logger-attribution");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();
    std::fs::write(
        ws.path().join("logger_fields.wasm"),
        build_on_event_rpc_calling_wasm(SERVICE_LOGGER, "log"),
    )
    .unwrap();
    let manifest = WasmPluginManifest::new("verified-logger-plugin")
        .with_inject(vec![SERVICE_LOGGER.to_owned()]);
    std::fs::write(
        ws.path().join("logger_fields.manifest.json"),
        sonic_rs::to_string(&manifest).unwrap(),
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("cli-logger-test");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./logger_fields.wasm".to_owned()],
        wasm_manifests: vec!["./logger_fields.manifest.json".to_owned()],
        wasm_inject: vec![SERVICE_LOGGER.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let rt = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("logger plugin should boot");
    let handle = rt.preloaded_plugins()[0].observer.latest_handle().unwrap();

    // 1. Plugin attempting to spoof target and "plugin" field with structured entry.fields.
    let forged_req = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Warn,
        target: "forged-target".to_owned(),
        message: "structured-cli-log".to_owned(),
        fields: vec![
            ("plugin".to_owned(), "forged-plugin".to_owned()),
            ("request_id".to_owned(), "req-99".to_owned()),
            ("tier".to_owned(), "gold".to_owned()),
        ],
    })
    .unwrap();
    handle
        .call_event("emit", forged_req)
        .await
        .expect("logger#log RPC with fields should succeed");

    // 2. Plugin with empty target omits "guest_target" while preserving fields and host target.
    let empty_target_req = encode_postcard(&LogRpcRequest {
        level: LogRpcLevel::Info,
        target: String::new(),
        message: "empty-target-cli-log".to_owned(),
        fields: vec![("trace_id".to_owned(), "tr-7".to_owned())],
    })
    .unwrap();
    handle
        .call_event("emit", empty_target_req)
        .await
        .expect("logger#log RPC with empty target should succeed");

    let snapshot = logger_svc.buffer_snapshot();
    let forged_msg = LogValue::String("structured-cli-log".to_owned());
    let forged_record = snapshot
        .iter()
        .find(|r| r.args.as_slice() == std::slice::from_ref(&forged_msg))
        .expect("expected structured-cli-log record");
    assert_eq!(forged_record.kind, LoggerType::Warn);
    assert_eq!(forged_record.name.as_ref(), "verified-logger-plugin");
    assert_eq!(
        forged_record.bindings.get("plugin"),
        Some(&LogValue::String("verified-logger-plugin".to_owned()))
    );
    assert_eq!(
        forged_record.bindings.get("guest_target"),
        Some(&LogValue::String("forged-target".to_owned()))
    );
    assert_eq!(
        forged_record.bindings.get("request_id"),
        Some(&LogValue::String("req-99".to_owned()))
    );
    assert_eq!(
        forged_record.bindings.get("tier"),
        Some(&LogValue::String("gold".to_owned()))
    );

    let empty_msg = LogValue::String("empty-target-cli-log".to_owned());
    let empty_record = snapshot
        .iter()
        .find(|r| r.args.as_slice() == std::slice::from_ref(&empty_msg))
        .expect("expected empty-target-cli-log record");
    assert_eq!(empty_record.kind, LoggerType::Info);
    assert_eq!(empty_record.name.as_ref(), "verified-logger-plugin");
    assert_eq!(
        empty_record.bindings.get("plugin"),
        Some(&LogValue::String("verified-logger-plugin".to_owned()))
    );
    assert!(!empty_record.bindings.contains_key("guest_target"));
    assert_eq!(
        empty_record.bindings.get("trace_id"),
        Some(&LogValue::String("tr-7".to_owned()))
    );

    rt.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_kv_bridge_enforces_allowed_kv_stores_and_persists_entries() {
    use crate::harness::build_on_event_rpc_calling_wasm;
    use cordis_wasm_host::{
        KvGetRequest, KvGetResponse, KvSetRequest, SERVICE_KV, WasmPluginManifest, decode_postcard,
    };

    let ws = TempWorkspace::new("cli-kv-bridge");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();
    std::fs::write(
        ws.path().join("kv_set.wasm"),
        build_on_event_rpc_calling_wasm(SERVICE_KV, "set"),
    )
    .unwrap();
    std::fs::write(
        ws.path().join("kv_get.wasm"),
        build_on_event_rpc_calling_wasm(SERVICE_KV, "get"),
    )
    .unwrap();

    let set_manifest = WasmPluginManifest::new("kv-writer")
        .with_inject(vec![SERVICE_KV.to_owned()])
        .with_allowed_kv_stores(vec!["app_cache".to_owned()]);
    let get_manifest = WasmPluginManifest::new("kv-reader")
        .with_inject(vec![SERVICE_KV.to_owned()])
        .with_allowed_kv_stores(vec!["app_cache".to_owned()]);
    std::fs::write(
        ws.path().join("kv_set.manifest.json"),
        sonic_rs::to_string(&set_manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(
        ws.path().join("kv_get.manifest.json"),
        sonic_rs::to_string(&get_manifest).unwrap(),
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("cli-kv-test");

    // 1. Granted store succeeds for set + get; ungranted store fails closed.
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./kv_set.wasm".to_owned(), "./kv_get.wasm".to_owned()],
        wasm_manifests: vec![
            "./kv_set.manifest.json".to_owned(),
            "./kv_get.manifest.json".to_owned(),
        ],
        wasm_inject: vec![SERVICE_KV.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let rt = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("KV plugins should boot");
    let writer = rt.preloaded_plugins()[0].observer.latest_handle().unwrap();
    let reader = rt.preloaded_plugins()[1].observer.latest_handle().unwrap();

    let set_ok = encode_postcard(&KvSetRequest {
        store: "app_cache".to_owned(),
        key: "greeting".to_owned(),
        value: b"hello-kv".to_vec(),
    })
    .unwrap();
    writer
        .call_event("write", set_ok)
        .await
        .expect("kv#set on granted store should succeed");

    let get_ok = encode_postcard(&KvGetRequest {
        store: "app_cache".to_owned(),
        key: "greeting".to_owned(),
    })
    .unwrap();
    let get_bytes = reader
        .call_event("read", get_ok)
        .await
        .expect("kv#get on granted store should succeed");
    let get_resp: KvGetResponse = decode_postcard(&get_bytes).unwrap();
    assert_eq!(get_resp.value, Some(b"hello-kv".to_vec()));

    let set_denied = encode_postcard(&KvSetRequest {
        store: "secret_store".to_owned(),
        key: "k".to_owned(),
        value: b"v".to_vec(),
    })
    .unwrap();
    let set_err = writer
        .call_event("write", set_denied)
        .await
        .expect_err("kv#set on ungranted store must be denied");
    assert!(
        set_err.to_string().contains("capability denied")
            && set_err.to_string().contains("allowed_kv_stores"),
        "expected allowed_kv_stores denial, got: {set_err}"
    );
    rt.shutdown(None).await;

    // 2. Deny-by-default when manifest omits allowed_kv_stores.
    let no_grant_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./kv_get.wasm".to_owned()],
        wasm_inject: vec![SERVICE_KV.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let no_grant_rt = NativeRuntime::boot(&no_grant_cfg, &logger)
        .await
        .expect("plugin without allowed_kv_stores should still boot");
    let no_grant_reader = no_grant_rt.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap();
    let denied_get = encode_postcard(&KvGetRequest {
        store: "app_cache".to_owned(),
        key: "greeting".to_owned(),
    })
    .unwrap();
    let denied_err = no_grant_reader
        .call_event("read", denied_get)
        .await
        .expect_err("kv#get without allowed_kv_stores must fail closed");
    assert!(
        denied_err.to_string().contains("capability denied")
            && denied_err.to_string().contains("allowed_kv_stores"),
        "expected deny-by-default allowed_kv_stores error, got: {denied_err}"
    );
    no_grant_rt.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_variables_bridge_enforces_allowed_variables_with_env_map_and_process_env() {
    use crate::harness::build_on_event_rpc_calling_wasm;
    use cordis_wasm_host::{
        SERVICE_VARIABLES, ServerRouteRegistry, VariableGetRequest, VariableGetResponse,
        WasmPluginManifest, decode_postcard,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    let ws = TempWorkspace::new("cli-variables-bridge");
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();
    std::fs::write(
        ws.path().join("vars_get.wasm"),
        build_on_event_rpc_calling_wasm(SERVICE_VARIABLES, "get"),
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("cli-vars-test");

    // 1. Explicit env_map populates VariablesStore; granted key succeeds and ungranted fails closed.
    let map_manifest = WasmPluginManifest::new("vars-map-reader")
        .with_inject(vec![SERVICE_VARIABLES.to_owned()])
        .with_allowed_variables(vec!["APP_STAGE".to_owned()]);
    std::fs::write(
        ws.path().join("vars_map.manifest.json"),
        sonic_rs::to_string(&map_manifest).unwrap(),
    )
    .unwrap();

    let env_map = BTreeMap::from([
        ("APP_STAGE".to_owned(), "staging".to_owned()),
        ("SECRET_TOKEN".to_owned(), "do-not-leak".to_owned()),
    ]);
    let map_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./vars_get.wasm".to_owned()],
        wasm_manifests: vec!["./vars_map.manifest.json".to_owned()],
        wasm_inject: vec![SERVICE_VARIABLES.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let map_rt = NativeRuntime::boot_with_options(&map_cfg, &logger, Some(&env_map), &[])
        .await
        .expect("variables plugin with env_map should boot");
    let map_handle = map_rt.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap();

    let ok_req = encode_postcard(&VariableGetRequest {
        key: "APP_STAGE".to_owned(),
    })
    .unwrap();
    let ok_bytes = map_handle
        .call_event("read", ok_req)
        .await
        .expect("variables#get on granted key should succeed");
    let ok_resp: VariableGetResponse = decode_postcard(&ok_bytes).unwrap();
    assert_eq!(ok_resp.value.as_deref(), Some("staging"));

    let secret_req = encode_postcard(&VariableGetRequest {
        key: "SECRET_TOKEN".to_owned(),
    })
    .unwrap();
    let secret_err = map_handle
        .call_event("read", secret_req)
        .await
        .expect_err("variables#get on ungranted key must fail closed");
    assert!(
        secret_err.to_string().contains("capability denied")
            && secret_err.to_string().contains("allowed_variables"),
        "expected allowed_variables denial, got: {secret_err}"
    );
    map_rt.shutdown(None).await;

    // 2. Process env fallback when env_map is None (NativeRuntime::boot).
    let proc_manifest = WasmPluginManifest::new("vars-proc-reader")
        .with_inject(vec![SERVICE_VARIABLES.to_owned()])
        .with_allowed_variables(vec!["PATH".to_owned()]);
    std::fs::write(
        ws.path().join("vars_proc.manifest.json"),
        sonic_rs::to_string(&proc_manifest).unwrap(),
    )
    .unwrap();
    let proc_cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        wasm_plugins: vec!["./vars_get.wasm".to_owned()],
        wasm_manifests: vec!["./vars_proc.manifest.json".to_owned()],
        wasm_inject: vec![SERVICE_VARIABLES.to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let proc_rt = NativeRuntime::boot(&proc_cfg, &logger)
        .await
        .expect("variables plugin with process env fallback should boot");
    let proc_handle = proc_rt.preloaded_plugins()[0]
        .observer
        .latest_handle()
        .unwrap();

    let path_req = encode_postcard(&VariableGetRequest {
        key: "PATH".to_owned(),
    })
    .unwrap();
    let path_bytes = proc_handle
        .call_event("read", path_req)
        .await
        .expect("variables#get on granted PATH should succeed via process env fallback");
    let path_resp: VariableGetResponse = decode_postcard(&path_bytes).unwrap();
    assert!(
        path_resp.value.as_deref().is_some_and(|v| !v.is_empty()),
        "expected non-empty PATH from process env fallback"
    );

    let ungranted_req = encode_postcard(&VariableGetRequest {
        key: "UNGRANTED_SECRET".to_owned(),
    })
    .unwrap();
    let ungranted_err = proc_handle
        .call_event("read", ungranted_req)
        .await
        .expect_err("ungranted variable must fail closed under process env fallback");
    assert!(
        ungranted_err.to_string().contains("capability denied")
            && ungranted_err.to_string().contains("allowed_variables"),
        "expected allowed_variables denial under process env fallback, got: {ungranted_err}"
    );
    proc_rt.shutdown(None).await;

    // 3. WasmRpcBridges read-only accessors point to the live stores backing SERVICE_KV and SERVICE_VARIABLES.
    let direct_ctx = cordis_core::Context::new();
    let bridges = cordis_cli::builtin_registry::register_wasm_rpc_bridges(
        &direct_ctx,
        &logger,
        &[],
        Some(Arc::new(env_map)),
        &[],
        false,
        ServerRouteRegistry::new(),
    )
    .expect("register_wasm_rpc_bridges should succeed");
    assert_eq!(
        bridges.variables_store().get(None, "APP_STAGE").as_deref(),
        Some("staging")
    );
    let kv_svc = direct_ctx
        .get_named::<cordis_wasm_host::WasmRpcService>(cordis_wasm_host::SERVICE_KV)
        .expect("SERVICE_KV should be registered on ctx");
    kv_svc
        .call_with_context(
            &cordis_wasm_host::WasmRpcCallerContext::host(),
            "set",
            encode_postcard(&cordis_wasm_host::KvSetRequest {
                store: "inspect".to_owned(),
                key: "k".to_owned(),
                value: b"v".to_vec(),
            })
            .unwrap(),
        )
        .await
        .expect("host kv#set RPC should succeed");
    assert_eq!(bridges.kv_store().get("inspect", "k"), Some(b"v".to_vec()));

    bridges.variables_store().set("RUNTIME_VAR", "live");
    let vars_svc = direct_ctx
        .get_named::<cordis_wasm_host::WasmRpcService>(SERVICE_VARIABLES)
        .expect("SERVICE_VARIABLES should be registered on ctx");
    let live_bytes = vars_svc
        .call_with_context(
            &cordis_wasm_host::WasmRpcCallerContext::host(),
            "get",
            encode_postcard(&VariableGetRequest {
                key: "RUNTIME_VAR".to_owned(),
            })
            .unwrap(),
        )
        .await
        .expect("host variables#get RPC should read live store update");
    let live_resp: VariableGetResponse = decode_postcard(&live_bytes).unwrap();
    assert_eq!(live_resp.value.as_deref(), Some("live"));
    bridges.dispose();
    direct_ctx.fiber().dispose().await.unwrap();
}
