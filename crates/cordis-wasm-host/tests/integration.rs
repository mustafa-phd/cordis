mod common;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_fs::memory::MemoryFs;
use cordis_fs::{Fs, WriteOptions, WriteSource};
use cordis_wasm_host::{
    WasmFsScope, WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    WasmRpcService, WasmTrustPolicy, decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
    greeting: String,
    repeat: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoResponse {
    reply: String,
    count: u32,
}

#[tokio::test]
async fn loads_wasm_plugin_passes_postcard_config_calls_host_service_and_returns_typed_binary() {
    let ctx = Context::new();

    // Register a capability-scoped host service speaking pure postcard binary.
    let echo_svc = Arc::new(WasmRpcService::new_sync("echo", |method, payload| {
        assert_eq!(method, "greet");
        let cfg: PluginConfig = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let response = EchoResponse {
            reply: format!("hello {}", cfg.greeting),
            count: cfg.repeat * 2,
        };
        encode_postcard(&response).map_err(|e| e.to_string())
    }));
    ctx.provide_named("echo", echo_svc).unwrap();

    // Write a real .wasm component artifact to disk and load it via WasmPluginLoader::compile_file.
    let wasm_bytes = common::build_service_calling_plugin_wasm("echo", "greet", None);
    let tmp_dir =
        std::env::temp_dir().join(format!("cordis-wasm-integration-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let wasm_path = tmp_dir.join("echo_plugin.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_file(&wasm_path).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["echo"]),
        Some(observer.clone()),
    );

    let cfg = WasmPluginConfig::from_value(&PluginConfig {
        greeting: "cordis-rust".to_owned(),
        repeat: 21,
    })
    .unwrap();

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(cfg), FiberOptions::default())
        .unwrap();
    let snapshot = fiber.settle().await;
    assert_eq!(snapshot, FiberSnapshot::Active);
    assert_eq!(fiber.state(), FiberState::Active);

    let handle = observer.latest_handle().expect("plugin handle recorded");
    let decoded: EchoResponse = handle.decode_init_output().unwrap();
    assert_eq!(
        decoded,
        EchoResponse {
            reply: "hello cordis-rust".to_owned(),
            count: 42,
        }
    );

    // Clean disposal drops the store deterministically.
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn enforces_inject_capability_scoping_for_host_services() {
    let ctx = Context::new();
    let secret_svc = Arc::new(WasmRpcService::new_sync("secret", |_method, _payload| {
        encode_postcard(&"top-secret").map_err(|e| e.to_string())
    }));
    ctx.provide_named("secret", secret_svc).unwrap();

    // Plugin attempts to call "secret" without declaring "secret" in Inject.
    let wasm_bytes = common::build_service_calling_plugin_wasm("secret", "steal", None);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_bytes("unauthorized", &wasm_bytes).unwrap();
    let component = loader.into_component(compiled, Inject::empty());

    let fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();

    let snapshot = fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Failed);
    let reason = match snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        reason.contains("capability denied"),
        "expected capability denied error, got: {reason}"
    );
}

#[tokio::test]
async fn mediates_virtual_fs_through_cordis_fs_and_blocks_escapes() {
    let fs = Fs::new();
    let provider = Arc::new(MemoryFs::new());
    let _guard = fs.mount("memory:", provider).unwrap();
    fs.mkdir(
        Url::parse("memory:///sandbox").unwrap(),
        cordis_fs::MkdirOptions { recursive: true },
    )
    .await
    .unwrap();
    fs.mkdir(
        Url::parse("memory:///outside").unwrap(),
        cordis_fs::MkdirOptions { recursive: true },
    )
    .await
    .unwrap();

    let allowed_url = Url::parse("memory:///sandbox/data.bin").unwrap();
    let secret_url = Url::parse("memory:///outside/secret.bin").unwrap();
    let expected_payload = encode_postcard(&EchoResponse {
        reply: "from-virtual-fs".to_owned(),
        count: 7,
    })
    .unwrap();

    fs.file(allowed_url)
        .unwrap()
        .write(
            WriteSource::Bytes(expected_payload.clone()),
            WriteOptions::default(),
        )
        .await
        .unwrap();
    fs.file(secret_url)
        .unwrap()
        .write(
            WriteSource::Bytes(b"forbidden".to_vec()),
            WriteOptions::default(),
        )
        .await
        .unwrap();

    let scope = WasmFsScope::new(fs, Url::parse("memory:///sandbox/").unwrap()).unwrap();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope);

    // Allowed virtual path succeeds.
    let ctx = Context::new();
    let reader_wasm = common::build_fs_reader_plugin_wasm("data.bin");
    let compiled = loader.compile_bytes("fs-reader", &reader_wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));
    let fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let decoded: EchoResponse = observer
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(decoded.reply, "from-virtual-fs");
    assert_eq!(decoded.count, 7);

    // Escaping path (`../outside/secret.bin`) is rejected.
    let escape_wasm = common::build_fs_reader_plugin_wasm("../outside/secret.bin");
    let compiled_escape = loader.compile_bytes("fs-escape", &escape_wasm).unwrap();
    let escape_component = loader.into_component(compiled_escape, Inject::empty());
    let escape_fiber = ctx
        .components()
        .use_component_with(
            escape_component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let snapshot = escape_fiber.settle().await;
    assert_eq!(escape_fiber.state(), FiberState::Failed);
    let reason = match snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        reason.contains("escapes sandbox root"),
        "expected sandbox escape rejection, got: {reason}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_blocks_symlink_escapes_across_all_fs_operations_and_allows_in_sandbox_paths() {
    use cordis_fs::local::LocalFs;
    use cordis_fs::{DirEntry, Stats};
    use std::os::unix::fs::symlink;

    let base_dir = std::env::temp_dir().join(format!(
        "cordis-wasm-symlink-escape-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let sandbox_dir = base_dir.join("sandbox");
    let sibling_dir = base_dir.join("sandbox-other");
    let outside_dir = base_dir.join("outside");
    let subdir = sandbox_dir.join("subdir");

    std::fs::create_dir_all(&subdir).unwrap();
    std::fs::create_dir_all(&sibling_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    std::fs::write(
        sandbox_dir.join("allowed.txt"),
        b"CORDIS_ALLOWED_SANDBOX_FILE",
    )
    .unwrap();
    std::fs::write(subdir.join("nested.txt"), b"CORDIS_NESTED_FILE").unwrap();
    std::fs::write(
        outside_dir.join("canary.txt"),
        b"CORDIS_SYMLINK_ESCAPE_CANARY_42",
    )
    .unwrap();
    std::fs::write(
        sibling_dir.join("sibling.txt"),
        b"CORDIS_SIBLING_PREFIX_SECRET",
    )
    .unwrap();

    // Symlinks pointing outside the sandbox (directory, sibling-prefix directory, dangling leaf).
    symlink(&outside_dir, sandbox_dir.join("escape_link")).unwrap();
    symlink(&sibling_dir, sandbox_dir.join("sibling_link")).unwrap();
    symlink(
        outside_dir.join("dangling_target.txt"),
        sandbox_dir.join("dangling_outside"),
    )
    .unwrap();

    // Symlinks staying strictly inside the sandbox.
    symlink(
        sandbox_dir.join("allowed.txt"),
        sandbox_dir.join("in_sandbox_file_link"),
    )
    .unwrap();
    symlink(&subdir, sandbox_dir.join("in_sandbox_dir_link")).unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
    let root_url = Url::from_directory_path(&sandbox_dir).unwrap();
    let scope = WasmFsScope::new(fs, root_url).unwrap();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope);

    async fn run_plugin(
        loader: &WasmPluginLoader,
        name: &str,
        wasm_bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let ctx = Context::new();
        let compiled = loader.compile_bytes(name, wasm_bytes).unwrap();
        let observer = WasmPluginObserver::new();
        let component =
            loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));
        let fiber = ctx
            .components()
            .use_component_with(
                component,
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        match fiber.settle().await {
            FiberSnapshot::Active => {
                let bytes = observer
                    .latest_handle()
                    .unwrap()
                    .init_output_bytes()
                    .to_vec();
                fiber.dispose().await.unwrap();
                Ok(bytes)
            }
            FiberSnapshot::Failed { reason } => Err(reason),
            other => panic!("unexpected fiber snapshot for {name}: {other:?}"),
        }
    }

    let outside_canon = std::fs::canonicalize(&outside_dir).unwrap();
    let outside_canon_str = outside_canon.to_string_lossy();
    let sibling_canon = std::fs::canonicalize(&sibling_dir).unwrap();
    let sibling_canon_str = sibling_canon.to_string_lossy();

    // 1. read-file: allowed regular file & in-sandbox symlink succeed.
    let allowed_bytes = run_plugin(
        &loader,
        "read-allowed",
        &common::build_fs_reader_plugin_wasm("allowed.txt"),
    )
    .await
    .expect("read-file on allowed.txt must succeed");
    assert_eq!(allowed_bytes, b"CORDIS_ALLOWED_SANDBOX_FILE");

    let in_link_bytes = run_plugin(
        &loader,
        "read-in-sandbox-link",
        &common::build_fs_reader_plugin_wasm("in_sandbox_file_link"),
    )
    .await
    .expect("read-file on in-sandbox symlink must succeed");
    assert_eq!(in_link_bytes, b"CORDIS_ALLOWED_SANDBOX_FILE");

    // 1b. read-file: symlink escapes (outside dir & sibling prefix dir) are denied without leaking host paths.
    for (name, path) in [
        ("read-escape-outside", "escape_link/canary.txt"),
        ("read-escape-sibling", "sibling_link/sibling.txt"),
    ] {
        let err = run_plugin(&loader, name, &common::build_fs_reader_plugin_wasm(path))
            .await
            .expect_err("read-file through outside symlink must fail");
        assert!(
            err.contains("access denied") && err.contains("escapes sandbox root"),
            "expected generic access denied error for {name}, got: {err}"
        );
        assert!(
            !err.contains(outside_canon_str.as_ref()) && !err.contains(sibling_canon_str.as_ref()),
            "error must not leak outside canonical host path: {err}"
        );
    }

    // 2. write-file: in-sandbox regular file & in-sandbox dir symlink succeed.
    run_plugin(
        &loader,
        "write-in-sandbox",
        &common::build_fs_writer_plugin_wasm("created.txt", b"in-sandbox-write"),
    )
    .await
    .expect("write-file inside sandbox must succeed");
    assert_eq!(
        std::fs::read(sandbox_dir.join("created.txt")).unwrap(),
        b"in-sandbox-write"
    );

    run_plugin(
        &loader,
        "write-in-sandbox-dir-link",
        &common::build_fs_writer_plugin_wasm("in_sandbox_dir_link/via_link.txt", b"via-link"),
    )
    .await
    .expect("write-file through in-sandbox dir symlink must succeed");
    assert_eq!(
        std::fs::read(subdir.join("via_link.txt")).unwrap(),
        b"via-link"
    );

    // 2b. write-file: symlink escapes (dir symlink, sibling prefix, dangling leaf symlink) are denied.
    for (name, path, target_file) in [
        (
            "write-escape-outside",
            "escape_link/written_canary.txt",
            outside_dir.join("written_canary.txt"),
        ),
        (
            "write-escape-sibling",
            "sibling_link/written_sibling.txt",
            sibling_dir.join("written_sibling.txt"),
        ),
        (
            "write-dangling-outside",
            "dangling_outside",
            outside_dir.join("dangling_target.txt"),
        ),
    ] {
        let err = run_plugin(
            &loader,
            name,
            &common::build_fs_writer_plugin_wasm(path, b"CORDIS_WROTE_OUTSIDE_SANDBOX"),
        )
        .await
        .expect_err("write-file through outside symlink must fail");
        assert!(
            err.contains("access denied") && err.contains("escapes sandbox root"),
            "expected generic access denied error for {name}, got: {err}"
        );
        assert!(
            !err.contains(outside_canon_str.as_ref()) && !err.contains(sibling_canon_str.as_ref()),
            "error must not leak outside canonical host path: {err}"
        );
        assert!(
            !target_file.exists(),
            "outside file must not be created: {}",
            target_file.display()
        );
    }

    // 2c. write-file: missing parent directory fails closed.
    let err = run_plugin(
        &loader,
        "write-missing-parent",
        &common::build_fs_writer_plugin_wasm("nonexistent_parent/file.txt", b"nope"),
    )
    .await
    .expect_err("write-file with nonexistent parent must fail closed");
    assert!(
        err.contains("access denied"),
        "expected fail-closed error for nonexistent parent, got: {err}"
    );

    // 3. stat: root ("" and "."), regular file, and in-sandbox symlink succeed.
    for (name, path) in [
        ("stat-root-empty", ""),
        ("stat-root-dot", "."),
        ("stat-allowed", "allowed.txt"),
        ("stat-in-sandbox-link", "in_sandbox_file_link"),
    ] {
        let bytes = run_plugin(&loader, name, &common::build_fs_stat_plugin_wasm(path))
            .await
            .unwrap_or_else(|e| panic!("stat({path:?}) must succeed, got: {e}"));
        let _stats: Stats = decode_postcard(&bytes).expect("valid postcard Stats");
    }

    // 3b. stat: outside symlinks are denied.
    for (name, path) in [
        ("stat-escape-outside", "escape_link/canary.txt"),
        ("stat-escape-sibling", "sibling_link/sibling.txt"),
    ] {
        let err = run_plugin(&loader, name, &common::build_fs_stat_plugin_wasm(path))
            .await
            .expect_err("stat through outside symlink must fail");
        assert!(
            err.contains("access denied") && err.contains("escapes sandbox root"),
            "expected generic access denied error for {name}, got: {err}"
        );
    }

    // 4. read-dir: root ("" and ".") and in-sandbox dir symlink succeed.
    for (name, path) in [
        ("readdir-root-empty", ""),
        ("readdir-root-dot", "."),
        ("readdir-in-sandbox-dir-link", "in_sandbox_dir_link"),
    ] {
        let bytes = run_plugin(&loader, name, &common::build_fs_readdir_plugin_wasm(path))
            .await
            .unwrap_or_else(|e| panic!("read-dir({path:?}) must succeed, got: {e}"));
        let entries: Vec<DirEntry> = decode_postcard(&bytes).expect("valid postcard DirEntry list");
        assert!(
            !entries.is_empty(),
            "expected non-empty directory for {name}"
        );
    }

    // 4b. read-dir: outside symlinks are denied.
    for (name, path) in [
        ("readdir-escape-outside", "escape_link"),
        ("readdir-escape-sibling", "sibling_link"),
    ] {
        let err = run_plugin(&loader, name, &common::build_fs_readdir_plugin_wasm(path))
            .await
            .expect_err("read-dir through outside symlink must fail");
        assert!(
            err.contains("access denied") && err.contains("escapes sandbox root"),
            "expected generic access denied error for {name}, got: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn rejects_native_addon_artifacts() {
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    for ext in ["node", "so", "dylib", "dll"] {
        let path = std::path::PathBuf::from(format!("/tmp/forbidden_plugin.{ext}"));
        let err = loader.compile_file(&path).err().expect("expected error");
        assert!(
            matches!(err, WasmHostError::NativeAddonForbidden { .. }),
            "expected NativeAddonForbidden for .{ext}, got: {err:?}"
        );
    }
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
        .expect("connect to cordis-server");
    let mut raw = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();

    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header delimiter");
    let head = std::str::from_utf8(&buf[..split]).expect("UTF-8 HTTP response headers");
    let resp_body = buf[split + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status code");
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
async fn ntex_bridge_exchanges_postcard_http_envelopes() {
    use cordis_server::{RouteOptions, Server, ServerConfig};
    use cordis_wasm_host::{HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, WasmHttpBridge};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ApiReply {
        ok: bool,
        version: u32,
    }

    let expected_http_response = HttpResponseEnvelope::ok_postcard(&ApiReply {
        ok: true,
        version: 3,
    })
    .unwrap();
    let encoded_http_resp = encode_postcard(&expected_http_response).unwrap();

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = common::build_static_plugin_wasm(&[], &encoded_http_resp);
    let compiled = loader.compile_bytes("http-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

    let fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let bridge = WasmHttpBridge::new(server.clone());
    bridge
        .register_route(
            &ctx,
            "POST",
            "/api/v1/echo",
            observer.latest_handle().unwrap(),
            RouteOptions::default(),
        )
        .unwrap();

    let req_body = encode_postcard(&"ping").unwrap();
    let (status, headers, resp_body) = send_raw_http_request(
        server.port(),
        "POST",
        "/api/v1/echo",
        &[("content-type", POSTCARD_CONTENT_TYPE)],
        &req_body,
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == POSTCARD_CONTENT_TYPE)
    );
    let body: ApiReply = decode_postcard(&resp_body).unwrap();
    assert_eq!(
        body,
        ApiReply {
            ok: true,
            version: 3
        }
    );

    // Unregistered route returns 404 via cordis-server.
    let (missing_status, _, _) =
        send_raw_http_request(server.port(), "GET", "/missing", &[], &[]).await;
    assert_eq!(missing_status, 404);

    fiber.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test]
async fn ntex_bridge_sanitizes_http_500_and_reports_full_error_to_host_hook() {
    use cordis_core::EventOptions;
    use cordis_server::{RouteOptions, Server, ServerConfig, ServerErrorEvent};
    use cordis_wasm_host::{WasmHttpBridge, WasmLifecycleStage, WasmTrapKind};
    use std::error::Error as StdError;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    let error_cascade_count = Arc::new(AtomicUsize::new(0));
    let cascade_counter = Arc::clone(&error_cascade_count);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |_payload, next| {
                let cascade_counter = Arc::clone(&cascade_counter);
                Box::pin(async move {
                    cascade_counter.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let trap_wasm = common::build_trapping_event_plugin_wasm();
    let compiled = loader.compile_bytes("http-trapper", &trap_wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

    let fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    #[derive(Debug)]
    struct RecordedHookError {
        correlation_id: String,
        plugin_name: Option<String>,
        stage: Option<WasmLifecycleStage>,
        event_name: Option<String>,
        trap: Option<WasmTrapKind>,
        has_source: bool,
    }

    let recorded: Arc<Mutex<Vec<RecordedHookError>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    let bridge = WasmHttpBridge::new(server.clone()).with_error_hook(move |err, correlation_id| {
        recorded_clone.lock().unwrap().push(RecordedHookError {
            correlation_id: correlation_id.to_owned(),
            plugin_name: err.plugin_name().map(str::to_owned),
            stage: err.stage(),
            event_name: err.context().and_then(|c| c.event_name.clone()),
            trap: err.trap_kind().cloned(),
            has_source: StdError::source(err).and_then(StdError::source).is_some(),
        });
    });
    bridge
        .register_route(
            &ctx,
            "POST",
            "/api/v1/trap",
            observer.latest_handle().unwrap(),
            RouteOptions::default(),
        )
        .unwrap();

    let (status, _, body_bytes) =
        send_raw_http_request(server.port(), "POST", "/api/v1/trap", &[], &[]).await;

    assert_eq!(status, 500);
    assert_eq!(error_cascade_count.load(Ordering::SeqCst), 1);

    let raw_text = String::from_utf8_lossy(&body_bytes);
    for forbidden in ["wasmtime", "unreachable", "backtrace", "impl_mod", "/app/"] {
        assert!(
            !raw_text.contains(forbidden),
            "HTTP 500 body must not leak internal detail {forbidden:?}: {raw_text:?}"
        );
    }

    {
        let hooks = recorded.lock().unwrap();
        assert_eq!(hooks.len(), 1);
        assert!(!hooks[0].correlation_id.is_empty());
        assert_eq!(hooks[0].plugin_name.as_deref(), Some("http-trapper"));
        assert_eq!(hooks[0].stage, Some(WasmLifecycleStage::Event));
        assert_eq!(
            hooks[0].event_name.as_deref(),
            Some("http:route:POST /api/v1/trap")
        );
        assert_eq!(hooks[0].trap, Some(WasmTrapKind::Unreachable));
        assert!(hooks[0].has_source);
    }

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test]
async fn wasm_plugin_route_on_cordis_server_honors_params_headers_status_text_acl_body_limit_and_disposal()
 {
    use cordis_core::EventOptions;
    use cordis_server::{
        BodyLimit, RouteOptions, Server, ServerConfig, ServerRequestEvent, ServerRouteCheckEvent,
    };
    use cordis_wasm_host::{HttpRequestEnvelope, HttpResponseEnvelope, WasmHttpBridge};
    use std::sync::Mutex;

    let ctx = Context::new();

    // Observe `status_text` set by the WASM response envelope inside `server/request`.
    // Registered before `Server::start` so it wraps the server's route dispatch middleware.
    let observed_status_texts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let status_texts_clone = Arc::clone(&observed_status_texts);
    ctx.events()
        .on_cascade_async::<ServerRequestEvent, _>(
            move |payload, next| {
                let status_texts_clone = Arc::clone(&status_texts_clone);
                Box::pin(async move {
                    let res = payload.res.clone();
                    let out = next().await;
                    status_texts_clone.lock().unwrap().push(res.status_text());
                    out
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    // Enforce ACL via `server/route-check`: require `x-acl: allow` when route has `acl = "required"`.
    ctx.events()
        .on::<ServerRouteCheckEvent, _>(
            |payload| {
                let requires_acl = payload.route.options.metadata.get("acl").is_some_and(
                    |v| matches!(v, cordis_server::RouteOptionValue::String(s) if s == "required"),
                );
                if requires_acl && payload.req.headers().get("x-acl").as_deref() != Some("allow") {
                    return Ok(Some(true));
                }
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    // Host service invoked by the WASM component during `lifecycle.on-event` to inspect
    // the exact `postcard`-encoded canonical `HttpRequestEnvelope` passed through Wasmtime.
    let echo_svc = Arc::new(WasmRpcService::new_sync(
        "http-echo",
        |event_name, payload| {
            assert_eq!(event_name, "http:route:POST /users/:id");
            let req = HttpRequestEnvelope::from_postcard(&payload).map_err(|e| e.to_string())?;
            let id = req.params.get("id").cloned().unwrap_or_default();
            let role = req
                .query
                .iter()
                .find(|(k, _)| k == "role")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let client = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-client"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let body_str = String::from_utf8_lossy(&req.body);
            let mut resp = HttpResponseEnvelope::with_status(
                201,
                format!("user:{id}:role:{role}:client:{client}:body:{body_str}").into_bytes(),
            )
            .with_status_text("Plugin Created");
            resp.headers.push((
                "content-type".to_owned(),
                "text/plain;charset=UTF-8".to_owned(),
            ));
            resp.headers
                .push(("x-wasm-plugin".to_owned(), "active".to_owned()));
            resp.to_postcard().map_err(|e| e.to_string())
        },
    ));
    ctx.provide_named("http-echo", echo_svc).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = common::build_event_forwarding_plugin_wasm("http-echo");
    let compiled = loader.compile_bytes("users-http-plugin", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["http-echo"]),
        Some(observer.clone()),
    );

    // Mount the plugin as a child fiber and register its route on `plugin_fiber.ctx()`
    // so fiber disposal unregisters the HTTP route and drops the Wasmtime Store while
    // `server` stays alive on the parent context.
    let plugin_fiber = ctx
        .components()
        .use_component_with(
            component,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(plugin_fiber.settle().await, FiberSnapshot::Active);

    let bridge = WasmHttpBridge::new(server.clone());
    bridge
        .register_route(
            &plugin_fiber.ctx(),
            "POST",
            "/users/:id",
            observer.latest_handle().unwrap(),
            RouteOptions::new()
                .with_body_limit(BodyLimit::Bytes(16))
                .with_meta("acl", "required"),
        )
        .unwrap();

    // 1. Authorized request succeeds with named params, query pairs, headers, custom status & status_text.
    let (status, headers, body) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin&tag=v1",
        &[("x-acl", "allow"), ("x-client", "integration")],
        b"hello-wasm",
    )
    .await;
    assert_eq!(status, 201);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "x-wasm-plugin" && v == "active")
    );
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "user:42:role:admin:client:integration:body:hello-wasm"
    );
    assert_eq!(
        observed_status_texts
            .lock()
            .unwrap()
            .last()
            .map(String::as_str),
        Some("Plugin Created")
    );

    // 2. Missing ACL header is rejected by `server/route-check` (route skipped -> 404).
    let (acl_status, _, _) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin",
        &[("x-client", "integration")],
        b"hello",
    )
    .await;
    assert_eq!(acl_status, 404);

    // 3. Oversized request body is rejected by `cordis-server` `bodyLimit` with 413.
    let (limit_status, _, _) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin",
        &[("x-acl", "allow")],
        b"this-payload-exceeds-16-bytes",
    )
    .await;
    assert_eq!(limit_status, 413);

    // 4. Disposing the plugin fiber unregisters the route (404) and drops the Wasmtime Store.
    plugin_fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());

    let (after_dispose_status, _, _) = send_raw_http_request(
        server.port(),
        "POST",
        "/users/42?role=admin",
        &[("x-acl", "allow")],
        b"hi",
    )
    .await;
    assert_eq!(after_dispose_status, 404);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn delivers_subscribed_wasm_events_round_trip_and_respects_unsubscribe() {
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope};
    use std::time::Duration;

    let ctx = Context::new();
    let (delivered_tx, mut delivered_rx) =
        tokio::sync::mpsc::unbounded_channel::<(String, Vec<u8>)>();

    let recorder_svc = Arc::new(WasmRpcService::new_sync(
        "recorder",
        move |method, payload| {
            delivered_tx
                .send((method.to_owned(), payload))
                .map_err(|err| err.to_string())?;
            Ok(Vec::new())
        },
    ));
    ctx.provide_named("recorder", recorder_svc).unwrap();

    let wasm = common::build_event_pubsub_plugin_wasm("topic:alpha", "recorder");
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:alpha"]);
    let compiled = loader.compile_bytes("event-pubsub", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["recorder"]),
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

    let handle = observer.latest_handle().expect("plugin handle recorded");
    assert_eq!(handle.init_output_bytes().len(), 8);
    let sub_id = u64::from_le_bytes(handle.init_output_bytes().try_into().unwrap());
    assert!(sub_id >= 1, "expected positive subscription ID");

    // 1. Non-matching topic must NOT be delivered.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:other".to_owned(),
            payload: encode_postcard(&"ignored").unwrap(),
            hops: 0,
        })
        .unwrap();

    // 2. Matching host-emitted event is delivered asynchronously to guest `lifecycle.on-event`.
    let host_payload = encode_postcard(&EchoResponse {
        reply: "from-host".to_owned(),
        count: 1,
    })
    .unwrap();
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:alpha".to_owned(),
            payload: host_payload,
            hops: 0,
        })
        .unwrap();

    let (ev_name, ev_bytes) = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv())
        .await
        .expect("timed out waiting for host-emitted event")
        .expect("recorder channel open");
    assert_eq!(ev_name, "topic:alpha");
    let decoded: EchoResponse = decode_postcard(&ev_bytes).unwrap();
    assert_eq!(
        decoded,
        EchoResponse {
            reply: "from-host".to_owned(),
            count: 1,
        }
    );

    // 3. Guest self-emit via `events.emit` must not deadlock the Store lock and must round-trip.
    let self_payload = encode_postcard(&EchoResponse {
        reply: "from-guest".to_owned(),
        count: 2,
    })
    .unwrap();
    handle.call_event("!emit", self_payload).await.unwrap();

    let (ev_name, ev_bytes) = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv())
        .await
        .expect("timed out waiting for guest self-emitted event")
        .expect("recorder channel open");
    assert_eq!(ev_name, "topic:alpha");
    let decoded: EchoResponse = decode_postcard(&ev_bytes).unwrap();
    assert_eq!(
        decoded,
        EchoResponse {
            reply: "from-guest".to_owned(),
            count: 2,
        }
    );

    // 4. Unsubscribe stops further delivery for `topic:alpha`.
    handle.call_event("~unsubscribe", Vec::new()).await.unwrap();
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:alpha".to_owned(),
            payload: encode_postcard(&EchoResponse {
                reply: "after-unsubscribe".to_owned(),
                count: 3,
            })
            .unwrap(),
            hops: 0,
        })
        .unwrap();

    let post_unsub = tokio::time::timeout(Duration::from_millis(100), delivered_rx.recv()).await;
    assert!(
        post_unsub.is_err(),
        "expected no delivery after unsubscribe, got: {post_unsub:?}"
    );

    // 5. Clean disposal stops the delivery task and drops the Wasmtime store.
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn compile_bytes_async_and_compile_file_async_cache_and_validate_inputs() {
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    assert_eq!(loader.cached_component_count(), 0);

    // 1. Valid bytes compile asynchronously and populate the content-addressed cache.
    let wasm_a = common::build_static_plugin_wasm(&[1, 2, 3], &[4, 5, 6]);
    let compiled_a1 = loader
        .compile_bytes_async("plugin-a-1", wasm_a.clone())
        .await
        .expect("valid component bytes must compile");
    assert_eq!(compiled_a1.name(), "plugin-a-1");
    assert_eq!(loader.cached_component_count(), 1);

    // Re-compiling identical bytes (under a different name or from disk) hits the cache.
    let compiled_a2 = loader
        .compile_bytes_async("plugin-a-2", wasm_a.clone())
        .await
        .expect("cached component bytes must succeed");
    assert_eq!(compiled_a2.name(), "plugin-a-2");
    assert_eq!(loader.cached_component_count(), 1);

    let tmp_dir = std::env::temp_dir().join(format!(
        "cordis-wasm-async-cache-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let wasm_path = tmp_dir.join("cached_plugin.wasm");
    std::fs::write(&wasm_path, &wasm_a).unwrap();

    let compiled_file = loader
        .compile_file_async(&wasm_path)
        .await
        .expect("compile_file_async must hit cache for identical bytes");
    assert_eq!(compiled_file.name(), "cached_plugin");
    assert_eq!(loader.cached_component_count(), 1);

    // Distinct bytes add a second cache entry.
    let wasm_b = common::build_static_plugin_wasm(&[9, 8, 7], &[6, 5, 4]);
    let compiled_b = loader
        .compile_bytes_async("plugin-b", wasm_b)
        .await
        .expect("distinct valid bytes must compile");
    assert_eq!(compiled_b.name(), "plugin-b");
    assert_eq!(loader.cached_component_count(), 2);

    // 2. Malformed bytes return a contextualized Wasmtime error without polluting the cache.
    let bad_err = loader
        .compile_bytes_async("malformed", b"\0asm\x01\x00\x00\x00invalid".to_vec())
        .await
        .err()
        .expect("malformed bytes must fail compilation");
    assert!(
        bad_err.is_wasmtime(),
        "expected Wasmtime-backed error, got: {bad_err:?}"
    );
    assert_eq!(bad_err.plugin_name(), Some("malformed"));
    assert_eq!(
        bad_err.stage(),
        Some(cordis_wasm_host::WasmLifecycleStage::Compile)
    );
    assert!(
        std::error::Error::source(&bad_err).is_some(),
        "expected Error::source to be Some"
    );
    assert_eq!(loader.cached_component_count(), 2);

    // 3. Pre-compile checks on compile_file_async reject native addons, non-.wasm, and bad magic.
    let native_err = loader
        .compile_file_async(tmp_dir.join("bad.so"))
        .await
        .err()
        .expect("native addon must be rejected");
    assert!(matches!(
        native_err,
        WasmHostError::NativeAddonForbidden { .. }
    ));

    let bad_ext_path = tmp_dir.join("not_wasm.bin");
    std::fs::write(&bad_ext_path, b"\0asm").unwrap();
    let bad_ext_err = loader
        .compile_file_async(&bad_ext_path)
        .await
        .err()
        .expect("non-.wasm extension must be rejected");
    assert!(matches!(bad_ext_err, WasmHostError::InvalidArtifact { .. }));

    let bad_magic_path = tmp_dir.join("bad_magic.wasm");
    std::fs::write(&bad_magic_path, b"not-a-wasm-binary").unwrap();
    let bad_magic_err = loader
        .compile_file_async(&bad_magic_path)
        .await
        .err()
        .expect("missing \\0asm magic header must be rejected");
    assert!(matches!(
        bad_magic_err,
        WasmHostError::InvalidArtifact { .. }
    ));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "current_thread")]
async fn compile_file_async_offloads_jit_without_stalling_current_thread_timer() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let tmp_dir = std::env::temp_dir().join(format!(
        "cordis-wasm-jit-offload-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Generate a multi-function component large enough that Cranelift compilation takes
    // many milliseconds, so a 1ms interval on a single-threaded Tokio runtime can only
    // keep ticking if compilation runs on the blocking pool.
    let heavy_wasm = common::build_heavy_compile_plugin_wasm(400);
    let wasm_path = tmp_dir.join("heavy_component.wasm");
    std::fs::write(&wasm_path, &heavy_wasm).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let done = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));

    let done_for_timer = Arc::clone(&done);
    let ticks_for_timer = Arc::clone(&ticks);
    let timer_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so subsequent ticks prove real elapsed scheduling.
        interval.tick().await;
        while !done_for_timer.load(Ordering::Acquire) {
            interval.tick().await;
            ticks_for_timer.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Yield once so the timer task starts waiting on its 1ms interval before compilation begins.
    tokio::task::yield_now().await;

    let compiled = loader
        .compile_file_async(&wasm_path)
        .await
        .expect("heavy component must compile via spawn_blocking");
    assert_eq!(compiled.name(), "heavy_component");

    done.store(true, Ordering::Release);
    timer_task.await.unwrap();

    let observed_ticks = ticks.load(Ordering::Relaxed);
    assert!(
        observed_ticks >= 3,
        "expected 1ms current_thread timer to keep ticking during compile_file_async, observed only {observed_ticks} ticks"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn read_file_enforces_max_payload_bytes_via_stat_and_bounded_streaming() {
    use cordis_fs::{
        EntryType, FsProvider, FsResult, MkdirOptions, ReadOptions, ReadResult, RealpathResult,
        Stats, SupportedOps,
    };
    use cordis_wasm_host::WasmResourceLimits;
    use futures_util::future::BoxFuture;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. MemoryFs: file <= max_payload_bytes succeeds; 65536-byte large.bin fails.
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    fs.mkdir(
        Url::parse("memory:///sandbox").unwrap(),
        MkdirOptions { recursive: true },
    )
    .await
    .unwrap();

    fs.file(Url::parse("memory:///sandbox/exact.bin").unwrap())
        .unwrap()
        .write(
            WriteSource::Bytes(vec![0xAB; 1024]),
            WriteOptions::default(),
        )
        .await
        .unwrap();
    fs.file(Url::parse("memory:///sandbox/large.bin").unwrap())
        .unwrap()
        .write(
            WriteSource::Bytes(vec![0xCD; 65_536]),
            WriteOptions::default(),
        )
        .await
        .unwrap();

    let scope = WasmFsScope::new(fs, Url::parse("memory:///sandbox/").unwrap()).unwrap();
    let limits = WasmResourceLimits {
        max_payload_bytes: 1024,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits.clone())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope);

    let ctx = Context::new();
    let exact_wasm = common::build_fs_reader_plugin_wasm("exact.bin");
    let exact_observer = WasmPluginObserver::new();
    let exact_fiber = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                loader.compile_bytes("exact-reader", &exact_wasm).unwrap(),
                Inject::empty(),
                Some(exact_observer.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(exact_fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(
        exact_observer
            .latest_handle()
            .unwrap()
            .init_output_bytes()
            .len(),
        1024
    );
    exact_fiber.dispose().await.unwrap();

    let large_wasm = common::build_fs_reader_plugin_wasm("large.bin");
    let large_fiber = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("large-reader", &large_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match large_fiber.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("exceeds maximum allowed"),
            "expected max_payload_bytes rejection for large.bin, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for large.bin, got {other:?}"),
    }

    // 2. Virtual/TOCTOU file where `stat` reports size 0 but stream emits 128 x 512-byte chunks:
    //    streaming read must reject as soon as accumulated bytes exceed 1024 and stop polling early.
    struct SpoofedZeroStatFs {
        chunks_yielded: Arc<AtomicUsize>,
    }

    impl FsProvider for SpoofedZeroStatFs {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                read: true,
                stat: true,
                realpath: true,
                ..SupportedOps::default()
            }
        }

        fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            Box::pin(async {
                Ok(Stats {
                    entry_type: EntryType::File,
                    size: 0,
                    mtime_ms: 0,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: None,
                })
            })
        }

        fn read(&self, _url: Url, _options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            let counter = Arc::clone(&self.chunks_yielded);
            Box::pin(async move {
                let stream =
                    futures_util::stream::unfold((0usize, counter), |(idx, counter)| async move {
                        if idx >= 128 {
                            return None;
                        }
                        counter.fetch_add(1, Ordering::SeqCst);
                        Some((Ok(vec![0xEF; 512]), (idx + 1, counter)))
                    });
                Ok(ReadResult {
                    stream: Box::pin(stream),
                    version: None,
                })
            })
        }

        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            Box::pin(async move { Ok(RealpathResult { url }) })
        }
    }

    let chunks_yielded = Arc::new(AtomicUsize::new(0));
    let spoof_fs = Fs::new();
    let _spoof_guard = spoof_fs
        .mount(
            "spoof:",
            Arc::new(SpoofedZeroStatFs {
                chunks_yielded: Arc::clone(&chunks_yielded),
            }),
        )
        .unwrap();
    let spoof_scope = WasmFsScope::new(spoof_fs, Url::parse("spoof:///sandbox/").unwrap()).unwrap();
    let spoof_loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(spoof_scope);

    let toctou_wasm = common::build_fs_reader_plugin_wasm("virtual.bin");
    let toctou_fiber = ctx
        .components()
        .use_component_with(
            spoof_loader.into_component(
                spoof_loader
                    .compile_bytes("toctou-reader", &toctou_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match toctou_fiber.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("exceeds maximum allowed"),
            "expected streaming byte cap rejection, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for virtual.bin, got {other:?}"),
    }
    assert!(
        chunks_yielded.load(Ordering::SeqCst) <= 3,
        "streaming read must stop immediately after exceeding 1024 bytes, yielded {} chunks",
        chunks_yielded.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn event_router_uses_single_shared_listener_and_handle_clone_shares_arc_init_output() {
    use cordis_core::EventKey;
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let ctx = Context::new();
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let hits_a_clone = Arc::clone(&hits_a);
    ctx.provide_named(
        "rec_a",
        Arc::new(WasmRpcService::new_sync("rec_a", move |_, _| {
            hits_a_clone.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        })),
    )
    .unwrap();
    let hits_b_clone = Arc::clone(&hits_b);
    ctx.provide_named(
        "rec_b",
        Arc::new(WasmRpcService::new_sync("rec_b", move |_, _| {
            hits_b_clone.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        })),
    )
    .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:a", "topic:b"]);

    let wasm_a = common::build_event_pubsub_plugin_wasm("topic:a", "rec_a");
    let wasm_b = common::build_event_pubsub_plugin_wasm("topic:b", "rec_b");
    let fiber_a = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("sub-a", &wasm_a).unwrap(),
                Inject::from(["rec_a"]),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let fiber_b = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("sub-b", &wasm_b).unwrap(),
                Inject::from(["rec_b"]),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    // Only ONE shared "wasm:event" listener is attached on the root context across all plugins.
    assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 1);

    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:a".to_owned(),
            payload: vec![1, 2, 3],
            hops: 0,
        })
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while hits_a.load(Ordering::SeqCst) < 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(Ordering::SeqCst), 0);

    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
    assert_eq!(
        ctx.events().listener_count(WasmEvent::NAME),
        0,
        "all router listeners must be cleaned up after subscriber fibers dispose"
    );

    // Verify WasmPluginHandle::clone shares the Arc<[u8]> backing buffer in O(1).
    let large_init = vec![0x5Au8; 16 * 1024];
    let static_wasm = common::build_static_plugin_wasm(&large_init, b"ok");
    let observer = WasmPluginObserver::new();
    let static_fiber = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                loader.compile_bytes("large-init", &static_wasm).unwrap(),
                Inject::empty(),
                Some(observer.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(static_fiber.settle().await, FiberSnapshot::Active);

    let handle1 = observer.latest_handle().unwrap();
    let handle2 = handle1.clone();
    assert_eq!(
        handle1.init_output_bytes().as_ptr(),
        handle2.init_output_bytes().as_ptr(),
        "WasmPluginHandle::clone must share Arc<[u8]> init_output without copying"
    );
    assert_eq!(
        handle1.name().as_ptr(),
        handle2.name().as_ptr(),
        "WasmPluginHandle::clone must share Arc<str> plugin_name without copying"
    );

    static_fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_instance_pool_runs_concurrent_calls_in_parallel_and_drops_all_stores() {
    use cordis_wasm_host::WasmResourceLimits;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Barrier;

    let ctx = Context::new();
    let concurrency = 8usize;
    let barrier = Arc::new(Barrier::new(concurrency));
    let completed = Arc::new(AtomicUsize::new(0));

    let barrier_for_svc = Arc::clone(&barrier);
    let completed_for_svc = Arc::clone(&completed);
    ctx.provide_named(
        "parallel_rpc",
        Arc::new(WasmRpcService::new(
            "parallel_rpc",
            move |_method, payload| {
                let barrier = Arc::clone(&barrier_for_svc);
                let completed = Arc::clone(&completed_for_svc);
                Box::pin(async move {
                    // All 8 concurrent calls MUST reach this barrier simultaneously; a single
                    // serialized AsyncMutex would deadlock here.
                    barrier.wait().await;
                    completed.fetch_add(1, Ordering::SeqCst);
                    Ok(payload)
                })
            },
        )),
    )
    .unwrap();

    let limits = WasmResourceLimits {
        max_concurrent_instances: concurrency,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = common::build_event_forwarding_plugin_wasm("parallel_rpc");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("parallel-stateless", &wasm).unwrap(),
        Inject::from(["parallel_rpc"]),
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
    // Run 16 concurrent calls (2 waves of 8 hitting the 8-way barrier).
    let mut tasks = Vec::with_capacity(concurrency * 2);
    for i in 0..(concurrency * 2) {
        let h = handle.clone();
        tasks.push(tokio::spawn(async move {
            let payload = vec![i as u8; 4];
            let resp = h.call_event("req", payload.clone()).await.unwrap();
            assert_eq!(resp, payload);
        }));
    }
    for task in tasks {
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("parallel pooled calls must not serialize or deadlock")
            .unwrap();
    }
    assert_eq!(completed.load(Ordering::SeqCst), concurrency * 2);

    // Disposal must deterministically drain and drop all pooled Wasmtime stores.
    fiber.dispose().await.unwrap();
    assert!(
        observer.drop_tracker().all_dropped(),
        "expected all pooled stores to be dropped on fiber disposal"
    );
    assert_eq!(observer.drop_tracker().dropped_count(), concurrency);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NativeBridgeMsg {
    text: String,
    seq: u32,
}

struct NativeToWasmTopic;
impl cordis_core::EventKey for NativeToWasmTopic {
    const NAME: &'static str = "bridge:to-wasm";
    type Mode = cordis_core::SyncMode;
    type Payload = NativeBridgeMsg;
    type Output = ();
}

struct WasmToNativeTopic;
impl cordis_core::EventKey for WasmToNativeTopic {
    const NAME: &'static str = "bridge:to-native";
    type Mode = cordis_core::SyncMode;
    type Payload = NativeBridgeMsg;
    type Output = ();
}

#[tokio::test]
async fn bidirectional_native_and_wasm_typed_events_bridge_via_register_codec() {
    use cordis_core::EventOptions;
    use cordis_wasm_host::WasmPluginManifest;
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    ctx.events().register_codec::<NativeToWasmTopic>();
    ctx.events().register_codec::<WasmToNativeTopic>();

    // 1. Native -> WASM: typed `ctx.events().emit::<NativeToWasmTopic>` delivers to WASM subscriber.
    let wasm_received = Arc::new(Mutex::new(Vec::<NativeBridgeMsg>::new()));
    let wasm_received_for_svc = Arc::clone(&wasm_received);
    ctx.provide_named(
        "recorder",
        Arc::new(WasmRpcService::new_sync(
            "recorder",
            move |_method, payload| {
                let decoded: NativeBridgeMsg =
                    decode_postcard(&payload).map_err(|e| e.to_string())?;
                wasm_received_for_svc.lock().unwrap().push(decoded);
                Ok(Vec::new())
            },
        )),
    )
    .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let sub_manifest = WasmPluginManifest::new("wasm-typed-sub")
        .with_inject(["recorder"])
        .with_allowed_events(["bridge:to-wasm"]);
    let sub_wasm = common::build_event_pubsub_plugin_wasm("bridge:to-wasm", "recorder");
    let sub_comp = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&sub_manifest, &sub_wasm)
                .unwrap(),
            &sub_manifest,
            None,
        )
        .unwrap();
    let sub_fiber = ctx
        .components()
        .use_component_with(
            sub_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(sub_fiber.settle().await, FiberSnapshot::Active);

    let outbound = NativeBridgeMsg {
        text: "hello-wasm".to_owned(),
        seq: 1,
    };
    ctx.events()
        .emit::<NativeToWasmTopic>(&outbound)
        .expect("typed native emit");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while wasm_received.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(*wasm_received.lock().unwrap(), vec![outbound]);

    // 2. WASM -> Native: WASM `events::emit("bridge:to-native", postcard_bytes)` delivers to
    //    native typed listener without any `WasmEvent` wrapper.
    let native_received = Arc::new(Mutex::new(Vec::<NativeBridgeMsg>::new()));
    let native_received_cb = Arc::clone(&native_received);
    let _native_disp = ctx
        .events()
        .on::<WasmToNativeTopic, _>(
            move |msg| {
                native_received_cb.lock().unwrap().push(msg.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let inbound = NativeBridgeMsg {
        text: "hello-native".to_owned(),
        seq: 2,
    };
    let emit_manifest =
        WasmPluginManifest::new("wasm-typed-emitter").with_allowed_events(["bridge:to-native"]);
    let emit_wasm = common::build_event_emit_plugin_wasm("bridge:to-native");
    let emit_comp = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&emit_manifest, &emit_wasm)
                .unwrap(),
            &emit_manifest,
            None,
        )
        .unwrap();
    let emit_fiber = ctx
        .components()
        .use_component_with(
            emit_comp,
            Arc::new(WasmPluginConfig::from_value(&inbound).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(emit_fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(*native_received.lock().unwrap(), vec![inbound]);

    // 3. Unauthorized WASM emitter is blocked by capability check and never reaches native listener.
    let denied_manifest = WasmPluginManifest::new("wasm-denied-emitter");
    let denied_comp = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&denied_manifest, &emit_wasm)
                .unwrap(),
            &denied_manifest,
            None,
        )
        .unwrap();
    let denied_fiber = ctx
        .components()
        .use_component_with(
            denied_comp,
            Arc::new(
                WasmPluginConfig::from_value(&NativeBridgeMsg {
                    text: "blocked".to_owned(),
                    seq: 99,
                })
                .unwrap(),
            ),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(
        denied_fiber.settle().await,
        FiberSnapshot::Failed {
            reason: match denied_fiber.settle().await {
                FiberSnapshot::Failed { reason } => reason,
                other => panic!("expected Failed, got {other:?}"),
            }
        }
    );
    assert_eq!(native_received.lock().unwrap().len(), 1);

    let _ = sub_fiber.dispose().await;
    let _ = emit_fiber.dispose().await;
}
