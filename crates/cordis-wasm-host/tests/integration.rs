mod common;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_fs::{Fs, WriteOptions, WriteSource};
use cordis_fs_memory::MemoryFs;
use cordis_wasm_host::{
    decode_postcard, encode_postcard, WasmFsScope, WasmHostError, WasmPluginConfig,
    WasmPluginLoader, WasmPluginObserver, WasmRpcService,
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

    let loader = WasmPluginLoader::with_defaults().unwrap();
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
    let loader = WasmPluginLoader::with_defaults().unwrap();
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

#[test]
fn rejects_native_addon_artifacts() {
    let loader = WasmPluginLoader::with_defaults().unwrap();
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
#[tokio::test]
async fn ntex_bridge_exchanges_postcard_http_envelopes() {
    use cordis_wasm_host::{
        HttpRequestEnvelope, HttpResponseEnvelope, WasmHttpBridge, POSTCARD_CONTENT_TYPE,
    };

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
    let loader = WasmPluginLoader::with_defaults().unwrap();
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

    let bridge = WasmHttpBridge::new();
    bridge.register_route("POST", "/api/v1/echo", observer.latest_handle().unwrap());

    let req = HttpRequestEnvelope {
        method: "POST".to_owned(),
        path: "/api/v1/echo".to_owned(),
        query: String::new(),
        headers: vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())],
        body: encode_postcard(&"ping").unwrap(),
    };

    let resp = bridge.dispatch(&req).await.unwrap();
    assert_eq!(resp.status, 200);
    let body: ApiReply = decode_postcard(&resp.body).unwrap();
    assert_eq!(
        body,
        ApiReply {
            ok: true,
            version: 3
        }
    );

    // Unregistered route returns 404.
    let missing = HttpRequestEnvelope {
        method: "GET".to_owned(),
        path: "/missing".to_owned(),
        query: String::new(),
        headers: vec![],
        body: vec![],
    };
    let not_found = bridge.dispatch(&missing).await.unwrap();
    assert_eq!(not_found.status, 404);

    fiber.dispose().await.unwrap();
}
