use crate::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_package_wasm::{WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmRpcService, WasmTrustPolicy, decode_postcard, encode_postcard};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
  greeting: String,
  repeat: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct EchoResponse {
  pub(super) reply: String,
  pub(super) count: u32,
}

#[tokio::test]
async fn loads_wasm_plugin_passes_postcard_config_calls_host_service_and_returns_typed_binary() {
  let ctx = Context::new();
  let seen: Arc<Mutex<Vec<EchoResponse>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_clone = Arc::clone(&seen);

  // Register a capability-scoped host service speaking pure postcard binary.
  let echo_svc = Arc::new(WasmRpcService::new_sync("echo", move |method, payload| {
    assert_eq!(method, "greet");
    let cfg: PluginConfig = decode_postcard(&payload).map_err(|e| e.to_string())?;
    let response = EchoResponse { reply: format!("hello {}", cfg.greeting), count: cfg.repeat * 2 };
    seen_clone.lock().unwrap().push(response.clone());
    encode_postcard(&response).map_err(|e| e.to_string())
  }));
  ctx.provide_named("echo", echo_svc).unwrap();

  // Write a real .wasm component artifact to disk and load it via WasmPluginLoader::compile_file_async.
  let init_payload = encode_postcard(&PluginConfig { greeting: "cordis-rust".to_owned(), repeat: 21 }).unwrap();
  let call_response = encode_postcard(&EchoResponse { reply: "hello cordis-rust".to_owned(), count: 42 }).unwrap();
  let wasm_bytes = common::build_service_calling_plugin_wasm_with_payload("echo", "greet", &init_payload, Some(&call_response));
  let tmp_dir = common::TempDir::new("integration");
  let wasm_path = tmp_dir.join("echo_plugin.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled = loader.compile_file_async(&wasm_path).await.unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component_with_observer(compiled, Inject::from(["echo"]), Some(observer.clone()));

  let cfg = WasmPluginConfig::from_value(&PluginConfig { greeting: "cordis-rust".to_owned(), repeat: 21 }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(cfg), FiberOptions::default()).unwrap();
  let snapshot = fiber.settle().await;
  assert_eq!(snapshot, FiberSnapshot::Active);
  assert_eq!(fiber.state(), FiberState::Active);

  assert_eq!(*seen.lock().unwrap(), vec![EchoResponse { reply: "hello cordis-rust".to_owned(), count: 42 }]);
  let handle = observer.latest_handle().expect("plugin handle recorded");
  let decoded: EchoResponse = handle.call_service_typed("echo", "greet", &()).await.unwrap();
  assert_eq!(decoded, EchoResponse { reply: "hello cordis-rust".to_owned(), count: 42 });

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn enforces_inject_capability_scoping_for_host_services() {
  let ctx = Context::new();
  let secret_svc = Arc::new(WasmRpcService::new_sync("secret", |_method, _payload| encode_postcard(&"top-secret").map_err(|e| e.to_string())));
  ctx.provide_named("secret", secret_svc).unwrap();

  // Plugin attempts to call "secret" without declaring "secret" in Inject.
  let wasm_bytes = common::build_service_calling_plugin_wasm("secret", "steal", None);
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled = loader.compile_bytes_async("unauthorized", wasm_bytes).await.unwrap();
  let component = loader.into_component(compiled, Inject::empty());

  let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();

  let snapshot = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  let reason = match snapshot {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(reason.contains("capability denied"), "expected capability denied error, got: {reason}");
}

#[tokio::test]
async fn rejects_native_addon_artifacts() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  for ext in ["node", "so", "dylib", "dll"] {
    let path = std::path::PathBuf::from(format!("/tmp/forbidden_plugin.{ext}"));
    let err = loader.compile_file_async(&path).await.err().expect("expected error");
    assert!(matches!(err, WasmHostError::NativeAddonForbidden { .. }), "expected NativeAddonForbidden for .{ext}, got: {err:?}");
  }
}
