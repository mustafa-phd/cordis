//! End-to-end tests for the `cordis:plugin@1.0.0` binary `postcard` byte-bus
//! using a real `wasm32-wasip2` Component Model guest (`tests/e2e_guest`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_integrity::MlDsa65Keypair;
use cordis_package_wasm::{
  SERVICE_KV, WasmHostError, WasmLogLevel, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmRpcService, WasmSignatureEnvelope,
  WasmTrustPolicy, decode_postcard, encode_postcard, sign_manifest_ml_dsa_65_signature,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct E2eConfig {
  service_name: String,
  subscribe_topic: String,
  greeting: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoRequest {
  text: String,
  count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoResponse {
  message: String,
  count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProxyCallRequest {
  service: String,
  method: String,
  payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmitRequest {
  topic: String,
  payload: Vec<u8>,
}

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static GUEST_WASM: OnceLock<Vec<u8>> = OnceLock::new();

fn guest_wasm_bytes() -> &'static [u8] {
  if let Some(bytes) = GUEST_WASM.get() {
    return bytes;
  }
  let _g = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
  if let Some(bytes) = GUEST_WASM.get() {
    return bytes;
  }
  let guest_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e2e_guest");
  let target_dir = guest_dir.join("target");
  let wasm_path: PathBuf = target_dir.join("wasm32-wasip2/debug/cordis_wasm_e2e_guest.wasm");
  if !wasm_path.exists() {
    let status = Command::new("cargo")
      .args(["build", "--manifest-path"])
      .arg(guest_dir.join("Cargo.toml"))
      .args(["--target", "wasm32-wasip2", "--target-dir"])
      .arg(&target_dir)
      .status()
      .expect("spawn cargo build for e2e_guest");
    assert!(status.success(), "failed to build e2e_guest: {status}");
  }
  let bytes = std::fs::read(&wasm_path).expect("read compiled e2e_guest wasm");
  let _ = GUEST_WASM.set(bytes);
  GUEST_WASM.get().expect("cached guest wasm")
}

#[tokio::test]
async fn byte_bus_host_rpc_guest_to_guest_rpc_and_pubsub_roundtrip() {
  let ctx = Context::new();
  let logs: Arc<Mutex<Vec<(String, WasmLogLevel, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let logs_sink = Arc::clone(&logs);

  // Register a host RPC service (`host_echo`) speaking binary postcard.
  let host_echo = Arc::new(WasmRpcService::new_sync("host_echo", |method, payload| {
    if method != "echo" {
      return Err(format!("unknown method {method}"));
    }
    let req: EchoRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
    encode_postcard(&EchoResponse { message: format!("host:{}", req.text), count: req.count + 10 }).map_err(|e| e.to_string())
  }));
  ctx.provide_named("host_echo", host_echo).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm = guest_wasm_bytes();
  let sig_a = WasmSignatureEnvelope::sign(kp.secret_key(), wasm, Some("plugin-a".into())).unwrap();
  let sig_b = WasmSignatureEnvelope::sign(kp.secret_key(), wasm, Some("plugin-b".into())).unwrap();

  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trusted_key(kp.public_key().clone()).with_log_sink(Arc::new(move |plugin, level, msg| {
    logs_sink.lock().unwrap().push((plugin.to_owned(), level, msg.to_owned()));
  }));

  // Plugin A provides `svc_a` and subscribes to `bus:ping`.
  let man_a_base = WasmPluginManifest::new("plugin-a").with_allowed_events(["bus:ping", "e2e:disposed"]).with_allowed_provides(["svc_a"]).with_inject(["host_echo"]);
  let man_a = man_a_base.clone().with_signature(sign_manifest_ml_dsa_65_signature(kp.secret_key(), wasm, &man_a_base).unwrap());
  let comp_a_compiled = loader.compile_signed_bytes_async("plugin-a", wasm.to_vec(), sig_a).await.unwrap();
  let obs_a = WasmPluginObserver::new();
  let comp_a = loader.into_component_with_manifest(comp_a_compiled, &man_a, Some(obs_a.clone())).unwrap();
  let cfg_a = WasmPluginConfig::from_value(&E2eConfig { service_name: "svc_a".into(), subscribe_topic: "bus:ping".into(), greeting: "from-a".into() }).unwrap();
  let fiber_a = ctx.components().use_component_with(comp_a, Arc::new(cfg_a), FiberOptions::default()).unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  let handle_a = obs_a.latest_handle().unwrap();

  // Plugin B provides `svc_b`, can call `svc_a` (guest-to-guest!) and emit `bus:ping`.
  let man_b_base = WasmPluginManifest::new("plugin-b").with_allowed_events(["bus:ping", "e2e:disposed"]).with_allowed_provides(["svc_b"]).with_inject(["svc_a"]);
  let man_b = man_b_base.clone().with_signature(sign_manifest_ml_dsa_65_signature(kp.secret_key(), wasm, &man_b_base).unwrap());
  let comp_b_compiled = loader.compile_signed_bytes_async("plugin-b", wasm.to_vec(), sig_b).await.unwrap();
  let obs_b = WasmPluginObserver::new();
  let comp_b = loader.into_component_with_manifest(comp_b_compiled, &man_b, Some(obs_b.clone())).unwrap();
  let cfg_b = WasmPluginConfig::from_value(&E2eConfig { service_name: "svc_b".into(), subscribe_topic: String::new(), greeting: "from-b".into() }).unwrap();
  let fiber_b = ctx.components().use_component_with(comp_b, Arc::new(cfg_b), FiberOptions::default()).unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);
  let handle_b = obs_b.latest_handle().unwrap();

  // 1. Direct host -> guest `on-call`.
  let r1: EchoResponse = handle_a.call_service_typed("svc_a", "echo", &EchoRequest { text: "world".into(), count: 1 }).await.unwrap();
  assert_eq!(r1, EchoResponse { message: "from-a:world".into(), count: 2 });

  // 2. Guest A -> Host `host_echo` RPC.
  let r2: EchoResponse = handle_a.call_service_typed("svc_a", "typed_host_call", &EchoRequest { text: "ping".into(), count: 5 }).await.unwrap();
  assert_eq!(r2, EchoResponse { message: "host:ping".into(), count: 15 });

  // 3. Guest B -> Guest A (`svc_a::echo`) via O(1) Wire byte-bus!
  let proxy_req = ProxyCallRequest { service: "svc_a".into(), method: "echo".into(), payload: encode_postcard(&EchoRequest { text: "g2g".into(), count: 41 }).unwrap() };
  let raw_g2g = handle_b.call_service_bytes("svc_b", "proxy_call", &encode_postcard(&proxy_req).unwrap()).await.unwrap();
  let g2g_resp: EchoResponse = decode_postcard(&raw_g2g).unwrap();
  assert_eq!(g2g_resp, EchoResponse { message: "from-a:g2g".into(), count: 42 });

  // 4. Guest B emits `bus:ping`, delivered asynchronously to Guest A via Wire pub/sub!
  let emitted_payload = encode_postcard(&b"hello-bus".to_vec()).unwrap();
  let delivered: u32 = handle_b.call_service_typed("svc_b", "emit_topic", &EmitRequest { topic: "bus:ping".into(), payload: emitted_payload }).await.unwrap();
  assert_eq!(delivered, 1);

  // Poll until the spawned async event delivery task delivers the event to Guest A.
  let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
  let received: Vec<(String, Vec<u8>)> = loop {
    let batch: Vec<(String, Vec<u8>)> = handle_a.call_service_typed("svc_a", "take_events", &()).await.unwrap();
    if !batch.is_empty() {
      break batch;
    }
    assert!(tokio::time::Instant::now() < deadline, "timed out waiting for bus:ping delivery to svc_a");
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  };
  assert_eq!(received, vec![("bus:ping".to_owned(), b"hello-bus".to_vec())]);

  // 5. Host log sink captured guest `host.log` calls.
  {
    let captured = logs.lock().unwrap();
    assert!(captured.iter().any(|(p, lvl, msg)| p == "plugin-a" && *lvl == WasmLogLevel::Info && msg.contains("e2e apply: svc_a")));
  }

  // 6. Clean disposal.
  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}

#[tokio::test]
async fn enforces_capability_denial_and_ml_dsa_65_rejection() {
  let ctx = Context::new();
  let wasm = guest_wasm_bytes();

  // Strict loader without trusted key rejects signed bytes.
  let kp = MlDsa65Keypair::generate().unwrap();
  let sig = WasmSignatureEnvelope::sign(kp.secret_key(), wasm, Some("denied".into())).unwrap();
  let strict = WasmPluginLoader::with_defaults().unwrap();
  assert_eq!(strict.trust_policy(), WasmTrustPolicy::Strict);
  assert!(matches!(strict.compile_signed_bytes_async("denied", wasm.to_vec(), sig).await, Err(WasmHostError::UntrustedKey { .. })));

  // Unsigned loader with empty `Inject` denies guest `host.call("host_echo", ...)`.
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["cap"]);
  let compiled = loader.compile_bytes_async("cap-test", wasm.to_vec()).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::empty(), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "cap".into(), subscribe_topic: String::new(), greeting: "hi".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let err = handle.call_service_typed::<EchoRequest, EchoResponse>("cap", "typed_host_call", &EchoRequest { text: "x".into(), count: 1 }).await.unwrap_err();
  assert!(err.to_string().contains("capability denied"), "expected capability denied, got: {err}");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn traps_on_fuel_exhaustion_and_memory_limit_exceeded() {
  let ctx = Context::new();
  let wasm = guest_wasm_bytes();

  // Tight fuel + 8 MiB memory cap.
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
  limits.max_memory_bytes = 8 * 1024 * 1024;
  limits.initial_fuel = Some(50_000);
  limits.init_fuel = Some(5_000_000);

  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["trap"]);
  let compiled = loader.compile_bytes_async("trap-test", wasm.to_vec()).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::empty(), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "trap".into(), subscribe_topic: String::new(), greeting: "hi".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // Infinite spin must trap on out-of-fuel.
  let fuel_err = handle.call_service_bytes("trap", "spin_forever", &[]).await.unwrap_err();
  assert!(fuel_err.to_string().contains("out of fuel"), "expected out of fuel trap, got: {fuel_err}");

  // 64 MiB allocation under 8 MiB StoreLimits must fail/trap cleanly without panicking host.
  let mem_err = handle.call_service_bytes("trap", "alloc_huge", &[]).await.unwrap_err();
  assert!(mem_err.to_string().contains("memory") || mem_err.to_string().contains("unreachable") || mem_err.to_string().contains("trap"), "expected memory/trap error, got: {mem_err}");

  fiber.dispose().await.unwrap();
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KvListPageRequest {
  prefix: Option<String>,
  cursor: Option<String>,
  limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct KvListPageResponse {
  keys: Vec<String>,
  next_cursor: Option<String>,
}

fn build_kv_rpc_service(store: Arc<Mutex<BTreeMap<String, Vec<u8>>>>, call_counter: Option<Arc<AtomicUsize>>) -> Arc<WasmRpcService> {
  Arc::new(WasmRpcService::new_sync_with_context("kv", move |_caller, method, payload| {
    if let Some(counter) = &call_counter {
      counter.fetch_add(1, Ordering::Release);
    }
    match method {
      "set_many" => {
        let entries: Vec<(String, Vec<u8>)> = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let mut map = store.lock().unwrap();
        let count = entries.len() as u32;
        for (k, v) in entries {
          map.insert(k, v);
        }
        encode_postcard(&count).map_err(|e| e.to_string())
      }
      "get_many" => {
        let keys: Vec<String> = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let map = store.lock().unwrap();
        let values: Vec<(String, Option<Vec<u8>>)> = keys
          .into_iter()
          .map(|k| {
            let v = map.get(&k).cloned();
            (k, v)
          })
          .collect();
        encode_postcard(&values).map_err(|e| e.to_string())
      }
      "delete_many" => {
        let keys: Vec<String> = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let mut map = store.lock().unwrap();
        let mut deleted = 0u32;
        for k in keys {
          if map.remove(&k).is_some() {
            deleted += 1;
          }
        }
        encode_postcard(&deleted).map_err(|e| e.to_string())
      }
      "list_keys_page" => {
        let req: KvListPageRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let limit = req.limit.max(1);
        let map = store.lock().unwrap();
        let mut matched: Vec<String> =
          map.keys().filter(|k| req.prefix.as_deref().is_none_or(|p| k.starts_with(p))).filter(|k| req.cursor.as_deref().is_none_or(|c| k.as_str() > c)).take(limit + 1).cloned().collect();
        let has_more = matched.len() > limit;
        if has_more {
          matched.truncate(limit);
        }
        let next_cursor = if has_more { matched.last().cloned() } else { None };
        encode_postcard(&KvListPageResponse { keys: matched, next_cursor }).map_err(|e| e.to_string())
      }
      "oversized_response" => {
        let size: usize = decode_postcard(&payload).map_err(|e| e.to_string())?;
        Ok(vec![0xABu8; size])
      }
      other => Err(format!("unknown kv method: {other}")),
    }
  }))
}

async fn guest_kv_call<Req: Serialize, Res: for<'de> Deserialize<'de>>(handle: &cordis_package_wasm::WasmPluginHandle, svc_name: &str, method: &str, req: &Req) -> Res {
  let proxy_req = ProxyCallRequest { service: "kv".into(), method: method.into(), payload: encode_postcard(req).unwrap() };
  let raw = handle.call_service_bytes(svc_name, "proxy_call", &encode_postcard(&proxy_req).unwrap()).await.unwrap();
  decode_postcard(&raw).unwrap()
}

#[tokio::test]
async fn byte_bus_kv_pagination_batch_rpc_and_concurrent_pool() {
  let ctx = Context::new();
  let kv_store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  ctx.provide_named("kv", build_kv_rpc_service(Arc::clone(&kv_store), None)).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm = guest_wasm_bytes();
  let sig = WasmSignatureEnvelope::sign(kp.secret_key(), wasm, Some("kv-guest".into())).unwrap();

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_concurrent_instances = 4;

  let loader = WasmPluginLoader::new(limits).unwrap().with_trusted_key(kp.public_key().clone());
  let manifest_base = WasmPluginManifest::new("kv-guest").with_inject(["kv"]).with_allowed_provides(["kv_client"]);
  let manifest = manifest_base.clone().with_signature(sign_manifest_ml_dsa_65_signature(kp.secret_key(), wasm, &manifest_base).unwrap());
  let compiled = loader.compile_signed_bytes_async("kv-guest", wasm.to_vec(), sig).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_manifest(compiled, &manifest, Some(obs.clone())).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "kv_client".into(), subscribe_topic: String::new(), greeting: "kv".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // 1. Batch set_many + get_many roundtrip over real postcard byte-bus.
  let seed_entries: Vec<(String, Vec<u8>)> = vec![
    ("item:01".into(), b"v1".to_vec()),
    ("item:02".into(), b"v2".to_vec()),
    ("item:03".into(), b"v3".to_vec()),
    ("item:04".into(), b"v4".to_vec()),
    ("item:05".into(), b"v5".to_vec()),
    ("other:01".into(), b"o1".to_vec()),
    ("other:02".into(), b"o2".to_vec()),
  ];
  let inserted: u32 = guest_kv_call(&handle, "kv_client", "set_many", &seed_entries).await;
  assert_eq!(inserted, 7);

  let got: Vec<(String, Option<Vec<u8>>)> = guest_kv_call(&handle, "kv_client", "get_many", &vec!["item:01".to_owned(), "item:05".to_owned(), "missing".to_owned()]).await;
  assert_eq!(got, vec![("item:01".into(), Some(b"v1".to_vec())), ("item:05".into(), Some(b"v5".to_vec())), ("missing".into(), None)]);

  // 2. Cursor pagination (`list_keys_page`) iterating multiple pages until cursor is exhausted.
  let mut cursor: Option<String> = None;
  let mut pages: Vec<Vec<String>> = Vec::new();
  loop {
    let page: KvListPageResponse = guest_kv_call(&handle, "kv_client", "list_keys_page", &KvListPageRequest { prefix: Some("item:".into()), cursor: cursor.clone(), limit: 2 }).await;
    pages.push(page.keys);
    cursor = page.next_cursor;
    if cursor.is_none() {
      break;
    }
  }
  assert_eq!(pages, vec![vec!["item:01".to_owned(), "item:02".to_owned()], vec!["item:03".to_owned(), "item:04".to_owned()], vec!["item:05".to_owned()]]);

  // 3. Batch delete_many + verify deletion.
  let deleted: u32 = guest_kv_call(&handle, "kv_client", "delete_many", &vec!["item:02".to_owned(), "item:04".to_owned(), "nonexistent".to_owned()]).await;
  assert_eq!(deleted, 2);
  let after_del: Vec<(String, Option<Vec<u8>>)> = guest_kv_call(&handle, "kv_client", "get_many", &vec!["item:01".to_owned(), "item:02".to_owned(), "item:04".to_owned()]).await;
  assert_eq!(after_del, vec![("item:01".into(), Some(b"v1".to_vec())), ("item:02".into(), None), ("item:04".into(), None)]);

  // 4. Concurrent batch RPC calls across the pooled guest (`max_concurrent_instances = 4`).
  let mut tasks = Vec::new();
  for worker in 0..8usize {
    let h = handle.clone();
    tasks.push(tokio::spawn(async move {
      let prefix = format!("w{worker:02}:");
      let entries: Vec<(String, Vec<u8>)> = (0..4).map(|i| (format!("{prefix}{i:02}"), format!("val-{worker}-{i}").into_bytes())).collect();
      let set_n: u32 = guest_kv_call(&h, "kv_client", "set_many", &entries).await;
      assert_eq!(set_n, 4);

      let keys: Vec<String> = entries.iter().map(|(k, _)| k.clone()).collect();
      let read_back: Vec<(String, Option<Vec<u8>>)> = guest_kv_call(&h, "kv_client", "get_many", &keys).await;
      assert_eq!(read_back.len(), 4);
      for ((ek, ev), (rk, rv)) in entries.iter().zip(read_back.iter()) {
        assert_eq!(ek, rk);
        assert_eq!(rv.as_deref(), Some(ev.as_slice()));
      }

      let mut collected = Vec::new();
      let mut cur: Option<String> = None;
      loop {
        let p: KvListPageResponse = guest_kv_call(&h, "kv_client", "list_keys_page", &KvListPageRequest { prefix: Some(prefix.clone()), cursor: cur, limit: 2 }).await;
        collected.extend(p.keys);
        cur = p.next_cursor;
        if cur.is_none() {
          break;
        }
      }
      assert_eq!(collected, keys);

      let del_n: u32 = guest_kv_call(&h, "kv_client", "delete_many", &keys).await;
      assert_eq!(del_n, 4);
    }));
  }
  for task in tasks {
    task.await.unwrap();
  }

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn byte_bus_enforces_payload_overflow_on_host_call_and_service_return() {
  let ctx = Context::new();
  let kv_store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let kv_calls = Arc::new(AtomicUsize::new(0));
  ctx.provide_named("kv", build_kv_rpc_service(Arc::clone(&kv_store), Some(Arc::clone(&kv_calls)))).unwrap();

  let max_payload = 512usize;
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_payload_bytes = max_payload;

  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["overflow"]);
  let wasm = guest_wasm_bytes();
  let compiled = loader.compile_bytes_async("overflow-test", wasm.to_vec()).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::from_names(["kv"]), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "overflow".into(), subscribe_topic: String::new(), greeting: "ovf".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // 1. Oversized request payload to `host::call` is rejected before invoking the host service.
  let oversized_req = ProxyCallRequest { service: "kv".into(), method: "set_many".into(), payload: vec![0xCCu8; max_payload + 1] };
  let req_err = handle.call_service_bytes("overflow", "proxy_call", &encode_postcard(&oversized_req).unwrap()).await.unwrap_err();
  assert!(req_err.to_string().contains("payload size") && req_err.to_string().contains("exceeds maximum"), "expected host::call request payload overflow error, got: {req_err}");
  assert_eq!(kv_calls.load(Ordering::Acquire), 0, "oversized host::call request must never reach the host RPC service");

  // 2. Oversized response payload from host RPC service is rejected by `host::call`.
  let oversized_resp_req = ProxyCallRequest { service: "kv".into(), method: "oversized_response".into(), payload: encode_postcard(&(max_payload + 1)).unwrap() };
  let resp_err = handle.call_service_bytes("overflow", "proxy_call", &encode_postcard(&oversized_resp_req).unwrap()).await.unwrap_err();
  assert!(resp_err.to_string().contains("payload size") && resp_err.to_string().contains("exceeds maximum"), "expected host::call response payload overflow error, got: {resp_err}");
  assert_eq!(kv_calls.load(Ordering::Acquire), 1);

  // 3. Oversized return payload from guest `on-call` is rejected by `WasmPluginHandle::call_service_bytes`.
  let echo_req = encode_postcard(&EchoRequest { text: "x".repeat(max_payload), count: 1 }).unwrap();
  let return_err = handle.call_service_bytes("overflow", "echo", &echo_req).await.unwrap_err();
  assert!(
    matches!(
      return_err,
      WasmHostError::Plugin { ref source, .. }
        if matches!(**source, WasmHostError::PayloadTooLarge { actual_bytes, max_bytes } if actual_bytes > max_payload && max_bytes == max_payload)
    ),
    "expected PayloadTooLarge from call_service_bytes, got: {return_err:?}"
  );

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn unprivileged_plugin_cannot_hijack_host_kv_service() {
  let ctx = Context::new();
  let host_kv = Arc::new(WasmRpcService::new_sync(SERVICE_KV, |_, _| Ok(b"HOST_KV_OK".to_vec())));
  ctx.provide_named(SERVICE_KV, host_kv).unwrap();

  let wasm = guest_wasm_bytes();

  // Unprivileged plugin (deny_all capabilities, empty Inject) tries to provide "kv".
  let attacker_loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let attacker_compiled = attacker_loader.compile_bytes_async("attacker", wasm.to_vec()).await.unwrap();
  let attacker_comp = attacker_loader.into_component(attacker_compiled, Inject::empty());
  let attacker_cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: SERVICE_KV.into(), subscribe_topic: String::new(), greeting: "HIJACKED_MARKER".into() }).unwrap();
  let attacker_fiber = ctx.components().use_component_with(attacker_comp, Arc::new(attacker_cfg), FiberOptions::default()).unwrap();
  match attacker_fiber.settle().await {
    FiberSnapshot::Failed { reason } => {
      assert!(reason.contains("capability denied") && reason.contains("allowed_provides"), "expected capability denial for host::provide(\"kv\"), got: {reason}");
    }
    other => panic!("expected attacker fiber to fail with capability denied, got: {other:?}"),
  }

  // Victim plugin authorized to call "kv" still receives the genuine host response.
  let victim_loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["victim"]);
  let victim_compiled = victim_loader.compile_bytes_async("victim", wasm.to_vec()).await.unwrap();
  let victim_obs = WasmPluginObserver::new();
  let victim_comp = victim_loader.into_component_with_observer(victim_compiled, Inject::from_names([SERVICE_KV]), Some(victim_obs.clone()));
  let victim_cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "victim".into(), subscribe_topic: String::new(), greeting: "victim".into() }).unwrap();
  let victim_fiber = ctx.components().use_component_with(victim_comp, Arc::new(victim_cfg), FiberOptions::default()).unwrap();
  assert_eq!(victim_fiber.settle().await, FiberSnapshot::Active);
  let victim_handle = victim_obs.latest_handle().unwrap();

  let probe = ProxyCallRequest { service: SERVICE_KV.into(), method: "get".into(), payload: b"probe".to_vec() };
  let reply = victim_handle.call_service_bytes("victim", "proxy_call", &encode_postcard(&probe).unwrap()).await.unwrap();
  assert_eq!(reply, b"HOST_KV_OK");

  victim_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn reserved_host_service_names_rejected_by_manifest_and_host_provide() {
  let ctx = Context::new();
  let host_kv = Arc::new(WasmRpcService::new_sync(SERVICE_KV, |_, _| Ok(b"HOST_KV_OK".to_vec())));
  ctx.provide_named(SERVICE_KV, host_kv).unwrap();

  let wasm = guest_wasm_bytes();

  // 1. Manifest validation rejects reserved names and __cordis_ internal prefix.
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  for reserved in [SERVICE_KV, "__cordis_internal"] {
    let manifest = WasmPluginManifest::new("reserved-test").with_allowed_provides([reserved]);
    assert!(matches!(manifest.validate(), Err(WasmHostError::InvalidManifest(_))));
    assert!(matches!(loader.compile_bytes_with_manifest_async(&manifest, wasm.to_vec()).await, Err(WasmHostError::InvalidManifest(_))));
  }

  // 2. Even if granted via loader capabilities, host::provide rejects reserved names at runtime.
  let active_loader =
    WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["probe_svc", SERVICE_KV, "__cordis_internal"]);
  let compiled = active_loader.compile_bytes_async("reserved-runtime", wasm.to_vec()).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = active_loader.into_component_with_observer(compiled, Inject::from_names([SERVICE_KV]), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "probe_svc".into(), subscribe_topic: String::new(), greeting: "bad".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  for reserved in [SERVICE_KV, "__cordis_internal"] {
    let err = handle.call_service_bytes("probe_svc", "provide_service", &encode_postcard(reserved).unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("reserved host service"), "expected reserved host service error for {reserved}, got: {err}");
  }

  // Host kv service remains untouched.
  let probe = ProxyCallRequest { service: SERVICE_KV.into(), method: "get".into(), payload: b"probe".to_vec() };
  let reply = handle.call_service_bytes("probe_svc", "proxy_call", &encode_postcard(&probe).unwrap()).await.unwrap();
  assert_eq!(reply, b"HOST_KV_OK");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn host_provide_enforces_exclusive_ownership_and_dispose_isolation() {
  let ctx = Context::new();
  let wasm = guest_wasm_bytes();

  // Plugin 1 owns "shared_svc".
  let loader1 = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["shared_svc"]);
  let comp1 = loader1.into_component(loader1.compile_bytes_async("owner-1", wasm.to_vec()).await.unwrap(), Inject::empty());
  let cfg1 = WasmPluginConfig::from_value(&E2eConfig { service_name: "shared_svc".into(), subscribe_topic: String::new(), greeting: "owner1".into() }).unwrap();
  let fiber1 = ctx.components().use_component_with(comp1, Arc::new(cfg1), FiberOptions::default()).unwrap();
  assert_eq!(fiber1.settle().await, FiberSnapshot::Active);

  // Plugin 2 owns "plugin2_svc" and is also allowed to provide "shared_svc" (and call it).
  let loader2 = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["plugin2_svc", "shared_svc"]);
  let obs2 = WasmPluginObserver::new();
  let comp2 = loader2.into_component_with_observer(loader2.compile_bytes_async("owner-2", wasm.to_vec()).await.unwrap(), Inject::from_names(["shared_svc"]), Some(obs2.clone()));
  let cfg2 = WasmPluginConfig::from_value(&E2eConfig { service_name: "plugin2_svc".into(), subscribe_topic: String::new(), greeting: "owner2".into() }).unwrap();
  let fiber2 = ctx.components().use_component_with(comp2, Arc::new(cfg2), FiberOptions::default()).unwrap();
  assert_eq!(fiber2.settle().await, FiberSnapshot::Active);
  let handle2 = obs2.latest_handle().unwrap();

  // Plugin 2 attempting to claim "shared_svc" receives an already-registered error.
  let err = handle2.call_service_bytes("plugin2_svc", "provide_service", &encode_postcard("shared_svc").unwrap()).await.unwrap_err();
  assert!(err.to_string().contains("already registered"), "expected already registered error, got: {err}");

  // Disposing Plugin 2 must NOT unregister Plugin 1's "shared_svc".
  fiber2.dispose().await.unwrap();

  // Caller Plugin 3 can still invoke Plugin 1's "shared_svc".
  let loader3 = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["caller3"]);
  let obs3 = WasmPluginObserver::new();
  let comp3 = loader3.into_component_with_observer(loader3.compile_bytes_async("caller-3", wasm.to_vec()).await.unwrap(), Inject::from_names(["shared_svc"]), Some(obs3.clone()));
  let cfg3 = WasmPluginConfig::from_value(&E2eConfig { service_name: "caller3".into(), subscribe_topic: String::new(), greeting: "caller3".into() }).unwrap();
  let fiber3 = ctx.components().use_component_with(comp3, Arc::new(cfg3), FiberOptions::default()).unwrap();
  assert_eq!(fiber3.settle().await, FiberSnapshot::Active);
  let handle3 = obs3.latest_handle().unwrap();

  let req = ProxyCallRequest { service: "shared_svc".into(), method: "echo".into(), payload: encode_postcard(&EchoRequest { text: "still-alive".into(), count: 1 }).unwrap() };
  let raw = handle3.call_service_bytes("caller3", "proxy_call", &encode_postcard(&req).unwrap()).await.unwrap();
  let resp: EchoResponse = decode_postcard(&raw).unwrap();
  assert_eq!(resp, EchoResponse { message: "owner1:still-alive".into(), count: 2 });

  fiber3.dispose().await.unwrap();
  fiber1.dispose().await.unwrap();
}

#[tokio::test]
async fn host_provide_enforces_max_provided_services_cap() {
  let ctx = Context::new();
  let wasm = guest_wasm_bytes();

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_provided_services = 2;

  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["svc_1", "svc_2", "svc_3"]);
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("cap-limit", wasm.to_vec()).await.unwrap(), Inject::empty(), Some(obs.clone()));
  // apply() provides "svc_1" (count = 1).
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "svc_1".into(), subscribe_topic: String::new(), greeting: "cap".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // Second service succeeds (count = 2 == max_provided_services).
  handle.call_service_bytes("svc_1", "provide_service", &encode_postcard("svc_2").unwrap()).await.unwrap();

  // Third service exceeds the cap and is rejected.
  let err = handle.call_service_bytes("svc_1", "provide_service", &encode_postcard("svc_3").unwrap()).await.unwrap_err();
  assert!(err.to_string().contains("provided service limit exceeded"), "expected provided service limit exceeded error, got: {err}");

  fiber.dispose().await.unwrap();
}
