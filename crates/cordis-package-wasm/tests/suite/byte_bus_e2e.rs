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

  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard)
    .unwrap()
    .with_trusted_key(kp.public_key().clone())
    .with_allowed_events(["bus:ping", "e2e:disposed"])
    .with_allowed_provides(["svc_a", "svc_b"])
    .with_log_sink(Arc::new(move |plugin, level, msg| {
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

  // 1b. Typed HtmlNode SSR fragment over postcard.
  let frag_resp: cordis_package_wasm::SsrFragmentResponse = handle_a
    .call_service_typed(
      "svc_a",
      "render_fragment",
      &cordis_package_wasm::SsrFragmentRequest { slot_id: 7, plugin: "plugin-a".into(), fragment: "card".into(), path: "/docs".into(), props: Vec::new() },
    )
    .await
    .unwrap();
  assert_eq!(
    frag_resp,
    cordis_package_wasm::SsrFragmentResponse {
      slot_id: 7,
      head: vec![cordis_package_wasm::SsrHeadElement::Meta { name: "x-plugin".into(), content: "plugin-a".into() }],
      body: cordis_package_wasm::SsrFragmentBody::Nodes(vec![
        cordis_package_wasm::SsrHtmlNode::element("section").attr("class", "card").child(cordis_package_wasm::SsrHtmlNode::element("p").child("from-a:/docs")),
      ]),
    }
  );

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
  let received: Vec<(String, Vec<u8>)> = tokio::time::timeout(std::time::Duration::from_secs(5), async {
    loop {
      let batch: Vec<(String, Vec<u8>)> = handle_a.call_service_typed("svc_a", "take_events", &()).await.unwrap();
      if !batch.is_empty() {
        break batch;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("timed out waiting for bus:ping delivery to svc_a");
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

  let loader = WasmPluginLoader::new(limits).unwrap().with_trusted_key(kp.public_key().clone()).with_allowed_provides(["kv_client"]);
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

  // 1. Oversized request payload is rejected before invoking the guest or host service.
  let oversized_req = ProxyCallRequest { service: "kv".into(), method: "set_many".into(), payload: vec![0xCCu8; max_payload + 1] };
  let req_err = handle.call_service_bytes("overflow", "proxy_call", &encode_postcard(&oversized_req).unwrap()).await.unwrap_err();
  assert!(
    matches!(
      req_err,
      WasmHostError::Plugin { ref source, .. }
        if matches!(**source, WasmHostError::PayloadTooLarge { actual_bytes, max_bytes } if actual_bytes > max_payload && max_bytes == max_payload)
    ),
    "expected inbound PayloadTooLarge error, got: {req_err}"
  );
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

#[tokio::test]
async fn wire_direct_mutation_invalidates_store_service_cache() {
  use cordis_package_wasm::host::Wire;

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  let wasm = guest_wasm_bytes();

  // Register a service directly on Wire (not via ctx.provide_named).
  let v1 = Arc::new(WasmRpcService::new_sync("wire_dyn", |_m, _p| encode_postcard(&EchoResponse { message: "v1".into(), count: 1 }).map_err(|e| e.to_string())));
  wire.try_serve(777, "wire_dyn", v1).unwrap();

  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["caller"]);
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("wire-cache", wasm.to_vec()).await.unwrap(), Inject::empty().optional_name("wire_dyn"), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "caller".into(), subscribe_topic: String::new(), greeting: "c".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let req = ProxyCallRequest { service: "wire_dyn".into(), method: "echo".into(), payload: Vec::new() };
  let raw1 = handle.call_service_bytes("caller", "proxy_call", &encode_postcard(&req).unwrap()).await.unwrap();
  let r1: EchoResponse = decode_postcard(&raw1).unwrap();
  assert_eq!(r1.message, "v1");

  // Mutate Wire directly: unserve v1 and serve v2.
  assert!(wire.unserve_owned(777, "wire_dyn"));
  let v2 = Arc::new(WasmRpcService::new_sync("wire_dyn", |_m, _p| encode_postcard(&EchoResponse { message: "v2".into(), count: 2 }).map_err(|e| e.to_string())));
  wire.try_serve(777, "wire_dyn", v2).unwrap();

  // Store service_cache must invalidate immediately on the next call.
  let raw2 = handle.call_service_bytes("caller", "proxy_call", &encode_postcard(&req).unwrap()).await.unwrap();
  let r2: EchoResponse = decode_postcard(&raw2).unwrap();
  assert_eq!(r2.message, "v2");

  // Unserving without re-registering must fail immediately instead of hitting stale cache.
  assert!(wire.unserve_owned(777, "wire_dyn"));
  let err = handle.call_service_bytes("caller", "proxy_call", &encode_postcard(&req).unwrap()).await.unwrap_err();
  assert!(err.to_string().contains("not registered"), "expected not registered after unserve, got: {err}");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn reentrant_self_and_mutual_rpc_cycles_fail_fast_and_dispose_cleanly() {
  let ctx = Context::new();
  let wasm = guest_wasm_bytes();

  let obs_a = WasmPluginObserver::new();
  let obs_a_for_bridge = obs_a.clone();
  let _bridge_disp = ctx
    .provide_named(
      "bridge_a",
      Arc::new(WasmRpcService::new("bridge_a", move |method, payload| {
        let obs = obs_a_for_bridge.clone();
        let method = method.to_owned();
        Box::pin(async move {
          let handle = obs.latest_handle().ok_or_else(|| "cycle_a handle unavailable".to_owned())?;
          handle.call_service("cycle_a", &method, payload).await.map_err(|e| e.to_string())
        })
      })),
    )
    .unwrap();

  let loader_b = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["cycle_b"]);
  let obs_b = WasmPluginObserver::new();
  let comp_b = loader_b.into_component_with_observer(loader_b.compile_bytes_async("cycle-b", wasm.to_vec()).await.unwrap(), Inject::from_names(["bridge_a"]), Some(obs_b.clone()));
  let cfg_b = WasmPluginConfig::from_value(&E2eConfig { service_name: "cycle_b".into(), subscribe_topic: String::new(), greeting: "b".into() }).unwrap();
  let fiber_b = ctx.components().use_component_with(comp_b, Arc::new(cfg_b), FiberOptions::default()).unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let loader_a = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["cycle_a"]);
  let comp_a = loader_a.into_component_with_observer(loader_a.compile_bytes_async("cycle-a", wasm.to_vec()).await.unwrap(), Inject::from_names(["bridge_a", "cycle_b"]), Some(obs_a.clone()));
  let cfg_a = WasmPluginConfig::from_value(&E2eConfig { service_name: "cycle_a".into(), subscribe_topic: String::new(), greeting: "a".into() }).unwrap();
  let fiber_a = ctx.components().use_component_with(comp_a, Arc::new(cfg_a), FiberOptions::default()).unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  let handle_a = obs_a.latest_handle().unwrap();

  // 1. Self-re-entrant call: cycle_a -> bridge_a -> cycle_a::echo must fail immediately.
  let self_req = ProxyCallRequest { service: "bridge_a".into(), method: "echo".into(), payload: encode_postcard(&EchoRequest { text: "self".into(), count: 1 }).unwrap() };
  let self_err = tokio::time::timeout(std::time::Duration::from_secs(2), handle_a.call_service_bytes("cycle_a", "proxy_call", &encode_postcard(&self_req).unwrap()))
    .await
    .expect("self-re-entrant call must not deadlock")
    .unwrap_err();
  assert!(self_err.to_string().contains("re-entrant call cycle"), "expected cycle error, got: {self_err}");

  // 2. Mutual-re-entrant call: cycle_a -> cycle_b -> bridge_a -> cycle_a::echo must fail immediately.
  let inner_req = ProxyCallRequest { service: "bridge_a".into(), method: "echo".into(), payload: encode_postcard(&EchoRequest { text: "mutual".into(), count: 2 }).unwrap() };
  let outer_req = ProxyCallRequest { service: "cycle_b".into(), method: "proxy_call".into(), payload: encode_postcard(&inner_req).unwrap() };
  let mutual_err = tokio::time::timeout(std::time::Duration::from_secs(2), handle_a.call_service_bytes("cycle_a", "proxy_call", &encode_postcard(&outer_req).unwrap()))
    .await
    .expect("mutual-re-entrant call must not deadlock")
    .unwrap_err();
  assert!(mutual_err.to_string().contains("re-entrant call cycle"), "expected cycle error, got: {mutual_err}");

  // 3. Subsequent healthy call and disposal complete cleanly.
  let ok_resp: EchoResponse = handle_a.call_service_typed("cycle_a", "echo", &EchoRequest { text: "ok".into(), count: 9 }).await.unwrap();
  assert_eq!(ok_resp, EchoResponse { message: "a:ok".into(), count: 10 });

  tokio::time::timeout(std::time::Duration::from_secs(2), fiber_a.dispose()).await.expect("fiber_a dispose must not hang").unwrap();
  tokio::time::timeout(std::time::Duration::from_secs(2), fiber_b.dispose()).await.expect("fiber_b dispose must not hang").unwrap();
}

#[tokio::test(start_paused = true)]
async fn wall_clock_call_timeout_drops_stalled_instance_releases_permit_and_recovers() {
  use cordis_package_wasm::WasmTrapKind;
  use std::time::Duration;

  let ctx = Context::new();
  let wasm = guest_wasm_bytes();

  // Register a host RPC service that stalls forever.
  let stalled = Arc::new(WasmRpcService::new("stalled_host", |_m, _p| Box::pin(std::future::pending())));
  let _svc_disp = ctx.provide_named("stalled_host", stalled).unwrap();

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_call_duration = Some(Duration::from_millis(60));
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["timeout_svc"]);
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("timeout-plugin", wasm.to_vec()).await.unwrap(), Inject::from_names(["stalled_host"]), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "timeout_svc".into(), subscribe_topic: String::new(), greeting: "alive".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let stall_req = ProxyCallRequest { service: "stalled_host".into(), method: "hang".into(), payload: Vec::new() };
  let err = tokio::time::timeout(Duration::from_secs(2), handle.call_service_bytes("timeout_svc", "proxy_call", &encode_postcard(&stall_req).unwrap()))
    .await
    .expect("call must time out via max_call_duration")
    .unwrap_err();
  assert!(matches!(err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })), "expected CallTimedOut trap kind, got: {err:?}");

  // Permit was released and cancelled instance dropped; next call instantiates fresh and succeeds.
  let ok_resp: EchoResponse = handle.call_service_typed("timeout_svc", "echo", &EchoRequest { text: "recovered".into(), count: 3 }).await.unwrap();
  assert_eq!(ok_resp, EchoResponse { message: "alive:recovered".into(), count: 4 });

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn inbound_payload_limits_reject_oversized_calls_and_events_before_entering_guest() {
  let ctx = Context::new();
  let wasm = guest_wasm_bytes();

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_payload_bytes = 64;
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["bound_svc"]).with_allowed_events(["bound:ev"]);
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("inbound-bound", wasm.to_vec()).await.unwrap(), Inject::empty(), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "bound_svc".into(), subscribe_topic: "bound:ev".into(), greeting: "b".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let oversized = vec![0xAAu8; 128];
  let call_err = handle.call_service_bytes("bound_svc", "echo", &oversized).await.unwrap_err();
  let call_inner = match &call_err {
    WasmHostError::Plugin { source, .. } => source.as_ref(),
    other => other,
  };
  assert!(matches!(call_inner, WasmHostError::PayloadTooLarge { actual_bytes: 128, max_bytes: 64 }), "expected PayloadTooLarge for call, got: {call_err:?}");

  let ev_err = handle.call_event_bytes("bound:ev", &oversized).await.unwrap_err();
  let ev_inner = match &ev_err {
    WasmHostError::Plugin { source, .. } => source.as_ref(),
    other => other,
  };
  assert!(matches!(ev_inner, WasmHostError::PayloadTooLarge { actual_bytes: 128, max_bytes: 64 }), "expected PayloadTooLarge for event, got: {ev_err:?}");

  // Neither oversized call entered the guest.
  assert_eq!(obs.invocation_count(), 0);

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn fiber_dispose_cancels_in_flight_host_rpc_without_hanging_at_acquire_many() {
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let wasm = guest_wasm_bytes();
  let rpc_entered = Arc::new(Notify::new());
  let rpc_entered_cb = Arc::clone(&rpc_entered);

  let stalled = Arc::new(WasmRpcService::new("blocking_host", move |_m, _p| {
    let entered = Arc::clone(&rpc_entered_cb);
    Box::pin(async move {
      entered.notify_one();
      std::future::pending::<Result<Vec<u8>, String>>().await
    })
  }));
  let _svc_disp = ctx.provide_named("blocking_host", stalled).unwrap();

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_concurrent_instances = 1;
  limits.max_call_duration = None;
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["dispose_svc"]);
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("dispose-cancel", wasm.to_vec()).await.unwrap(), Inject::from_names(["blocking_host"]), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "dispose_svc".into(), subscribe_topic: String::new(), greeting: "d".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let req = ProxyCallRequest { service: "blocking_host".into(), method: "hang".into(), payload: Vec::new() };
  let req_bytes = encode_postcard(&req).unwrap();
  let call_handle = handle.clone();
  let in_flight = tokio::spawn(async move { call_handle.call_service_bytes("dispose_svc", "proxy_call", &req_bytes).await });

  // Deterministically wait until the guest call has entered the pending host RPC while holding the sole permit.
  tokio::time::timeout(Duration::from_secs(2), rpc_entered.notified()).await.expect("in-flight call must enter host RPC");

  // With max_call_duration = None, fiber.dispose() must cancel the in-flight await and complete immediately rather than hanging at acquire_many.
  tokio::time::timeout(Duration::from_secs(2), fiber.dispose()).await.expect("fiber.dispose() must not hang at acquire_many").unwrap();

  let call_err = tokio::time::timeout(Duration::from_secs(2), in_flight).await.expect("in-flight call task must finish").unwrap().unwrap_err();
  assert!(call_err.to_string().contains("disposed"), "expected disposed error for cancelled call, got: {call_err}");
}

#[tokio::test]
async fn host_emit_fails_closed_for_capability_and_hop_limit_and_returns_ok_zero_for_no_subscribers() {
  use cordis_package_wasm::WasmLogLevel;
  use std::sync::Mutex;

  let ctx = Context::new();
  let wasm = guest_wasm_bytes();
  let logs = Arc::new(Mutex::new(Vec::<(WasmLogLevel, String)>::new()));
  let logs_cb = Arc::clone(&logs);

  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard)
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_provides(["emit_svc"])
    .with_allowed_events(["allowed:topic"])
    .with_log_sink(Arc::new(move |_plugin, level, msg| {
      logs_cb.lock().unwrap().push((level, msg.to_owned()));
    }));

  let obs = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(loader.compile_bytes_async("emit-fail-closed", wasm.to_vec()).await.unwrap(), Inject::empty(), Some(obs.clone()));
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "emit_svc".into(), subscribe_topic: String::new(), greeting: "e".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // 1. Authorized topic with zero subscribers returns Ok(0).
  let ok_req = EmitRequest { topic: "allowed:topic".into(), payload: b"hi".to_vec() };
  let delivered: u32 = handle.call_service_typed("emit_svc", "emit_topic", &ok_req).await.unwrap();
  assert_eq!(delivered, 0);

  // 2. Unauthorized topic fails closed with Err(String) and emits a warning log.
  let denied_req = EmitRequest { topic: "forbidden:topic".into(), payload: b"nope".to_vec() };
  let denied_err = handle.call_service_bytes("emit_svc", "emit_topic", &encode_postcard(&denied_req).unwrap()).await.unwrap_err();
  assert!(denied_err.to_string().contains("forbidden:topic"), "expected capability denial for forbidden:topic, got: {denied_err}");
  assert!(logs.lock().unwrap().iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Warn && msg.contains("forbidden:topic")), "expected Warn log sink entry for capability denial");
  fiber.dispose().await.unwrap();

  // 3. Hop limit exhaustion (max_event_hops = 0) fails closed with Err(String) and emits a warning log.
  let hop_logs = Arc::new(Mutex::new(Vec::<(WasmLogLevel, String)>::new()));
  let hop_logs_cb = Arc::clone(&hop_logs);
  let mut hop_limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  hop_limits.max_event_hops = 0;
  let hop_loader =
    WasmPluginLoader::new(hop_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["hop_svc"]).with_allowed_events(["allowed:topic"]).with_log_sink(Arc::new(
      move |_plugin, level, msg| {
        hop_logs_cb.lock().unwrap().push((level, msg.to_owned()));
      },
    ));
  let hop_obs = WasmPluginObserver::new();
  let hop_comp = hop_loader.into_component_with_observer(hop_loader.compile_bytes_async("emit-hop-limit", wasm.to_vec()).await.unwrap(), Inject::empty(), Some(hop_obs.clone()));
  let hop_cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "hop_svc".into(), subscribe_topic: String::new(), greeting: "h".into() }).unwrap();
  let hop_fiber = ctx.components().use_component_with(hop_comp, Arc::new(hop_cfg), FiberOptions::default()).unwrap();
  assert_eq!(hop_fiber.settle().await, FiberSnapshot::Active);
  let hop_handle = hop_obs.latest_handle().unwrap();

  let hop_err = hop_handle.call_service_bytes("hop_svc", "emit_topic", &encode_postcard(&ok_req).unwrap()).await.unwrap_err();
  assert!(hop_err.to_string().contains("hop limit"), "expected hop limit error, got: {hop_err}");
  assert!(hop_logs.lock().unwrap().iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Warn && msg.contains("hop limit")), "expected Warn log sink entry for hop limit exhaustion");
  hop_fiber.dispose().await.unwrap();
}
