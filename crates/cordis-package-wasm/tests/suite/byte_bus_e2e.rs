//! End-to-end tests for the `cordis:plugin@1.0.0` binary `postcard` byte-bus
//! using a real `wasm32-wasip2` Component Model guest (`tests/e2e_guest`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_integrity::MlDsa65Keypair;
use cordis_package_sdk::SERVICE_KV;
use cordis_package_wasm::{
  WasmHostError, WasmLogLevel, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmRpcService, WasmTrustPolicy, decode_postcard,
  encode_postcard, sign_wasm_artifact,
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

static GUEST_WASM: OnceLock<Vec<u8>> = OnceLock::new();

fn guest_wasm_bytes() -> &'static [u8] {
  GUEST_WASM.get_or_init(|| {
    let guest_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e2e_guest");
    let target_dir = guest_dir.join("target");
    let wasm_path: PathBuf = target_dir.join("wasm32-wasip2/debug/cordis_wasm_e2e_guest.wasm");
    let status = Command::new("cargo")
      .args(["build", "--manifest-path"])
      .arg(guest_dir.join("Cargo.toml"))
      .args(["--target", "wasm32-wasip2", "--target-dir"])
      .arg(&target_dir)
      .status()
      .expect("spawn cargo build for e2e_guest");
    assert!(status.success(), "failed to build e2e_guest: {status}");
    std::fs::read(&wasm_path).expect("read compiled e2e_guest wasm")
  })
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
  let sig_a = sign_wasm_artifact(kp.secret_key(), wasm, Some("plugin-a".into()), None).unwrap();
  let sig_b = sign_wasm_artifact(kp.secret_key(), wasm, Some("plugin-b".into()), None).unwrap();

  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard)
    .unwrap()
    .with_trusted_key(kp.public_key().clone())
    .with_allowed_inject(["host_echo", "svc_a"])
    .with_allowed_events(["bus:ping", "e2e:disposed"])
    .with_allowed_provides(["svc_a", "svc_b"])
    .with_log_sink(Arc::new(move |plugin, level, msg| {
      logs_sink.lock().unwrap().push((plugin.to_owned(), level, msg.to_owned()));
    }));

  // Plugin A provides `svc_a` and subscribes to `bus:ping`.
  let man_a_base = WasmPluginManifest::new("plugin-a").with_allowed_events(["bus:ping", "e2e:disposed"]).with_allowed_provides(["svc_a"]).with_inject(["host_echo"]);
  let man_a = man_a_base.clone().with_signature(sign_wasm_artifact(kp.secret_key(), wasm, None, Some(&man_a_base)).unwrap());
  let comp_a_compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("plugin-a").into(), bytes: (wasm.to_vec()) },
      cordis_package_wasm::CompileOptions { envelope: Some((sig_a).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs_a = WasmPluginObserver::new();
  let comp_a = loader.into_component(comp_a_compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_a.clone()), observer: Some(obs_a.clone()) }).unwrap();
  let cfg_a = WasmPluginConfig::from_value(&E2eConfig { service_name: "svc_a".into(), subscribe_topic: "bus:ping".into(), greeting: "from-a".into() }).unwrap();
  let fiber_a = ctx.components().use_component_with(comp_a, Arc::new(cfg_a), FiberOptions::default()).unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  let handle_a = obs_a.latest_handle().unwrap();

  // Plugin B provides `svc_b`, can call `svc_a` (guest-to-guest!) and emit `bus:ping`.
  let man_b_base = WasmPluginManifest::new("plugin-b").with_allowed_events(["bus:ping", "e2e:disposed"]).with_allowed_provides(["svc_b"]).with_inject(["svc_a"]);
  let man_b = man_b_base.clone().with_signature(sign_wasm_artifact(kp.secret_key(), wasm, None, Some(&man_b_base)).unwrap());
  let comp_b_compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("plugin-b").into(), bytes: (wasm.to_vec()) },
      cordis_package_wasm::CompileOptions { envelope: Some((sig_b).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs_b = WasmPluginObserver::new();
  let comp_b = loader.into_component(comp_b_compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_b.clone()), observer: Some(obs_b.clone()) }).unwrap();
  let cfg_b = WasmPluginConfig::from_value(&E2eConfig { service_name: "svc_b".into(), subscribe_topic: String::new(), greeting: "from-b".into() }).unwrap();
  let fiber_b = ctx.components().use_component_with(comp_b, Arc::new(cfg_b), FiberOptions::default()).unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);
  let handle_b = obs_b.latest_handle().unwrap();

  // 1. Direct host -> guest `on-call`.
  let r1: EchoResponse = handle_a.call_service_typed("svc_a", "echo", &EchoRequest { text: "world".into(), count: 1 }).await.unwrap();
  assert_eq!(r1, EchoResponse { message: "from-a:world".into(), count: 2 });

  // 1b. Typed HtmlNode SSR fragment over postcard.
  let frag_resp: cordis_package_sdk::services::ssr::FragmentResponse = handle_a
    .call_service_typed(
      "svc_a",
      "render_fragment",
      &cordis_package_sdk::services::ssr::FragmentRequest { slot_id: 7, plugin: "plugin-a".into(), fragment: "card".into(), path: "/docs".into(), props: Vec::new() },
    )
    .await
    .unwrap();
  assert_eq!(
    frag_resp,
    cordis_package_sdk::services::ssr::FragmentResponse {
      slot_id: 7,
      head: vec![cordis_package_sdk::services::ssr::HeadElement::Meta { name: "x-plugin".into(), content: "plugin-a".into() }],
      body: cordis_package_sdk::services::ssr::FragmentBody::Nodes(vec![
        cordis_package_sdk::services::ssr::HtmlNode::element("section").attr("class", "card").child(cordis_package_sdk::services::ssr::HtmlNode::element("p").child("from-a:/docs")),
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
  let sig = sign_wasm_artifact(kp.secret_key(), wasm, Some("denied".to_owned()), None).unwrap();
  let strict = WasmPluginLoader::with_defaults().unwrap();
  assert_eq!(strict.trust_policy(), WasmTrustPolicy::Strict);
  assert!(matches!(
    strict
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: ("denied").into(), bytes: (wasm.to_vec()) },
        cordis_package_wasm::CompileOptions { envelope: Some((sig).clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::UntrustedKey { .. })
  ));

  // Unsigned loader with empty `Inject` denies guest `host.call("host_echo", ...)`.
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["cap"]);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cap-test").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(obs.clone()) }).unwrap();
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
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("trap-test").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(obs.clone()) }).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "trap".into(), subscribe_topic: String::new(), greeting: "hi".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // Infinite spin must trap on out-of-fuel.
  let fuel_err = handle.call_service_bytes("trap", "spin_forever", &[]).await.unwrap_err();
  assert!(matches!(fuel_err.trap_kind(), Some(cordis_package_wasm::WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel trap kind, got: {fuel_err:?}");

  // 64 MiB allocation under 8 MiB StoreLimits must trap specifically on MemoryLimitExceeded.
  let mem_err = handle.call_service_bytes("trap", "alloc_huge", &[]).await.unwrap_err();
  assert!(
    matches!(mem_err.trap_kind(), Some(cordis_package_wasm::WasmTrapKind::MemoryLimitExceeded { max_memory_bytes }) if *max_memory_bytes == 8 * 1024 * 1024),
    "expected MemoryLimitExceeded(8 MiB) trap kind, got: {mem_err:?}"
  );

  fiber.dispose().await.unwrap();
}

type KvStoreMap = BTreeMap<(String, String), Vec<u8>>;

fn build_kv_rpc_service(store: Arc<Mutex<KvStoreMap>>, call_counter: Option<Arc<AtomicUsize>>) -> Arc<WasmRpcService> {
  use cordis_package_sdk::services::kv::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest,
    KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest,
  };

  Arc::new(WasmRpcService::new_sync_with_context(SERVICE_KV, move |_caller, method, payload| {
    if let Some(counter) = &call_counter {
      counter.fetch_add(1, Ordering::Release);
    }
    let mut map = store.lock().unwrap();
    match method {
      "set" => {
        let req: KvSetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        map.insert((req.store, req.key), req.value);
        Ok(Vec::new())
      }
      "set_with_ttl" => {
        let req: KvSetWithTtlRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        map.insert((req.store, req.key), req.value);
        Ok(Vec::new())
      }
      "get" => {
        let req: KvGetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        encode_postcard(&KvGetResponse { value: map.get(&(req.store, req.key)).cloned() }).map_err(|e| e.to_string())
      }
      "exists" => {
        let req: KvExistsRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        encode_postcard(&KvExistsResponse { exists: map.contains_key(&(req.store, req.key)) }).map_err(|e| e.to_string())
      }
      "delete" => {
        let req: KvDeleteRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        encode_postcard(&KvDeleteResponse { deleted: map.remove(&(req.store, req.key)).is_some() }).map_err(|e| e.to_string())
      }
      "list_keys" => {
        let req: KvListKeysRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let keys = map.keys().filter(|(s, _)| s == &req.store).map(|(_, k)| k.clone()).collect();
        encode_postcard(&KvListKeysResponse { keys }).map_err(|e| e.to_string())
      }
      "list_keys_prefix" => {
        let req: KvListKeysPrefixRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let keys = map.keys().filter(|(s, k)| s == &req.store && k.starts_with(&req.prefix)).map(|(_, k)| k.clone()).collect();
        encode_postcard(&KvListKeysResponse { keys }).map_err(|e| e.to_string())
      }
      "increment" => {
        let req: KvIncrementRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let current = map.get(&(req.store.clone(), req.key.clone())).and_then(|b| b.as_slice().try_into().ok()).map_or(0i64, i64::from_le_bytes);
        let next = current.saturating_add(req.delta);
        map.insert((req.store, req.key), next.to_le_bytes().to_vec());
        encode_postcard(&KvIncrementResponse { value: next }).map_err(|e| e.to_string())
      }
      other => Err(format!("unknown kv method: {other}")),
    }
  }))
}

async fn guest_kv_call<Req: Serialize, Res: for<'de> Deserialize<'de>>(handle: &cordis_package_wasm::WasmPluginHandle, svc_name: &str, method: &str, req: &Req) -> Res {
  let proxy_req = ProxyCallRequest { service: SERVICE_KV.into(), method: method.into(), payload: encode_postcard(req).unwrap() };
  let raw = handle.call_service_bytes(svc_name, "proxy_call", &encode_postcard(&proxy_req).unwrap()).await.unwrap();
  decode_postcard(&raw).unwrap()
}

#[tokio::test]
async fn byte_bus_kv_rpc_and_concurrent_pool() {
  use cordis_package_sdk::services::kv::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest,
    KvListKeysResponse, KvSetRequest,
  };

  let ctx = Context::new();
  let kv_store: Arc<Mutex<KvStoreMap>> = Arc::new(Mutex::new(BTreeMap::new()));
  ctx.provide_named(SERVICE_KV, build_kv_rpc_service(Arc::clone(&kv_store), None)).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm = guest_wasm_bytes();
  let sig = sign_wasm_artifact(kp.secret_key(), wasm, Some("kv-guest".into()), None).unwrap();

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_concurrent_instances = 4;

  let loader = WasmPluginLoader::new(limits).unwrap().with_trusted_key(kp.public_key().clone()).with_allowed_inject([SERVICE_KV]).with_allowed_provides(["kv_client"]);
  let manifest_base = WasmPluginManifest::new("kv-guest").with_inject([SERVICE_KV]).with_allowed_provides(["kv_client"]);
  let manifest = manifest_base.clone().with_signature(sign_wasm_artifact(kp.secret_key(), wasm, None, Some(&manifest_base)).unwrap());
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("kv-guest").into(), bytes: (wasm.to_vec()) },
      cordis_package_wasm::CompileOptions { envelope: Some((sig).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: Some(obs.clone()) }).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "kv_client".into(), subscribe_topic: String::new(), greeting: "kv".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // 1. Canonical set/get/exists/increment roundtrip over real postcard byte-bus.
  let store = "default";
  for (key, val) in [("item:01", b"v1".as_slice()), ("item:02", b"v2".as_slice()), ("item:03", b"v3".as_slice()), ("other:01", b"o1".as_slice())] {
    let (): () = guest_kv_call(&handle, "kv_client", "set", &KvSetRequest { store: store.into(), key: key.into(), value: val.to_vec() }).await;
  }

  let got: KvGetResponse = guest_kv_call(&handle, "kv_client", "get", &KvGetRequest { store: store.into(), key: "item:01".into() }).await;
  assert_eq!(got, KvGetResponse { value: Some(b"v1".to_vec()) });
  let missing: KvGetResponse = guest_kv_call(&handle, "kv_client", "get", &KvGetRequest { store: store.into(), key: "missing".into() }).await;
  assert_eq!(missing, KvGetResponse { value: None });

  let exists: KvExistsResponse = guest_kv_call(&handle, "kv_client", "exists", &KvExistsRequest { store: store.into(), key: "item:02".into() }).await;
  assert_eq!(exists, KvExistsResponse { exists: true });

  let inc1: KvIncrementResponse = guest_kv_call(&handle, "kv_client", "increment", &KvIncrementRequest { store: store.into(), key: "counter".into(), delta: 5, ttl_ms: None }).await;
  let inc2: KvIncrementResponse = guest_kv_call(&handle, "kv_client", "increment", &KvIncrementRequest { store: store.into(), key: "counter".into(), delta: 3, ttl_ms: None }).await;
  assert_eq!((inc1.value, inc2.value), (5, 8));

  // 2. Canonical list_keys and list_keys_prefix queries.
  let all_keys: KvListKeysResponse = guest_kv_call(&handle, "kv_client", "list_keys", &KvListKeysRequest { store: store.into() }).await;
  assert_eq!(all_keys.keys, vec!["counter", "item:01", "item:02", "item:03", "other:01"]);

  let prefixed: KvListKeysResponse = guest_kv_call(&handle, "kv_client", "list_keys_prefix", &KvListKeysPrefixRequest { store: store.into(), prefix: "item:".into() }).await;
  assert_eq!(prefixed.keys, vec!["item:01", "item:02", "item:03"]);

  // 3. Canonical delete + verify deletion.
  let del_ok: KvDeleteResponse = guest_kv_call(&handle, "kv_client", "delete", &KvDeleteRequest { store: store.into(), key: "item:02".into() }).await;
  let del_miss: KvDeleteResponse = guest_kv_call(&handle, "kv_client", "delete", &KvDeleteRequest { store: store.into(), key: "nonexistent".into() }).await;
  assert_eq!((del_ok.deleted, del_miss.deleted), (true, false));
  let after_del: KvGetResponse = guest_kv_call(&handle, "kv_client", "get", &KvGetRequest { store: store.into(), key: "item:02".into() }).await;
  assert_eq!(after_del, KvGetResponse { value: None });

  // 4. Concurrent canonical SERVICE_KV RPC calls across the pooled guest (`max_concurrent_instances = 4`).
  let mut tasks = Vec::new();
  for worker in 0..8usize {
    let h = handle.clone();
    tasks.push(tokio::spawn(async move {
      let worker_store = format!("worker-{worker:02}");
      let prefix = format!("w{worker:02}:");
      let entries: Vec<(String, Vec<u8>)> = (0..4).map(|i| (format!("{prefix}{i:02}"), format!("val-{worker}-{i}").into_bytes())).collect();
      for (key, value) in &entries {
        let (): () = guest_kv_call(&h, "kv_client", "set", &KvSetRequest { store: worker_store.clone(), key: key.clone(), value: value.clone() }).await;
      }

      for (key, expected) in &entries {
        let resp: KvGetResponse = guest_kv_call(&h, "kv_client", "get", &KvGetRequest { store: worker_store.clone(), key: key.clone() }).await;
        assert_eq!(resp.value.as_deref(), Some(expected.as_slice()));
      }

      let listed: KvListKeysResponse = guest_kv_call(&h, "kv_client", "list_keys_prefix", &KvListKeysPrefixRequest { store: worker_store.clone(), prefix: prefix.clone() }).await;
      let expected_keys: Vec<String> = entries.iter().map(|(k, _)| k.clone()).collect();
      assert_eq!(listed.keys, expected_keys);

      for (key, _) in &entries {
        let del: KvDeleteResponse = guest_kv_call(&h, "kv_client", "delete", &KvDeleteRequest { store: worker_store.clone(), key: key.clone() }).await;
        assert!(del.deleted);
      }
    }));
  }
  for task in tasks {
    task.await.unwrap();
  }

  fiber.dispose().await.unwrap();
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn byte_bus_kv_pagination_cas_and_batch_e2e() {
  use cordis_package_sdk::services::kv::{
    KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvGetManyRequest, KvGetManyResponse, KvGetVersionedRequest, KvGetVersionedResponse,
    KvListKeysPageRequest, KvListKeysPageResponse, KvSetEntry, KvSetManyRequest,
  };
  use cordis_package_wasm::bridges::{KvStore, kv_rpc_service};

  let ctx = Context::new();
  let kv_store = KvStore::new();
  ctx.provide_named(SERVICE_KV, Arc::new(kv_rpc_service(kv_store))).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm = guest_wasm_bytes();
  let sig = sign_wasm_artifact(kp.secret_key(), wasm, Some("kv-e2e".into()), None).unwrap();

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_concurrent_instances = 4;

  let loader = WasmPluginLoader::new(limits).unwrap().with_trusted_key(kp.public_key().clone()).with_allowed_inject([SERVICE_KV]).with_allowed_provides(["kv_e2e"]).with_allowed_kv_stores(["app"]);
  let manifest_base = WasmPluginManifest::new("kv-e2e").with_inject([SERVICE_KV]).with_allowed_provides(["kv_e2e"]).with_allowed_kv_stores(["app"]);
  let manifest = manifest_base.clone().with_signature(sign_wasm_artifact(kp.secret_key(), wasm, None, Some(&manifest_base)).unwrap());
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: "kv-e2e".into(), bytes: wasm.to_vec() },
      cordis_package_wasm::CompileOptions { envelope: Some(sig), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest), observer: Some(obs.clone()) }).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "kv_e2e".into(), subscribe_topic: String::new(), greeting: "kv".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // 1. set_many + get_many over real WASM byte-bus.
  let (): () = guest_kv_call(
    &handle,
    "kv_e2e",
    "set_many",
    &KvSetManyRequest {
      store: "app".into(),
      entries: vec![
        KvSetEntry { key: "u:01".into(), value: b"alice".to_vec(), ttl_ms: None },
        KvSetEntry { key: "u:02".into(), value: b"bob".to_vec(), ttl_ms: None },
        KvSetEntry { key: "u:03".into(), value: b"carol".to_vec(), ttl_ms: None },
        KvSetEntry { key: "cfg".into(), value: b"v1".to_vec(), ttl_ms: None },
      ],
    },
  )
  .await;

  let batch: KvGetManyResponse = guest_kv_call(&handle, "kv_e2e", "get_many", &KvGetManyRequest { store: "app".into(), keys: vec!["u:02".into(), "missing".into(), "u:01".into()] }).await;
  assert_eq!(batch.values, vec![Some(b"bob".to_vec()), None, Some(b"alice".to_vec())]);

  // 2. list_keys_page cursor traversal over real WASM byte-bus.
  let p1: KvListKeysPageResponse = guest_kv_call(&handle, "kv_e2e", "list_keys_page", &KvListKeysPageRequest { store: "app".into(), prefix: Some("u:".into()), cursor: None, limit: Some(2) }).await;
  assert_eq!(p1.keys, vec!["u:01", "u:02"]);
  assert_eq!(p1.next_cursor.as_deref(), Some("u:02"));
  let p2: KvListKeysPageResponse =
    guest_kv_call(&handle, "kv_e2e", "list_keys_page", &KvListKeysPageRequest { store: "app".into(), prefix: Some("u:".into()), cursor: p1.next_cursor, limit: Some(2) }).await;
  assert_eq!(p2.keys, vec!["u:03"]);
  assert_eq!(p2.next_cursor, None);

  // 3. get_versioned + concurrent compare_and_swap across pooled WASM instances.
  let ver: KvGetVersionedResponse = guest_kv_call(&handle, "kv_e2e", "get_versioned", &KvGetVersionedRequest { store: "app".into(), key: "cfg".into() }).await;
  let initial_ver = ver.entry.expect("cfg present").version;
  let mut tasks = Vec::new();
  for i in 0..4usize {
    let h = handle.clone();
    tasks.push(tokio::spawn(async move {
      let resp: KvCompareAndSwapResponse = guest_kv_call(
        &h,
        "kv_e2e",
        "compare_and_swap",
        &KvCompareAndSwapRequest { store: "app".into(), key: "cfg".into(), expected_version: Some(initial_ver), value: format!("w{i}").into_bytes(), ttl_ms: None },
      )
      .await;
      matches!(resp.result, KvCasResult::Swapped { .. })
    }));
  }
  let mut swapped = 0usize;
  for t in tasks {
    if t.await.unwrap() {
      swapped += 1;
    }
  }
  assert_eq!(swapped, 1, "exactly one pooled WASM guest CAS must commit");

  // 4. delete_many over real WASM byte-bus.
  let del: KvDeleteManyResponse = guest_kv_call(&handle, "kv_e2e", "delete_many", &KvDeleteManyRequest { store: "app".into(), keys: vec!["u:01".into(), "u:03".into(), "missing".into()] }).await;
  assert_eq!(del.deleted, 2);

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn byte_bus_enforces_payload_overflow_on_host_call_and_service_return() {
  use cordis_package_sdk::services::kv::KvGetRequest;

  let ctx = Context::new();
  let kv_store: Arc<Mutex<KvStoreMap>> = Arc::new(Mutex::new(BTreeMap::new()));
  let kv_calls = Arc::new(AtomicUsize::new(0));
  ctx.provide_named(SERVICE_KV, build_kv_rpc_service(Arc::clone(&kv_store), Some(Arc::clone(&kv_calls)))).unwrap();

  let max_payload = 512usize;
  kv_store.lock().unwrap().insert(("default".into(), "oversized".into()), vec![0xABu8; max_payload + 1]);

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_payload_bytes = max_payload;

  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["overflow"]);
  let wasm = guest_wasm_bytes();
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("overflow-test").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_KV]), manifest: None, observer: Some(obs.clone()) }).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "overflow".into(), subscribe_topic: String::new(), greeting: "ovf".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // 1. Oversized request payload is rejected before invoking the guest or host service.
  let oversized_req = ProxyCallRequest { service: SERVICE_KV.into(), method: "set".into(), payload: vec![0xCCu8; max_payload + 1] };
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
  let oversized_resp_req = ProxyCallRequest { service: SERVICE_KV.into(), method: "get".into(), payload: encode_postcard(&KvGetRequest { store: "default".into(), key: "oversized".into() }).unwrap() };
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
  let attacker_compiled = attacker_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("attacker").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let attacker_comp = attacker_loader.into_component(attacker_compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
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
  let victim_compiled = victim_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("victim").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let victim_obs = WasmPluginObserver::new();
  let victim_comp =
    victim_loader.into_component(victim_compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_KV]), manifest: None, observer: Some(victim_obs.clone()) }).unwrap();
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
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm.to_vec()) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::InvalidManifest(_))
    ));
  }

  // 2. Even if granted via loader capabilities, host::provide rejects reserved names at runtime.
  let active_loader =
    WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["probe_svc", SERVICE_KV, "__cordis_internal"]);
  let compiled = active_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("reserved-runtime").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs = WasmPluginObserver::new();
  let comp = active_loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_KV]), manifest: None, observer: Some(obs.clone()) }).unwrap();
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
  let comp1 = loader1
    .into_component(
      loader1.compile(cordis_package_wasm::WasmSource::Bytes { name: ("owner-1").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let cfg1 = WasmPluginConfig::from_value(&E2eConfig { service_name: "shared_svc".into(), subscribe_topic: String::new(), greeting: "owner1".into() }).unwrap();
  let fiber1 = ctx.components().use_component_with(comp1, Arc::new(cfg1), FiberOptions::default()).unwrap();
  assert_eq!(fiber1.settle().await, FiberSnapshot::Active);

  // Plugin 2 owns "plugin2_svc" and is also allowed to provide "shared_svc" (and call it).
  let loader2 = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["plugin2_svc", "shared_svc"]);
  let obs2 = WasmPluginObserver::new();
  let comp2 = loader2
    .into_component(
      loader2.compile(cordis_package_wasm::WasmSource::Bytes { name: ("owner-2").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["shared_svc"]), manifest: None, observer: Some(obs2.clone()) },
    )
    .unwrap();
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
  let comp3 = loader3
    .into_component(
      loader3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("caller-3").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["shared_svc"]), manifest: None, observer: Some(obs3.clone()) },
    )
    .unwrap();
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
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cap-limit").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(obs.clone()) },
    )
    .unwrap();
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
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("wire-cache").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty().optional_name("wire_dyn"), manifest: None, observer: Some(obs.clone()) },
    )
    .unwrap();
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
  let comp_b = loader_b
    .into_component(
      loader_b.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cycle-b").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["bridge_a"]), manifest: None, observer: Some(obs_b.clone()) },
    )
    .unwrap();
  let cfg_b = WasmPluginConfig::from_value(&E2eConfig { service_name: "cycle_b".into(), subscribe_topic: String::new(), greeting: "b".into() }).unwrap();
  let fiber_b = ctx.components().use_component_with(comp_b, Arc::new(cfg_b), FiberOptions::default()).unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let loader_a = WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["cycle_a"]);
  let comp_a = loader_a
    .into_component(
      loader_a.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cycle-a").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["bridge_a", "cycle_b"]), manifest: None, observer: Some(obs_a.clone()) },
    )
    .unwrap();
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
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("timeout-plugin").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["stalled_host"]), manifest: None, observer: Some(obs.clone()) },
    )
    .unwrap();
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
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("inbound-bound").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(obs.clone()) },
    )
    .unwrap();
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
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("dispose-cancel").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["blocking_host"]), manifest: None, observer: Some(obs.clone()) },
    )
    .unwrap();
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
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("emit-fail-closed").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(obs.clone()) },
    )
    .unwrap();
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
  let hop_comp = hop_loader
    .into_component(
      hop_loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("emit-hop-limit").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(hop_obs.clone()) },
    )
    .unwrap();
  let hop_cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "hop_svc".into(), subscribe_topic: String::new(), greeting: "h".into() }).unwrap();
  let hop_fiber = ctx.components().use_component_with(hop_comp, Arc::new(hop_cfg), FiberOptions::default()).unwrap();
  assert_eq!(hop_fiber.settle().await, FiberSnapshot::Active);
  let hop_handle = hop_obs.latest_handle().unwrap();

  let hop_err = hop_handle.call_service_bytes("hop_svc", "emit_topic", &encode_postcard(&ok_req).unwrap()).await.unwrap_err();
  assert!(hop_err.to_string().contains("hop limit"), "expected hop limit error, got: {hop_err}");
  assert!(hop_logs.lock().unwrap().iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Warn && msg.contains("hop limit")), "expected Warn log sink entry for hop limit exhaustion");
  hop_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn sdk_rpc_all_nine_services_on_raw_emit_and_dispose_e2e() {
  use cordis_core::EventOptions;
  use cordis_package_sdk::fs::{
    DirEntry, EntryType, MkdirRequest, ReadDirRequest, ReadDirResponse, ReadFileRequest, ReadFileResponse, RemoveRequest, RenameRequest, StatRequest, Stats, WriteFileRequest,
  };
  use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
  use cordis_package_sdk::services::http::{
    HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse,
    HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
  };
  use cordis_package_sdk::services::kv::{
    KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest,
    KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest,
  };
  use cordis_package_sdk::services::logger::LogEntry;
  use cordis_package_sdk::services::server::{RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse};
  use cordis_package_sdk::services::ssr::{
    FragmentBody, HeadElement, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse,
    RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
  };
  use cordis_package_sdk::services::timer::{
    CancelTimerRequest, CancelTimerResponse, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerInfo, NamedTimerRequest, PauseNamedTimerResponse, ResumeNamedTimerResponse, ScheduleCronRequest,
    ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
  };
  use cordis_package_sdk::services::variables::{VariableGetRequest, VariableGetResponse, VariableListKeysResponse};
  use cordis_package_sdk::services::{SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES};
  use cordis_package_wasm::WasmEvent;

  let ctx = Context::new();
  let calls_log: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));

  // 1. fs service
  let fs_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let fs_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_FS,
      Arc::new(WasmRpcService::new_sync(SERVICE_FS, move |method, payload| {
        fs_log.lock().unwrap().push((SERVICE_FS.to_owned(), method.to_owned()));
        let mut files = fs_files.lock().unwrap();
        match method {
          "mkdir" => {
            let req: MkdirRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert!(req.recursive && req.path == "/data/sub");
            Ok(Vec::new())
          }
          "write_file" => {
            let req: WriteFileRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            files.insert(req.path, req.data);
            Ok(Vec::new())
          }
          "read_file" => {
            let req: ReadFileRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let data = files.get(&req.path).cloned().ok_or_else(|| format!("missing {}", req.path))?;
            encode_postcard(&ReadFileResponse { data }).map_err(|e| e.to_string())
          }
          "stat" => {
            let req: StatRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let len = files.get(&req.path).map_or(0, Vec::len) as u64;
            encode_postcard(&Stats { entry_type: EntryType::File, size: len, mtime_ms: 1, mode: Some(0o644), ino: None, dev: None, version: None }).map_err(|e| e.to_string())
          }
          "read_dir" => {
            let req: ReadDirRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.path, "/data/sub");
            let entries = files.keys().filter_map(|k| k.strip_prefix("/data/sub/")).map(|name| DirEntry { name: name.to_owned(), entry_type: EntryType::File }).collect();
            encode_postcard(&ReadDirResponse { entries }).map_err(|e| e.to_string())
          }
          "rename" => {
            let req: RenameRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let v = files.remove(&req.from).ok_or_else(|| format!("missing {}", req.from))?;
            files.insert(req.to, v);
            Ok(Vec::new())
          }
          "remove" => {
            let req: RemoveRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            files.remove(&req.path);
            Ok(Vec::new())
          }
          other => Err(format!("unknown fs method {other}")),
        }
      })),
    )
    .unwrap();

  // 2. http service
  let http_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_HTTP,
      Arc::new(WasmRpcService::new_sync(SERVICE_HTTP, move |method, payload| {
        http_log.lock().unwrap().push((SERVICE_HTTP.to_owned(), method.to_owned()));
        match method {
          "request" => {
            let req: HttpRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let body = if req.body.is_empty() { b"pong".to_vec() } else { req.body };
            encode_postcard(&HttpResponse { status: 200, headers: vec![("x-ok".into(), "1".into())], body }).map_err(|e| e.to_string())
          }
          "stream_open" => {
            let req: HttpStreamOpenRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.url, "https://api.example.test/stream");
            encode_postcard(&HttpStreamOpenResponse { stream_id: 101, status: 200, headers: Vec::new() }).map_err(|e| e.to_string())
          }
          "stream_read" => {
            let req: HttpStreamReadRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.stream_id, 101);
            encode_postcard(&HttpStreamReadResponse { chunk: b"chunk-1".to_vec(), eof: true }).map_err(|e| e.to_string())
          }
          "stream_close" => {
            let req: HttpStreamCloseRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&HttpStreamCloseResponse { closed: req.stream_id == 101 }).map_err(|e| e.to_string())
          }
          "stream_request_open" => {
            let req: HttpStreamRequestOpenRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.method, "POST");
            encode_postcard(&HttpStreamRequestOpenResponse { stream_id: 202 }).map_err(|e| e.to_string())
          }
          "stream_write" => {
            let req: HttpStreamWriteRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.stream_id, 202);
            encode_postcard(&HttpStreamWriteResponse { written: u32::try_from(req.chunk.len()).unwrap() }).map_err(|e| e.to_string())
          }
          "stream_finish" => {
            let req: HttpStreamFinishRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&HttpStreamOpenResponse { stream_id: req.stream_id, status: 201, headers: Vec::new() }).map_err(|e| e.to_string())
          }
          other => Err(format!("unknown http method {other}")),
        }
      })),
    )
    .unwrap();

  // 3. timer service
  let timer_named: Arc<Mutex<BTreeMap<String, NamedTimerInfo>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let timer_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_TIMER,
      Arc::new(WasmRpcService::new_sync(SERVICE_TIMER, move |method, payload| {
        timer_log.lock().unwrap().push((SERVICE_TIMER.to_owned(), method.to_owned()));
        let mut named = timer_named.lock().unwrap();
        match method {
          "schedule" => {
            let req: ScheduleTimerRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.event_name, "t:one");
            encode_postcard(&ScheduleTimerResponse { timer_id: 1 }).map_err(|e| e.to_string())
          }
          "cancel" => {
            let req: CancelTimerRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&CancelTimerResponse { cancelled: req.timer_id == 1 }).map_err(|e| e.to_string())
          }
          "schedule_cron" => {
            let req: ScheduleCronRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.expression, "0 * * * *");
            encode_postcard(&ScheduleTimerResponse { timer_id: 2 }).map_err(|e| e.to_string())
          }
          "schedule_named" => {
            let req: ScheduleNamedTimerRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let info = NamedTimerInfo {
              name: req.name.clone(),
              timer_id: 3,
              kind: req.kind,
              next_run_utc_ms: Some(1_000),
              paused: false,
              last_run_utc_ms: None,
              run_count: 0,
              skipped_count: 0,
              running: false,
            };
            named.insert(req.name, info);
            encode_postcard(&ScheduleTimerResponse { timer_id: 3 }).map_err(|e| e.to_string())
          }
          "pause_named" => {
            let req: NamedTimerRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let paused = named
              .get_mut(&req.name)
              .map(|i| {
                i.paused = true;
                true
              })
              .unwrap_or(false);
            encode_postcard(&PauseNamedTimerResponse { paused }).map_err(|e| e.to_string())
          }
          "resume_named" => {
            let req: NamedTimerRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let resumed = named
              .get_mut(&req.name)
              .map(|i| {
                i.paused = false;
                true
              })
              .unwrap_or(false);
            encode_postcard(&ResumeNamedTimerResponse { resumed }).map_err(|e| e.to_string())
          }
          "get_named" => {
            let req: NamedTimerRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&GetNamedTimerResponse { info: named.get(&req.name).cloned() }).map_err(|e| e.to_string())
          }
          "list_named" => {
            let (): () = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&ListNamedTimersResponse { timers: named.values().cloned().collect() }).map_err(|e| e.to_string())
          }
          "cancel_named" => {
            let req: NamedTimerRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&CancelTimerResponse { cancelled: named.remove(&req.name).is_some() }).map_err(|e| e.to_string())
          }
          other => Err(format!("unknown timer method {other}")),
        }
      })),
    )
    .unwrap();

  // 4. logger service
  let logger_entries: Arc<Mutex<Vec<LogEntry>>> = Arc::new(Mutex::new(Vec::new()));
  let logger_entries_cb = Arc::clone(&logger_entries);
  let logger_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_LOGGER,
      Arc::new(WasmRpcService::new_sync(SERVICE_LOGGER, move |method, payload| {
        logger_log.lock().unwrap().push((SERVICE_LOGGER.to_owned(), method.to_owned()));
        assert_eq!(method, "log");
        let entry: LogEntry = decode_postcard(&payload).map_err(|e| e.to_string())?;
        logger_entries_cb.lock().unwrap().push(entry);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  // 5. env service
  let env_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_ENV,
      Arc::new(WasmRpcService::new_sync(SERVICE_ENV, move |method, payload| {
        env_log.lock().unwrap().push((SERVICE_ENV.to_owned(), method.to_owned()));
        match method {
          "get" => {
            let req: EnvGetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let value = (req.key == "APP_ENV").then(|| "test".to_owned());
            encode_postcard(&EnvGetResponse { value }).map_err(|e| e.to_string())
          }
          "list_keys" => {
            let (): () = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&EnvListResponse { keys: vec!["APP_ENV".to_owned()] }).map_err(|e| e.to_string())
          }
          other => Err(format!("unknown env method {other}")),
        }
      })),
    )
    .unwrap();

  // 6. kv service
  type KvTable = BTreeMap<(String, String), Vec<u8>>;
  let kv_data: Arc<Mutex<KvTable>> = Arc::new(Mutex::new(BTreeMap::new()));
  let kv_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_KV,
      Arc::new(WasmRpcService::new_sync(SERVICE_KV, move |method, payload| {
        kv_log.lock().unwrap().push((SERVICE_KV.to_owned(), method.to_owned()));
        let mut map = kv_data.lock().unwrap();
        match method {
          "set" => {
            let req: KvSetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            map.insert((req.store, req.key), req.value);
            Ok(Vec::new())
          }
          "set_with_ttl" => {
            let req: KvSetWithTtlRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!(req.ttl_ms, 5_000);
            map.insert((req.store, req.key), req.value);
            Ok(Vec::new())
          }
          "get" => {
            let req: KvGetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&KvGetResponse { value: map.get(&(req.store, req.key)).cloned() }).map_err(|e| e.to_string())
          }
          "exists" => {
            let req: KvExistsRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&KvExistsResponse { exists: map.contains_key(&(req.store, req.key)) }).map_err(|e| e.to_string())
          }
          "list_keys" => {
            let req: KvListKeysRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let keys = map.keys().filter(|(s, _)| s == &req.store).map(|(_, k)| k.clone()).collect();
            encode_postcard(&KvListKeysResponse { keys }).map_err(|e| e.to_string())
          }
          "list_keys_prefix" => {
            let req: KvListKeysPrefixRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let keys = map.keys().filter(|(s, k)| s == &req.store && k.starts_with(&req.prefix)).map(|(_, k)| k.clone()).collect();
            encode_postcard(&KvListKeysResponse { keys }).map_err(|e| e.to_string())
          }
          "increment" => {
            let req: KvIncrementRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&KvIncrementResponse { value: req.delta }).map_err(|e| e.to_string())
          }
          "delete" => {
            let req: KvDeleteRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&KvDeleteResponse { deleted: map.remove(&(req.store, req.key)).is_some() }).map_err(|e| e.to_string())
          }
          other => Err(format!("unknown kv method {other}")),
        }
      })),
    )
    .unwrap();

  // 7. variables service
  let var_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_VARIABLES,
      Arc::new(WasmRpcService::new_sync(SERVICE_VARIABLES, move |method, payload| {
        var_log.lock().unwrap().push((SERVICE_VARIABLES.to_owned(), method.to_owned()));
        match method {
          "get" => {
            let req: VariableGetRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let value = (req.key == "REGION").then(|| "us-west".to_owned());
            encode_postcard(&VariableGetResponse { value }).map_err(|e| e.to_string())
          }
          "list_keys" => {
            let (): () = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&VariableListKeysResponse { keys: vec!["REGION".to_owned()] }).map_err(|e| e.to_string())
          }
          other => Err(format!("unknown variables method {other}")),
        }
      })),
    )
    .unwrap();

  // 8. server service
  let srv_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_SERVER,
      Arc::new(WasmRpcService::new_sync(SERVICE_SERVER, move |method, payload| {
        srv_log.lock().unwrap().push((SERVICE_SERVER.to_owned(), method.to_owned()));
        match method {
          "register_route" => {
            let req: RegisterRouteRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!((req.method.as_str(), req.path.as_str(), req.event_name.as_str()), ("GET", "/hello", "ev.hello"));
            encode_postcard(&RegisterRouteResponse { route_id: 11 }).map_err(|e| e.to_string())
          }
          "register_streaming_route" => {
            let req: RegisterRouteRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!((req.method.as_str(), req.path.as_str(), req.event_name.as_str()), ("GET", "/stream", "ev.stream"));
            encode_postcard(&RegisterRouteResponse { route_id: 12 }).map_err(|e| e.to_string())
          }
          "unregister_route" => {
            let req: UnregisterRouteRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&UnregisterRouteResponse { removed: req.route_id == 11 }).map_err(|e| e.to_string())
          }
          other => Err(format!("unknown server method {other}")),
        }
      })),
    )
    .unwrap();

  // 9. ssr service
  let ssr_log = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_SSR,
      Arc::new(WasmRpcService::new_sync(SERVICE_SSR, move |method, payload| {
        ssr_log.lock().unwrap().push((SERVICE_SSR.to_owned(), method.to_owned()));
        match method {
          "register_head_hook" => {
            let req: RegisterHeadHookRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            assert_eq!((req.event_name.as_str(), req.priority), ("head.ev", 10));
            encode_postcard(&RegisterHeadHookResponse { hook_id: 21 }).map_err(|e| e.to_string())
          }
          "unregister_head_hook" => {
            let req: UnregisterHeadHookRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&UnregisterHeadHookResponse { removed: req.hook_id == 21 }).map_err(|e| e.to_string())
          }
          "register_slot_provider" => {
            let req: RegisterSlotProviderRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let slot_id = match req.source {
              SlotProviderSource::Text(ref t) if req.slot_name == "nav" && t == "<nav/>" => 31,
              SlotProviderSource::Event(ref e) if req.slot_name == "hero" && e == "ev.hero" => 32,
              other => return Err(format!("unexpected slot provider: {other:?}")),
            };
            encode_postcard(&RegisterSlotProviderResponse { slot_id }).map_err(|e| e.to_string())
          }
          "unregister_slot_provider" => {
            let req: UnregisterSlotProviderRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&UnregisterSlotProviderResponse { removed: req.slot_id == 31 }).map_err(|e| e.to_string())
          }
          "render_fragment" => {
            let req: RenderFragmentRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&RenderFragmentResponse { head: vec![HeadElement::Style("body{}".into())], body: FragmentBody::Text(format!("{}:{}", req.fragment, req.path)) }).map_err(|e| e.to_string())
          }
          "render_template" => {
            let req: RenderTemplateRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
            encode_postcard(&RenderTemplateResponse { html: format!("<h1>{}</h1>", req.template_id) }).map_err(|e| e.to_string())
          }
          other => Err(format!("unknown ssr method {other}")),
        }
      })),
    )
    .unwrap();

  let disposed_events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let disp_sink = Arc::clone(&disposed_events);
  let _ev_disp = ctx
    .events()
    .on::<WasmEvent, _>(
      move |ev| {
        if ev.event_name == "e2e:disposed" {
          let val: String = decode_postcard(&ev.payload).unwrap();
          disp_sink.lock().unwrap().push(val);
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let wasm = guest_wasm_bytes();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard)
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_provides(["sdk_rpc"])
    .with_allowed_events(["raw:topic", "e2e:disposed"]);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("sdk-rpc-e2e").into(), bytes: (wasm.to_vec()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let obs = WasmPluginObserver::new();
  let inject = Inject::from_names([SERVICE_FS, SERVICE_HTTP, SERVICE_TIMER, SERVICE_LOGGER, SERVICE_ENV, SERVICE_KV, SERVICE_VARIABLES, SERVICE_SERVER, SERVICE_SSR]);
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject, manifest: None, observer: Some(obs.clone()) }).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "sdk_rpc".into(), subscribe_topic: String::new(), greeting: "sdk".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  // Execute all 46 typed SDK RPC wrappers across all 9 services over Wasmtime.
  let verified_count: u32 = handle.call_service_typed("sdk_rpc", "exercise_all_sdk_rpc", &()).await.unwrap();
  assert_eq!(verified_count, 46);
  let captured_logger_entries = logger_entries.lock().unwrap().clone();
  assert_eq!(captured_logger_entries, vec![LogEntry::info("e2e", "sdk-rpc").field("k", "v"), LogEntry::trace("e2e", "sdk-rpc-trace").field("k1", "v1").fields([("k2", "v2")])]);
  let recorded = calls_log.lock().unwrap().clone();
  for expected in [
    (SERVICE_FS, "mkdir"),
    (SERVICE_FS, "write_file"),
    (SERVICE_FS, "read_file"),
    (SERVICE_FS, "stat"),
    (SERVICE_FS, "read_dir"),
    (SERVICE_FS, "rename"),
    (SERVICE_FS, "remove"),
    (SERVICE_HTTP, "request"),
    (SERVICE_HTTP, "stream_open"),
    (SERVICE_HTTP, "stream_read"),
    (SERVICE_HTTP, "stream_close"),
    (SERVICE_HTTP, "stream_request_open"),
    (SERVICE_HTTP, "stream_write"),
    (SERVICE_HTTP, "stream_finish"),
    (SERVICE_TIMER, "schedule"),
    (SERVICE_TIMER, "cancel"),
    (SERVICE_TIMER, "schedule_cron"),
    (SERVICE_TIMER, "schedule_named"),
    (SERVICE_TIMER, "pause_named"),
    (SERVICE_TIMER, "resume_named"),
    (SERVICE_TIMER, "get_named"),
    (SERVICE_TIMER, "list_named"),
    (SERVICE_TIMER, "cancel_named"),
    (SERVICE_LOGGER, "log"),
    (SERVICE_ENV, "get"),
    (SERVICE_ENV, "list_keys"),
    (SERVICE_KV, "set"),
    (SERVICE_KV, "set_with_ttl"),
    (SERVICE_KV, "get"),
    (SERVICE_KV, "exists"),
    (SERVICE_KV, "list_keys"),
    (SERVICE_KV, "list_keys_prefix"),
    (SERVICE_KV, "increment"),
    (SERVICE_KV, "delete"),
    (SERVICE_VARIABLES, "get"),
    (SERVICE_VARIABLES, "list_keys"),
    (SERVICE_SERVER, "register_route"),
    (SERVICE_SERVER, "register_streaming_route"),
    (SERVICE_SERVER, "unregister_route"),
    (SERVICE_SSR, "register_head_hook"),
    (SERVICE_SSR, "unregister_head_hook"),
    (SERVICE_SSR, "register_slot_provider"),
    (SERVICE_SSR, "unregister_slot_provider"),
    (SERVICE_SSR, "render_fragment"),
    (SERVICE_SSR, "render_template"),
  ] {
    assert!(recorded.iter().any(|(s, m)| s == expected.0 && m == expected.1), "missing host RPC call {expected:?}");
  }

  // Verify on_raw + typed emit round-trip.
  handle.call_service_bytes("sdk_rpc", "subscribe_raw", &encode_postcard("raw:topic").unwrap()).await.unwrap();
  let delivered: u32 = handle.call_service_typed("sdk_rpc", "emit_typed", &EmitRequest { topic: "raw:topic".into(), payload: b"raw-hello".to_vec() }).await.unwrap();
  assert_eq!(delivered, 1);
  let received: Vec<(String, Vec<u8>)> = tokio::time::timeout(std::time::Duration::from_secs(5), async {
    loop {
      let batch: Vec<(String, Vec<u8>)> = handle.call_service_typed("sdk_rpc", "take_events", &()).await.unwrap();
      if !batch.is_empty() {
        break batch;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("timed out waiting for raw:topic delivery");
  assert_eq!(received.len(), 1);
  assert_eq!(received[0].0, "raw:topic");
  assert_eq!(decode_postcard::<Vec<u8>>(&received[0].1).unwrap(), b"raw-hello");

  // Verify on_dispose emits "e2e:disposed" -> "ok" on fiber disposal.
  fiber.dispose().await.unwrap();
  assert_eq!(*disposed_events.lock().unwrap(), vec!["ok".to_owned()]);
}

#[tokio::test]
async fn inbound_streaming_large_body_early_reject_ownership_and_duplex_e2e() {
  use cordis_package_sdk::services::SERVICE_SERVER;
  use cordis_package_wasm::WasmRpcCallerContext;
  use cordis_package_wasm::bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
  use cordis_package_wasm::wire::services::server::{HttpRequestBodyCloseRequest, HttpRequestBodyReadRequest};
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
  use futures_util::StreamExt;
  use std::collections::HashSet;
  use tokio::sync::{Notify, oneshot};

  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let registry = ServerRouteRegistry::new();
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach bridge");
  let srv_svc = Arc::new(server_rpc_service(registry.clone()));
  let _srv_disp = ctx.provide_named(SERVICE_SERVER, Arc::clone(&srv_svc)).unwrap();

  let (tx_sid, rx_sid) = oneshot::channel::<u64>();
  let tx_sid = Arc::new(Mutex::new(Some(tx_sid)));
  let release_gate = Arc::new(Notify::new());
  let release_cb = Arc::clone(&release_gate);
  let _gate_disp = ctx
    .provide_named(
      "stream_gate",
      Arc::new(WasmRpcService::new("stream_gate", move |_m, payload| {
        let tx_sid = Arc::clone(&tx_sid);
        let release_cb = Arc::clone(&release_cb);
        let payload = payload.to_vec();
        Box::pin(async move {
          let sid = u64::from_le_bytes(payload.try_into().map_err(|_| "expected 8-byte stream_id".to_owned())?);
          if let Some(tx) = tx_sid.lock().unwrap().take() {
            let _ = tx.send(sid);
          }
          release_cb.notified().await;
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let wasm = guest_wasm_bytes();
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  // e2e_guest is compiled in unoptimized debug mode, where postcard Vec<u8> deserialization of 1.5 MiB consumes >1B fuel.
  limits.initial_fuel = None;
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["stream_e2e", SERVICE_SERVER]).with_allowed_events(["e2e:disposed"]);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: "inbound-stream-e2e".into(), bytes: wasm.to_vec() }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs = WasmPluginObserver::new();
  let comp =
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_SERVER, "stream_gate"]), manifest: None, observer: Some(obs.clone()) }).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "stream_e2e".into(), subscribe_topic: String::new(), greeting: "s".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let route_ids: Vec<u64> = handle.call_service_typed("stream_e2e", "register_inbound_streaming_routes", &()).await.unwrap();
  assert_eq!(route_ids.len(), 2);

  // 1. Stream a 1.5 MiB body (> DEFAULT_MAX_PAYLOAD_BYTES = 1 MiB) across 24 x 64 KiB request_body_read pulls.
  let payload_len = 1_536 * 1024usize;
  let big_payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
  let mut expected_chunks: u64 = 0;
  let mut expected_sig: u64 = 0;
  for chunk in big_payload.chunks(64 * 1024) {
    expected_chunks += 1;
    let first = u64::from(chunk[0]);
    let last = u64::from(chunk[chunk.len() - 1]);
    expected_sig = expected_sig.wrapping_mul(31).wrapping_add(first).wrapping_mul(31).wrapping_add(last);
  }
  let mut headers = Headers::new();
  headers.append("content-length", payload_len.to_string());
  let resp = server.inject(Request::new("POST", "/stream-upload", headers, Some(big_payload), BodyLimit::from_bytes(usize::MAX))).await;
  let body_bytes = match resp.body {
    FinalizedBody::Bytes(b) => b.to_vec(),
    other => panic!("expected buffered response body, got {:?}", std::mem::discriminant(&other)),
  };
  assert_eq!(resp.status, 200, "unexpected status {}, body: {}, obs: {:?}", resp.status, String::from_utf8_lossy(&body_bytes), obs.snapshot());
  assert_eq!(String::from_utf8(body_bytes).unwrap(), format!("{payload_len}:{expected_chunks}:{expected_sig}"));
  assert_eq!(registry.active_inbound_stream_count(), 0, "inbound stream slot must be released after completion");

  // 2. Early rejection without reading the body must return 401 and release the inbound stream slot.
  let mut reject_headers = Headers::new();
  reject_headers.append("x-reject", "1");
  let reject_resp = server.inject(Request::new("POST", "/stream-upload", reject_headers, Some(vec![0xAB; 256 * 1024]), BodyLimit::from_bytes(usize::MAX))).await;
  assert_eq!(reject_resp.status, 401);
  assert_eq!(registry.active_inbound_stream_count(), 0, "inbound stream slot must be released on early rejection");

  // 3. Cross-plugin ownership rejection: pause while Plugin A holds an open body_stream_id and verify Plugin B cannot read or close it.
  let mut gate_headers = Headers::new();
  gate_headers.append("x-gate", "1");
  let server_bg = server.clone();
  let gated_req = tokio::spawn(async move { server_bg.inject(Request::new("POST", "/stream-upload", gate_headers, Some(b"owned-secret".to_vec()), BodyLimit::from_bytes(1024))).await });
  let active_sid = tokio::time::timeout(std::time::Duration::from_secs(5), rx_sid).await.expect("must receive body_stream_id").unwrap();
  assert_eq!(registry.active_inbound_stream_count(), 1);

  let other_plugin = WasmRpcCallerContext::for_plugin(999_999, Arc::new(HashSet::new()), &WasmResourceLimits::default());
  let read_err = srv_svc.call_with_context(&other_plugin, "request_body_read", encode_postcard(&HttpRequestBodyReadRequest { stream_id: active_sid, max_bytes: Some(64) }).unwrap()).await.unwrap_err();
  assert!(read_err.contains("does not belong to caller"), "expected ownership error on read, got: {read_err}");
  let close_resp: cordis_package_wasm::wire::services::server::HttpRequestBodyCloseResponse =
    decode_postcard(&srv_svc.call_with_context(&other_plugin, "request_body_close", encode_postcard(&HttpRequestBodyCloseRequest { stream_id: active_sid }).unwrap()).await.unwrap()).unwrap();
  assert!(!close_resp.closed, "non-owner request_body_close must not close another plugin's stream");
  assert_eq!(registry.active_inbound_stream_count(), 1, "stream must remain open for owning plugin");

  release_gate.notify_one();
  let gated_resp = gated_req.await.unwrap();
  assert_eq!(gated_resp.status, 200);
  assert_eq!(registry.active_inbound_stream_count(), 0);

  // 4. Full-duplex streaming route: streams 96 KiB lowercase input in and uppercase chunks out.
  let duplex_in: Vec<u8> = (0..(96 * 1024)).map(|i| b'a' + (i % 26) as u8).collect();
  let duplex_expected: Vec<u8> = duplex_in.iter().map(u8::to_ascii_uppercase).collect();
  let duplex_resp = server.inject(Request::new("POST", "/duplex-echo", Headers::new(), Some(duplex_in), BodyLimit::from_bytes(usize::MAX))).await;
  assert_eq!(duplex_resp.status, 200);
  let mut stream = match duplex_resp.body {
    FinalizedBody::Stream { stream, .. } => stream.into_inner().unwrap(),
    other => panic!("expected streaming response body for duplex route, got {:?}", std::mem::discriminant(&other)),
  };
  let mut collected = Vec::new();
  while let Some(chunk) = stream.next().await {
    collected.extend_from_slice(&chunk.expect("duplex chunk must succeed"));
  }
  drop(stream);
  assert_eq!(collected, duplex_expected);
  assert_eq!(registry.active_inbound_stream_count(), 0, "duplex inbound stream slot must be released after outbound EOF");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn inbound_streaming_cumulative_byte_limit_returns_413_and_releases_slot() {
  use cordis_package_sdk::services::SERVICE_SERVER;
  use cordis_package_wasm::bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
  use cordis_server::{BodyLimit, Headers, Request, Server, ServerConfig};

  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let registry = ServerRouteRegistry::new().with_max_inbound_stream_bytes(64 * 1024);
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach bridge");
  let _srv_disp = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();

  let wasm = guest_wasm_bytes();
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_inbound_stream_bytes = 64 * 1024;
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["limit_e2e", SERVICE_SERVER]).with_allowed_events(["e2e:disposed"]);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: "inbound-limit-e2e".into(), bytes: wasm.to_vec() }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_SERVER]), manifest: None, observer: Some(obs.clone()) }).unwrap();
  let cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: "limit_e2e".into(), subscribe_topic: String::new(), greeting: "l".into() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let _route_ids: Vec<u64> = handle.call_service_typed("limit_e2e", "register_inbound_streaming_routes", &()).await.unwrap();

  // Payload of 128 KiB exceeds the 64 KiB cap -> must return 413 Payload Too Large and release the slot.
  let resp = server.inject(Request::new("POST", "/stream-upload", Headers::new(), Some(vec![0x55; 128 * 1024]), BodyLimit::from_bytes(usize::MAX))).await;
  assert_eq!(resp.status, 413);
  assert_eq!(registry.active_inbound_stream_count(), 0, "inbound stream slot must be released on 413 overflow");

  fiber.dispose().await.unwrap();
}
