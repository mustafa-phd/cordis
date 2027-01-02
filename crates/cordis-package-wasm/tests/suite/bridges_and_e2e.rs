//! Consolidated host bridge, AOT/trust-ceiling, and `cordis:plugin@1.0.0` byte-bus E2E tests.
#[cfg(any(feature = "bridges", feature = "bridge-server", feature = "bridge-http", feature = "bridge-ssr", feature = "bridge-timer"))]
use crate::common::rpc_call;
use crate::common::{
  self, PluginSpec, TempDir, build_plugin, compile_bytes, compile_file, compile_plugin, default_loader, escape_wat_bytes, opts_envelope, opts_manifest, permissive_loader, rpc_dec, rpc_ok, sign_bytes,
  standard_loader, with_inline_sig, write_sidecar_sig,
};
use cordis_core::{Context, EventOptions, Fiber, FiberOptions, FiberSnapshot, Inject};
use cordis_integrity::MlDsa65Keypair;
use cordis_package_sdk::SERVICE_KV;
use cordis_package_sdk::services::kv::{
  KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest,
  KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest,
};
#[cfg(any(feature = "bridges", feature = "bridge-ssr", feature = "bridge-timer", feature = "bridge-http", feature = "bridge-server"))]
use cordis_package_wasm::WasmRpcCallerContext;
#[cfg(feature = "bridge-timer")]
use cordis_package_wasm::bridges::timer::timer_rpc_service;
#[cfg(feature = "bridges")]
use cordis_package_wasm::bridges::{KvStore, kv_rpc_service};
#[cfg(feature = "bridge-server")]
use cordis_package_wasm::bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
#[cfg(feature = "bridge-ssr")]
use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
use cordis_package_wasm::wire::services::ssr::{HeadElement, HtmlNode, TemplateValue};
use cordis_package_wasm::{
  CompileOptions, CompiledWasmPlugin, ComponentOptions, TrustStore, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmEvent, WasmHostError, WasmLogLevel, WasmPluginConfig, WasmPluginHandle,
  WasmPluginHandleSlot, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmRpcService, WasmTrapKind, WasmTrustPolicy, decode_postcard,
  encode_postcard, sign_wasm_artifact,
};
#[cfg(feature = "bridge-server")]
use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
#[cfg(feature = "bridge-server")]
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "bridges", feature = "bridge-timer", feature = "bridge-server"))]
use std::collections::HashSet;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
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
fn guest_wasm_bytes() -> &'static [u8] {
  common::e2e_guest_wasm_bytes()
}
async fn mount_plugin(ctx: &Context, loader: &WasmPluginLoader, compiled: CompiledWasmPlugin, manifest: Option<WasmPluginManifest>, inject: Inject) -> (Fiber, WasmPluginHandle, WasmPluginObserver) {
  common::mount_compiled(ctx, loader, compiled, inject, manifest, WasmPluginConfig::empty(), None).await
}
async fn mount_e2e(
  ctx: &Context, loader: &WasmPluginLoader, name: &str, compile_opts: CompileOptions, inject: Inject, manifest: Option<WasmPluginManifest>, cfg: E2eConfig,
) -> (Fiber, WasmPluginHandle, WasmPluginObserver) {
  let compiled = compile_bytes(loader, name, guest_wasm_bytes().to_vec(), compile_opts).await.unwrap();
  common::mount_compiled(ctx, loader, compiled, inject, manifest, WasmPluginConfig::from_value(&cfg).unwrap(), None).await
}
fn build_rpc_caller_plugin_wasm(service: &str, method: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 192) "{}")"#, escape_wat_bytes(service.as_bytes()), escape_wat_bytes(method.as_bytes()));
  let on_call = format!(
    "(call $host_call (i32.const 64) (i32.const {}) (i32.const 192) (i32.const {}) (local.get $payload_ptr) (local.get $payload_len) (i32.const 512)) (i32.const 512)",
    service.len(),
    method.len()
  );
  compile_plugin("rpc caller", PluginSpec { host_call: true, defs: &defs, on_call: &on_call, ..Default::default() })
}
fn build_event_emitter_plugin_wasm(topic: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}")"#, escape_wat_bytes(topic.as_bytes()));
  let on_call = format!(
    r#"(call $host_emit (i32.const 64) (i32.const {len}) (i32.const 0) (i32.const 0) (i32.const 512)) (if (i32.eq (i32.load8_u (i32.const 512)) (i32.const 0)) (then (i32.store (i32.const 600) (i32.const 0)) (i32.store (i32.const 604) (i32.const 0)) (i32.store (i32.const 608) (i32.const 0)) (return (i32.const 600)) )) (i32.const 512)"#,
    len = topic.len(),
  );
  compile_plugin("event emitter", PluginSpec { host_emit: true, defs: &defs, on_call: &on_call, ..Default::default() })
}
type KvStoreMap = BTreeMap<(String, String), Vec<u8>>;
fn build_kv_rpc_service(store: Arc<Mutex<KvStoreMap>>, call_counter: Option<Arc<AtomicUsize>>) -> Arc<WasmRpcService> {
  Arc::new(WasmRpcService::new_sync_with_context(SERVICE_KV, move |_caller, method, payload| {
    if let Some(counter) = &call_counter {
      counter.fetch_add(1, Ordering::Release);
    }
    let mut map = store.lock().unwrap();
    match method {
      "set" => {
        let req: KvSetRequest = rpc_dec(&payload)?;
        map.insert((req.store, req.key), req.value);
        Ok(Vec::new())
      }
      "set_with_ttl" => {
        let req: KvSetWithTtlRequest = rpc_dec(&payload)?;
        map.insert((req.store, req.key), req.value);
        Ok(Vec::new())
      }
      "get" => {
        let req: KvGetRequest = rpc_dec(&payload)?;
        rpc_ok(&KvGetResponse { value: map.get(&(req.store, req.key)).cloned() })
      }
      "exists" => {
        let req: KvExistsRequest = rpc_dec(&payload)?;
        rpc_ok(&KvExistsResponse { exists: map.contains_key(&(req.store, req.key)) })
      }
      "delete" => {
        let req: KvDeleteRequest = rpc_dec(&payload)?;
        rpc_ok(&KvDeleteResponse { deleted: map.remove(&(req.store, req.key)).is_some() })
      }
      "list_keys" => {
        let req: KvListKeysRequest = rpc_dec(&payload)?;
        let keys = map.keys().filter(|(s, _)| s == &req.store).map(|(_, k)| k.clone()).collect();
        rpc_ok(&KvListKeysResponse { keys })
      }
      "list_keys_prefix" => {
        let req: KvListKeysPrefixRequest = rpc_dec(&payload)?;
        let keys = map.keys().filter(|(s, k)| s == &req.store && k.starts_with(&req.prefix)).map(|(_, k)| k.clone()).collect();
        rpc_ok(&KvListKeysResponse { keys })
      }
      "increment" => {
        let req: KvIncrementRequest = rpc_dec(&payload)?;
        let current = map.get(&(req.store.clone(), req.key.clone())).and_then(|b| b.as_slice().try_into().ok()).map_or(0i64, i64::from_le_bytes);
        let next = current.saturating_add(req.delta);
        map.insert((req.store, req.key), next.to_le_bytes().to_vec());
        rpc_ok(&KvIncrementResponse { value: next })
      }
      other => Err(format!("unknown kv method: {other}")),
    }
  }))
}
async fn guest_kv_call<Req: Serialize, Res: for<'de> Deserialize<'de>>(handle: &WasmPluginHandle, svc_name: &str, method: &str, req: &Req) -> Res {
  let proxy_req = ProxyCallRequest { service: SERVICE_KV.into(), method: method.into(), payload: encode_postcard(req).unwrap() };
  let raw = handle.call_service_bytes(svc_name, "proxy_call", &encode_postcard(&proxy_req).unwrap()).await.unwrap();
  decode_postcard(&raw).unwrap()
}
#[tokio::test]
async fn trust_ceilings_and_manifestless_strict_enforcement() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let (key_id, svc_name) = (trust.insert(kp.public_key().clone()).unwrap(), "trusted_backend");
  let (wasm, manifest) = (build_rpc_caller_plugin_wasm(svc_name, "ping"), WasmPluginManifest::new("signed-plugin").with_inject([svc_name]).with_allowed_events(["evt:ok"]));
  let bound_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some(manifest.name.clone()), Some(&manifest)).unwrap();
  assert!(bound_env.body.manifest_digest.is_some());
  let loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_store(trust)
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback: WasmCapabilitySet::default() });
  let ctx = Context::new();
  let _disp = ctx.provide_named(svc_name, Arc::new(WasmRpcService::new(svc_name, |_m, _p| Box::pin(async { Ok(b"pong".to_vec()) })))).unwrap();
  let compiled_detached = compile_bytes(
    &loader,
    &manifest.name,
    wasm.clone(),
    CompileOptions { envelope: Some(bound_env.clone()), provenance: None, manifest: Some(manifest.clone()), skip_if_digest: None, tuf_metadata: None },
  )
  .await
  .unwrap();
  assert_eq!(compiled_detached.signer_key_id(), Some(key_id));
  let (f_det, h_det, _) = mount_plugin(&ctx, &loader, compiled_detached, Some(manifest.clone()), Inject::from_names([svc_name])).await;
  assert_eq!(h_det.call_service("self", "run", Vec::new()).await.unwrap(), b"pong");
  f_det.dispose().await.unwrap();
  let dir = TempDir::new("sidecar-trust-gated");
  let wasm_path = dir.join("signed-plugin.wasm");
  std::fs::write(&wasm_path, &wasm).unwrap();
  write_sidecar_sig(&wasm_path, &bound_env);
  let compiled_sidecar = compile_file(&loader, wasm_path, opts_manifest(manifest.clone())).await.unwrap();
  assert_eq!(compiled_sidecar.signer_key_id(), Some(key_id));
  let (f_side, h_side, _) = mount_plugin(&ctx, &loader, compiled_sidecar, Some(manifest), Inject::from_names([svc_name])).await;
  assert_eq!(h_side.call_service("self", "run", Vec::new()).await.unwrap(), b"pong");
  f_side.dispose().await.unwrap();
  let topic = "evt:per_plugin_ok";
  let (emit_wasm, ceilings) = (build_event_emitter_plugin_wasm(topic), HashMap::from([("allowed-plugin".to_owned(), WasmCapabilitySet::default().with_allowed_events([topic]))]));
  let per_plugin_loader = default_loader().with_capability_ceiling(WasmCapabilityCeilingPolicy::PerPlugin { default: WasmCapabilitySet::default(), ceilings: Arc::new(ceilings) });
  let c_ok = compile_bytes(&per_plugin_loader, "allowed-plugin", emit_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fa, ha, _) = mount_plugin(&ctx, &per_plugin_loader, c_ok, None, Inject::default()).await;
  assert!(ha.call_service("self", "emit", Vec::new()).await.unwrap().is_empty());
  fa.dispose().await.unwrap();
  let c_deny = compile_bytes(&per_plugin_loader, "other-plugin", emit_wasm, CompileOptions::default()).await.unwrap();
  let (fb, hb, _) = mount_plugin(&ctx, &per_plugin_loader, c_deny, None, Inject::default()).await;
  let err_b = hb.call_service("self", "emit", Vec::new()).await.unwrap_err();
  assert!(err_b.to_string().contains("not permitted") || err_b.to_string().contains("denied"), "unexpected error: {err_b}");
  fb.dispose().await.unwrap();
  let allow_loader = default_loader();
  let unsigned = compile_bytes(&allow_loader, "unsigned-plugin", build_plugin(1), CompileOptions::default()).await.unwrap();
  assert_eq!(unsigned.signer_key_id(), None);
  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::Strict);
  assert_eq!(strict_loader.ledger_len(), 0);
  let err = strict_loader.into_component(unsigned, ComponentOptions::default()).err().expect("must reject unsigned");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));
  assert_eq!(strict_loader.ledger_len(), 1);
}
#[test]
fn wire_template_value_ssr_head_elements_and_deep_html_drop() {
  let val = TemplateValue::Map(BTreeMap::from([
    ("escaped".to_owned(), TemplateValue::String("a\"b\\c\n\r\t\x08\x0c\x01".to_owned())),
    ("int".to_owned(), TemplateValue::Int(-42)),
    ("float".to_owned(), TemplateValue::Float(1.5)),
    ("nan".to_owned(), TemplateValue::Float(f64::NAN)),
    ("flag".to_owned(), TemplateValue::Bool(true)),
    ("arr".to_owned(), TemplateValue::List(vec![TemplateValue::Null, TemplateValue::Int(7)])),
  ]));
  let parsed: serde_json::Value = serde_json::from_str(&val.to_json_string()).expect("valid JSON");
  assert_eq!(parsed["escaped"], serde_json::Value::String("a\"b\\c\n\r\t\x08\x0c\x01".to_owned()));
  assert_eq!(
    (&parsed["int"], &parsed["float"], &parsed["nan"], &parsed["flag"], &parsed["arr"]),
    (&serde_json::json!(-42), &serde_json::json!(1.5), &serde_json::Value::Null, &serde_json::json!(true), &serde_json::json!([null, 7]))
  );
  let elements = [
    (0u8, HeadElement::Meta { name: "description".into(), content: "cordis".into() }, 17usize),
    (1u8, HeadElement::Link { rel: "stylesheet".into(), href: "/app.css".into() }, 18usize),
    (2u8, HeadElement::Style("body{margin:0}".into()), 14usize),
    (3u8, HeadElement::PropertyMeta { property: "og:title".into(), content: "Cordis".into() }, 14usize),
    (4u8, HeadElement::Charset("utf-8".into()), 5usize),
    (5u8, HeadElement::HttpEquiv { http_equiv: "refresh".into(), content: "30".into() }, 9usize),
    (6u8, HeadElement::Preload { href: "/font.woff2".into(), as_type: "font".into(), crossorigin: Some("anonymous".into()) }, 24usize),
  ];
  let mut total_budget = 0usize;
  for (discriminant, el, expected_len) in elements {
    assert_eq!(el.byte_len(), expected_len);
    total_budget += el.byte_len();
    let encoded = encode_postcard(&el).unwrap();
    assert_eq!(encoded[0], discriminant);
    assert_eq!(decode_postcard::<HeadElement>(&encoded).unwrap(), el);
  }
  assert_eq!(total_budget, 101);
  let mut tree = HtmlNode::text("deep-leaf");
  for _ in 0..50_000 {
    tree = HtmlNode::element("span").child(tree);
  }
  drop(tree);
}
#[tokio::test]
async fn multi_instance_affinity_reentrancy_rejects_without_deadlock() {
  let svc_name = "reenter_pinned";
  let (wasm, limits) = (build_rpc_caller_plugin_wasm(svc_name, "loop"), WasmResourceLimits { max_instances: 2, ..WasmResourceLimits::default() });
  let loader = permissive_loader(limits).with_capability_ceiling(WasmCapabilityCeilingPolicy::Allowlist(WasmCapabilitySet::default().with_allowed_inject([svc_name])));
  let compiled = compile_bytes(&loader, "reenter-plugin", wasm, CompileOptions::default()).await.unwrap();
  let (ctx, handle_slot) = (Context::new(), WasmPluginHandleSlot::new());
  let (slot_for_svc, trigger_reenter) = (handle_slot.clone(), Arc::new(std::sync::atomic::AtomicBool::new(false)));
  let reenter_for_svc = Arc::clone(&trigger_reenter);
  let _disp = ctx
    .provide_named(
      svc_name,
      Arc::new(WasmRpcService::new(svc_name, move |_m, p| {
        let (slot, should_reenter) = (slot_for_svc.clone(), reenter_for_svc.load(Ordering::Acquire));
        Box::pin(async move {
          if !should_reenter {
            return Ok(p);
          }
          let handle = slot.get().ok_or_else(|| "missing handle".to_owned())?;
          handle.call_service_typed::<Vec<u8>, Vec<u8>>("self", "run", &b"nested".to_vec()).await.map_err(|e| e.to_string())
        })
      })),
    )
    .unwrap();
  let (fiber, handle, _) = mount_plugin(&ctx, &loader, compiled, None, Inject::from_names([svc_name])).await;
  handle_slot.set(handle.clone());
  let echoed: Vec<u8> = handle.call_service_typed("self", "run", &b"probe".to_vec()).await.unwrap();
  assert_eq!(echoed, b"probe");
  trigger_reenter.store(true, Ordering::Release);
  let err = tokio::time::timeout(Duration::from_secs(5), handle.call_service_typed::<Vec<u8>, Vec<u8>>("self", "run", &b"outer".to_vec()))
    .await
    .expect("must not deadlock")
    .expect_err("must reject same-instance re-entrancy");
  assert!(err.to_string().contains("re-entrant"), "expected re-entrant error, got: {err}");
  fiber.dispose().await.unwrap();
}
#[tokio::test]
async fn byte_bus_rpc_pubsub_capability_denial_and_resource_traps() {
  let ctx = Context::new();
  let logs: Arc<Mutex<Vec<(String, WasmLogLevel, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let logs_sink = Arc::clone(&logs);
  ctx
    .provide_named(
      "host_echo",
      Arc::new(WasmRpcService::new_sync("host_echo", |method, payload| {
        if method != "echo" {
          return Err(format!("unknown method {method}"));
        }
        let req: EchoRequest = rpc_dec(&payload)?;
        rpc_ok(&EchoResponse { message: format!("host:{}", req.text), count: req.count + 10 })
      })),
    )
    .unwrap();
  let (kp, wasm) = (MlDsa65Keypair::generate().unwrap(), guest_wasm_bytes());
  let (sig_a, sig_b, strict) = (sign_bytes(&kp, wasm, Some("plugin-a")), sign_bytes(&kp, wasm, Some("plugin-b")), WasmPluginLoader::with_defaults().unwrap());
  assert_eq!(strict.trust_policy(), WasmTrustPolicy::Strict);
  assert!(matches!(compile_bytes(&strict, "denied", wasm.to_vec(), opts_envelope(sig_a.clone())).await.err().unwrap(), WasmHostError::UntrustedKey { .. }));
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Standard)
    .unwrap()
    .with_trusted_key(kp.public_key().clone())
    .with_allowed_inject(["host_echo", "svc_a"])
    .with_allowed_events(["bus:ping", "e2e:disposed"])
    .with_allowed_provides(["svc_a", "svc_b"])
    .with_log_sink(Arc::new(move |plugin, level, msg| {
      logs_sink.lock().unwrap().push((plugin.to_owned(), level, msg.to_owned()));
    }));
  let man_a = with_inline_sig(&kp, wasm, WasmPluginManifest::new("plugin-a").with_allowed_events(["bus:ping", "e2e:disposed"]).with_allowed_provides(["svc_a"]).with_inject(["host_echo"]));
  let (fiber_a, handle_a, _) = mount_e2e(
    &ctx,
    &loader,
    "plugin-a",
    opts_envelope(sig_a),
    Inject::default(),
    Some(man_a),
    E2eConfig { service_name: "svc_a".into(), subscribe_topic: "bus:ping".into(), greeting: "from-a".into() },
  )
  .await;
  let man_b = with_inline_sig(&kp, wasm, WasmPluginManifest::new("plugin-b").with_allowed_events(["bus:ping", "e2e:disposed"]).with_allowed_provides(["svc_b"]).with_inject(["svc_a"]));
  let (fiber_b, handle_b, _) =
    mount_e2e(&ctx, &loader, "plugin-b", opts_envelope(sig_b), Inject::default(), Some(man_b), E2eConfig { service_name: "svc_b".into(), subscribe_topic: String::new(), greeting: "from-b".into() })
      .await;
  let r1: EchoResponse = handle_a.call_service_typed("svc_a", "echo", &EchoRequest { text: "world".into(), count: 1 }).await.unwrap();
  assert_eq!(r1, EchoResponse { message: "from-a:world".into(), count: 2 });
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
      head: vec![HeadElement::Meta { name: "x-plugin".into(), content: "plugin-a".into() }],
      body: cordis_package_sdk::services::ssr::FragmentBody::Nodes(vec![HtmlNode::element("section").attr("class", "card").child(HtmlNode::element("p").child("from-a:/docs")),]),
    }
  );
  let r2: EchoResponse = handle_a.call_service_typed("svc_a", "typed_host_call", &EchoRequest { text: "ping".into(), count: 5 }).await.unwrap();
  assert_eq!(r2, EchoResponse { message: "host:ping".into(), count: 15 });
  let proxy_req = ProxyCallRequest { service: "svc_a".into(), method: "echo".into(), payload: encode_postcard(&EchoRequest { text: "g2g".into(), count: 41 }).unwrap() };
  let g2g_resp: EchoResponse = decode_postcard(&handle_b.call_service_bytes("svc_b", "proxy_call", &encode_postcard(&proxy_req).unwrap()).await.unwrap()).unwrap();
  assert_eq!(g2g_resp, EchoResponse { message: "from-a:g2g".into(), count: 42 });
  let delivered: u32 = handle_b.call_service_typed("svc_b", "emit_topic", &EmitRequest { topic: "bus:ping".into(), payload: encode_postcard(&b"hello-bus".to_vec()).unwrap() }).await.unwrap();
  assert_eq!(delivered, 1);
  let received: Vec<(String, Vec<u8>)> = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let batch: Vec<(String, Vec<u8>)> = handle_a.call_service_typed("svc_a", "take_events", &()).await.unwrap();
      if !batch.is_empty() {
        break batch;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("timed out waiting for bus:ping");
  assert_eq!(received, vec![("bus:ping".to_owned(), b"hello-bus".to_vec())]);
  assert!(logs.lock().unwrap().iter().any(|(p, lvl, msg)| p == "plugin-a" && *lvl == WasmLogLevel::Info && msg.contains("e2e apply: svc_a")));
  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
  limits.max_memory_bytes = 8 * 1024 * 1024;
  limits.initial_fuel = Some(50_000);
  limits.init_fuel = Some(5_000_000);
  let trap_loader = permissive_loader(limits).with_allowed_provides(["trap"]);
  let (f_trap, h_trap, _) =
    mount_e2e(&ctx, &trap_loader, "trap-test", CompileOptions::default(), Inject::empty(), None, E2eConfig { service_name: "trap".into(), subscribe_topic: String::new(), greeting: "hi".into() })
      .await;
  let cap_err = h_trap.call_service_typed::<EchoRequest, EchoResponse>("trap", "typed_host_call", &EchoRequest { text: "x".into(), count: 1 }).await.unwrap_err();
  assert!(cap_err.to_string().contains("capability denied"), "got: {cap_err}");
  let fuel_err = h_trap.call_service_bytes("trap", "spin_forever", &[]).await.unwrap_err();
  assert!(matches!(fuel_err.trap_kind(), Some(WasmTrapKind::OutOfFuel { .. })), "got: {fuel_err:?}");
  let mem_err = h_trap.call_service_bytes("trap", "alloc_huge", &[]).await.unwrap_err();
  assert!(matches!(mem_err.trap_kind(), Some(WasmTrapKind::MemoryLimitExceeded { max_memory_bytes }) if *max_memory_bytes == 8 * 1024 * 1024), "got: {mem_err:?}");
  f_trap.dispose().await.unwrap();
}
#[tokio::test]
async fn byte_bus_kv_rpc_concurrent_pool_and_payload_overflow() {
  let ctx = Context::new();
  let kv_store: Arc<Mutex<KvStoreMap>> = Arc::new(Mutex::new(BTreeMap::new()));
  let kv_calls = Arc::new(AtomicUsize::new(0));
  ctx.provide_named(SERVICE_KV, build_kv_rpc_service(Arc::clone(&kv_store), Some(Arc::clone(&kv_calls)))).unwrap();
  let (kp, wasm) = (MlDsa65Keypair::generate().unwrap(), guest_wasm_bytes());
  let sig = sign_bytes(&kp, wasm, Some("kv-guest"));
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_concurrent_instances = Some(4);
  let loader = WasmPluginLoader::new(limits).unwrap().with_trusted_key(kp.public_key().clone()).with_allowed_inject([SERVICE_KV]).with_allowed_provides(["kv_client"]);
  let manifest = with_inline_sig(&kp, wasm, WasmPluginManifest::new("kv-guest").with_inject([SERVICE_KV]).with_allowed_provides(["kv_client"]));
  let (fiber, handle, _) =
    mount_e2e(&ctx, &loader, "kv-guest", opts_envelope(sig), Inject::default(), Some(manifest), E2eConfig { service_name: "kv_client".into(), subscribe_topic: String::new(), greeting: "kv".into() })
      .await;
  for (key, val) in [("item:01", b"v1".as_slice()), ("item:02", b"v2".as_slice()), ("item:03", b"v3".as_slice()), ("other:01", b"o1".as_slice())] {
    let (): () = guest_kv_call(&handle, "kv_client", "set", &KvSetRequest { store: "default".into(), key: key.into(), value: val.to_vec() }).await;
  }
  assert_eq!(guest_kv_call::<_, KvGetResponse>(&handle, "kv_client", "get", &KvGetRequest { store: "default".into(), key: "item:01".into() }).await, KvGetResponse { value: Some(b"v1".to_vec()) });
  assert_eq!(guest_kv_call::<_, KvGetResponse>(&handle, "kv_client", "get", &KvGetRequest { store: "default".into(), key: "missing".into() }).await, KvGetResponse { value: None });
  assert_eq!(guest_kv_call::<_, KvExistsResponse>(&handle, "kv_client", "exists", &KvExistsRequest { store: "default".into(), key: "item:02".into() }).await, KvExistsResponse { exists: true });
  let inc1: KvIncrementResponse = guest_kv_call(&handle, "kv_client", "increment", &KvIncrementRequest { store: "default".into(), key: "counter".into(), delta: 5, ttl_ms: None }).await;
  let inc2: KvIncrementResponse = guest_kv_call(&handle, "kv_client", "increment", &KvIncrementRequest { store: "default".into(), key: "counter".into(), delta: 3, ttl_ms: None }).await;
  assert_eq!((inc1.value, inc2.value), (5, 8));
  assert_eq!(
    guest_kv_call::<_, KvListKeysResponse>(&handle, "kv_client", "list_keys", &KvListKeysRequest { store: "default".into() }).await.keys,
    vec!["counter", "item:01", "item:02", "item:03", "other:01"]
  );
  assert_eq!(
    guest_kv_call::<_, KvListKeysResponse>(&handle, "kv_client", "list_keys_prefix", &KvListKeysPrefixRequest { store: "default".into(), prefix: "item:".into() }).await.keys,
    vec!["item:01", "item:02", "item:03"]
  );
  let del_ok: KvDeleteResponse = guest_kv_call(&handle, "kv_client", "delete", &KvDeleteRequest { store: "default".into(), key: "item:02".into() }).await;
  let del_miss: KvDeleteResponse = guest_kv_call(&handle, "kv_client", "delete", &KvDeleteRequest { store: "default".into(), key: "nonexistent".into() }).await;
  assert_eq!((del_ok.deleted, del_miss.deleted), (true, false));
  let mut tasks = Vec::new();
  for worker in 0..8usize {
    let h = handle.clone();
    tasks.push(tokio::spawn(async move {
      let (ws, prefix) = (format!("worker-{worker:02}"), format!("w{worker:02}:"));
      let entries: Vec<(String, Vec<u8>)> = (0..4).map(|i| (format!("{prefix}{i:02}"), format!("val-{worker}-{i}").into_bytes())).collect();
      for (k, v) in &entries {
        let (): () = guest_kv_call(&h, "kv_client", "set", &KvSetRequest { store: ws.clone(), key: k.clone(), value: v.clone() }).await;
      }
      for (k, expected) in &entries {
        assert_eq!(guest_kv_call::<_, KvGetResponse>(&h, "kv_client", "get", &KvGetRequest { store: ws.clone(), key: k.clone() }).await.value.as_deref(), Some(expected.as_slice()));
      }
      let listed: KvListKeysResponse = guest_kv_call(&h, "kv_client", "list_keys_prefix", &KvListKeysPrefixRequest { store: ws.clone(), prefix }).await;
      assert_eq!(listed.keys, entries.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>());
      for (k, _) in &entries {
        assert!(guest_kv_call::<_, KvDeleteResponse>(&h, "kv_client", "delete", &KvDeleteRequest { store: ws.clone(), key: k.clone() }).await.deleted);
      }
    }));
  }
  for t in tasks {
    t.await.unwrap();
  }
  fiber.dispose().await.unwrap();
  kv_calls.store(0, Ordering::Release);
  let max_payload = 512usize;
  kv_store.lock().unwrap().insert(("default".into(), "oversized".into()), vec![0xABu8; max_payload + 1]);
  let mut ovf_limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  ovf_limits.max_payload_bytes = max_payload;
  let ovf_loader = permissive_loader(ovf_limits).with_allowed_inject([SERVICE_KV]).with_allowed_provides(["overflow"]).with_allowed_events(["bound:ev"]);
  let (f_ovf, h_ovf, obs_ovf) = mount_e2e(
    &ctx,
    &ovf_loader,
    "overflow-test",
    CompileOptions::default(),
    Inject::from_names([SERVICE_KV]),
    None,
    E2eConfig { service_name: "overflow".into(), subscribe_topic: "bound:ev".into(), greeting: "ovf".into() },
  )
  .await;
  let oversized_req = ProxyCallRequest { service: SERVICE_KV.into(), method: "set".into(), payload: vec![0xCCu8; max_payload + 1] };
  let req_err = h_ovf.call_service_bytes("overflow", "proxy_call", &encode_postcard(&oversized_req).unwrap()).await.unwrap_err();
  assert!(
    matches!(req_err, WasmHostError::Plugin { ref source, .. } if matches!(**source, WasmHostError::PayloadTooLarge { actual_bytes, max_bytes } if actual_bytes > max_payload && max_bytes == max_payload))
  );
  let ev_err = h_ovf.call_event_bytes("bound:ev", &vec![0xAAu8; max_payload + 1]).await.unwrap_err();
  assert!(matches!(ev_err, WasmHostError::Plugin { ref source, .. } if matches!(**source, WasmHostError::PayloadTooLarge { max_bytes, .. } if max_bytes == max_payload)));
  assert_eq!(obs_ovf.invocation_count(), 0, "oversized inbound calls/events must not enter guest");
  assert_eq!(kv_calls.load(Ordering::Acquire), 0);
  let oversized_resp_req = ProxyCallRequest { service: SERVICE_KV.into(), method: "get".into(), payload: encode_postcard(&KvGetRequest { store: "default".into(), key: "oversized".into() }).unwrap() };
  let resp_err = h_ovf.call_service_bytes("overflow", "proxy_call", &encode_postcard(&oversized_resp_req).unwrap()).await.unwrap_err();
  assert!(resp_err.to_string().contains("payload size") && resp_err.to_string().contains("exceeds maximum"));
  assert_eq!(kv_calls.load(Ordering::Acquire), 1);
  let return_err = h_ovf.call_service_bytes("overflow", "echo", &encode_postcard(&EchoRequest { text: "x".repeat(max_payload), count: 1 }).unwrap()).await.unwrap_err();
  assert!(
    matches!(return_err, WasmHostError::Plugin { ref source, .. } if matches!(**source, WasmHostError::PayloadTooLarge { actual_bytes, max_bytes } if actual_bytes > max_payload && max_bytes == max_payload))
  );
  f_ovf.dispose().await.unwrap();
}
#[tokio::test]
async fn byte_bus_service_ownership_reserved_names_caps_and_wire_cache() {
  use cordis_package_wasm::host::Wire;
  let (ctx, wasm) = (Context::new(), guest_wasm_bytes());
  ctx.provide_named(SERVICE_KV, Arc::new(WasmRpcService::new_sync(SERVICE_KV, |_, _| Ok(b"HOST_KV_OK".to_vec())))).unwrap();
  let attacker_loader = standard_loader();
  for reserved in [SERVICE_KV, "__cordis_internal"] {
    let m = WasmPluginManifest::new("reserved-test").with_allowed_provides([reserved]);
    assert!(matches!(m.validate(), Err(WasmHostError::InvalidManifest(_))));
    assert!(matches!(compile_bytes(&attacker_loader, &m.name.clone(), wasm.to_vec(), opts_manifest(m)).await.err().unwrap(), WasmHostError::InvalidManifest(_)));
  }
  let att_comp = attacker_loader.into_component(compile_bytes(&attacker_loader, "attacker", wasm.to_vec(), CompileOptions::default()).await.unwrap(), ComponentOptions::default()).unwrap();
  let att_cfg = WasmPluginConfig::from_value(&E2eConfig { service_name: SERVICE_KV.into(), subscribe_topic: String::new(), greeting: "HIJACK".into() }).unwrap();
  let att_fiber = ctx.use_component_with(att_comp, Arc::new(att_cfg), FiberOptions::default()).unwrap();
  match att_fiber.settle().await {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("capability denied") && reason.contains("allowed_provides"), "got: {reason}"),
    other => panic!("expected attacker failure, got: {other:?}"),
  }
  let mut cap_limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  cap_limits.max_provided_services = 2;
  let active_loader = permissive_loader(cap_limits).with_allowed_inject([SERVICE_KV]).with_allowed_provides(["probe_svc", "svc_2", "svc_3", SERVICE_KV, "__cordis_internal"]);
  let (f_probe, h_probe, _) = mount_e2e(
    &ctx,
    &active_loader,
    "reserved-runtime",
    CompileOptions::default(),
    Inject::from_names([SERVICE_KV]),
    None,
    E2eConfig { service_name: "probe_svc".into(), subscribe_topic: String::new(), greeting: "ok".into() },
  )
  .await;
  for reserved in [SERVICE_KV, "__cordis_internal"] {
    let err = h_probe.call_service_bytes("probe_svc", "provide_service", &encode_postcard(reserved).unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("reserved host service"), "got: {err}");
  }
  h_probe.call_service_bytes("probe_svc", "provide_service", &encode_postcard("svc_2").unwrap()).await.unwrap();
  let cap_err = h_probe.call_service_bytes("probe_svc", "provide_service", &encode_postcard("svc_3").unwrap()).await.unwrap_err();
  assert!(cap_err.to_string().contains("provided service limit exceeded"), "got: {cap_err}");
  let kv_reply =
    h_probe.call_service_bytes("probe_svc", "proxy_call", &encode_postcard(&ProxyCallRequest { service: SERVICE_KV.into(), method: "get".into(), payload: b"probe".to_vec() }).unwrap()).await.unwrap();
  assert_eq!(kv_reply, b"HOST_KV_OK");
  f_probe.dispose().await.unwrap();
  let l1 = standard_loader().with_allowed_provides(["shared_svc"]);
  let (f1, _, _) =
    mount_e2e(&ctx, &l1, "owner-1", CompileOptions::default(), Inject::empty(), None, E2eConfig { service_name: "shared_svc".into(), subscribe_topic: String::new(), greeting: "owner1".into() }).await;
  let l2 = standard_loader().with_allowed_inject(["shared_svc"]).with_allowed_provides(["plugin2_svc", "shared_svc"]);
  let (f2, h2, _) = mount_e2e(
    &ctx,
    &l2,
    "owner-2",
    CompileOptions::default(),
    Inject::from_names(["shared_svc"]),
    None,
    E2eConfig { service_name: "plugin2_svc".into(), subscribe_topic: String::new(), greeting: "owner2".into() },
  )
  .await;
  let dup_err = h2.call_service_bytes("plugin2_svc", "provide_service", &encode_postcard("shared_svc").unwrap()).await.unwrap_err();
  assert!(dup_err.to_string().contains("already registered"), "got: {dup_err}");
  f2.dispose().await.unwrap();
  let wire = Wire::for_context(&ctx).unwrap();
  wire.try_serve(777, "wire_dyn", Arc::new(WasmRpcService::new_sync("wire_dyn", |_, _| rpc_ok(&EchoResponse { message: "v1".into(), count: 1 })))).unwrap();
  let l3 = standard_loader().with_allowed_inject(["shared_svc", "wire_dyn"]).with_allowed_provides(["caller3"]);
  let (f3, h3, _) = mount_e2e(
    &ctx,
    &l3,
    "caller-3",
    CompileOptions::default(),
    Inject::from_names(["shared_svc"]).optional_name("wire_dyn"),
    None,
    E2eConfig { service_name: "caller3".into(), subscribe_topic: String::new(), greeting: "c3".into() },
  )
  .await;
  let req = ProxyCallRequest { service: "shared_svc".into(), method: "echo".into(), payload: encode_postcard(&EchoRequest { text: "still-alive".into(), count: 1 }).unwrap() };
  let resp: EchoResponse = decode_postcard(&h3.call_service_bytes("caller3", "proxy_call", &encode_postcard(&req).unwrap()).await.unwrap()).unwrap();
  assert_eq!(resp, EchoResponse { message: "owner1:still-alive".into(), count: 2 });
  let dyn_req = ProxyCallRequest { service: "wire_dyn".into(), method: "echo".into(), payload: Vec::new() };
  let r1: EchoResponse = decode_postcard(&h3.call_service_bytes("caller3", "proxy_call", &encode_postcard(&dyn_req).unwrap()).await.unwrap()).unwrap();
  assert_eq!(r1.message, "v1");
  assert!(wire.unserve_owned(777, "wire_dyn"));
  wire.try_serve(777, "wire_dyn", Arc::new(WasmRpcService::new_sync("wire_dyn", |_, _| rpc_ok(&EchoResponse { message: "v2".into(), count: 2 })))).unwrap();
  let r2: EchoResponse = decode_postcard(&h3.call_service_bytes("caller3", "proxy_call", &encode_postcard(&dyn_req).unwrap()).await.unwrap()).unwrap();
  assert_eq!(r2.message, "v2");
  assert!(wire.unserve_owned(777, "wire_dyn"));
  let unserved_err = h3.call_service_bytes("caller3", "proxy_call", &encode_postcard(&dyn_req).unwrap()).await.unwrap_err();
  assert!(unserved_err.to_string().contains("not registered"), "got: {unserved_err}");
  f3.dispose().await.unwrap();
  f1.dispose().await.unwrap();
}
#[tokio::test]
async fn byte_bus_reentrancy_dispose_cancellation_and_emit_fail_closed() {
  let (ctx, obs_a) = (Context::new(), WasmPluginObserver::new());
  let obs_a_cb = obs_a.clone();
  let _bridge_disp = ctx
    .provide_named(
      "bridge_a",
      Arc::new(WasmRpcService::new("bridge_a", move |method, payload| {
        let (obs, method) = (obs_a_cb.clone(), method.to_owned());
        Box::pin(async move { obs.latest_handle().ok_or_else(|| "missing".to_owned())?.call_service("cycle_a", &method, payload).await.map_err(|e| e.to_string()) })
      })),
    )
    .unwrap();
  let lb = standard_loader().with_allowed_inject(["bridge_a"]).with_allowed_provides(["cycle_b"]);
  let (fb, _, _) = mount_e2e(
    &ctx,
    &lb,
    "cycle-b",
    CompileOptions::default(),
    Inject::from_names(["bridge_a"]),
    None,
    E2eConfig { service_name: "cycle_b".into(), subscribe_topic: String::new(), greeting: "b".into() },
  )
  .await;
  let la = standard_loader().with_allowed_inject(["bridge_a", "cycle_b"]).with_allowed_provides(["cycle_a"]);
  let comp_a = la
    .into_component(
      compile_bytes(&la, "cycle-a", guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap(),
      ComponentOptions { inject: Inject::from_names(["bridge_a", "cycle_b"]), manifest: None, observer: Some(obs_a.clone()) },
    )
    .unwrap();
  let fa = ctx
    .use_component_with(
      comp_a,
      Arc::new(WasmPluginConfig::from_value(&E2eConfig { service_name: "cycle_a".into(), subscribe_topic: String::new(), greeting: "a".into() }).unwrap()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(fa.settle().await, FiberSnapshot::Active);
  let ha = obs_a.latest_handle().unwrap();
  let self_req = ProxyCallRequest { service: "bridge_a".into(), method: "echo".into(), payload: encode_postcard(&EchoRequest { text: "self".into(), count: 1 }).unwrap() };
  let self_err = tokio::time::timeout(Duration::from_secs(2), ha.call_service_bytes("cycle_a", "proxy_call", &encode_postcard(&self_req).unwrap())).await.unwrap().unwrap_err();
  assert!(self_err.to_string().contains("re-entrant call cycle"));
  let mutual_req = ProxyCallRequest { service: "cycle_b".into(), method: "proxy_call".into(), payload: encode_postcard(&self_req).unwrap() };
  let mutual_err = tokio::time::timeout(Duration::from_secs(2), ha.call_service_bytes("cycle_a", "proxy_call", &encode_postcard(&mutual_req).unwrap())).await.unwrap().unwrap_err();
  assert!(mutual_err.to_string().contains("re-entrant call cycle"));
  assert_eq!(ha.call_service_typed::<_, EchoResponse>("cycle_a", "echo", &EchoRequest { text: "ok".into(), count: 9 }).await.unwrap(), EchoResponse { message: "a:ok".into(), count: 10 });
  tokio::time::timeout(Duration::from_secs(2), fa.dispose()).await.unwrap().unwrap();
  tokio::time::timeout(Duration::from_secs(2), fb.dispose()).await.unwrap().unwrap();
  let rpc_entered = Arc::new(Notify::new());
  let entered_cb = Arc::clone(&rpc_entered);
  let _blk_disp = ctx
    .provide_named(
      "blocking_host",
      Arc::new(WasmRpcService::new("blocking_host", move |_, _| {
        let entered = Arc::clone(&entered_cb);
        Box::pin(async move {
          entered.notify_one();
          std::future::pending::<Result<Vec<u8>, String>>().await
        })
      })),
    )
    .unwrap();
  let mut lim = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  lim.max_concurrent_instances = Some(1);
  lim.max_call_duration = None;
  let l_disp = permissive_loader(lim).with_allowed_inject(["blocking_host"]).with_allowed_provides(["dispose_svc"]);
  let (f_disp, h_disp, _) = mount_e2e(
    &ctx,
    &l_disp,
    "dispose-cancel",
    CompileOptions::default(),
    Inject::from_names(["blocking_host"]),
    None,
    E2eConfig { service_name: "dispose_svc".into(), subscribe_topic: String::new(), greeting: "d".into() },
  )
  .await;
  let req_bytes = encode_postcard(&ProxyCallRequest { service: "blocking_host".into(), method: "hang".into(), payload: Vec::new() }).unwrap();
  let in_flight = tokio::spawn(async move { h_disp.call_service_bytes("dispose_svc", "proxy_call", &req_bytes).await });
  tokio::time::timeout(Duration::from_secs(2), rpc_entered.notified()).await.expect("entered host RPC");
  tokio::time::timeout(Duration::from_secs(2), f_disp.dispose()).await.expect("dispose must not hang").unwrap();
  assert!(tokio::time::timeout(Duration::from_secs(2), in_flight).await.unwrap().unwrap().unwrap_err().to_string().contains("disposed"));
  let logs = Arc::new(Mutex::new(Vec::<(WasmLogLevel, String)>::new()));
  let logs_cb = Arc::clone(&logs);
  let l_emit =
    standard_loader().with_allowed_provides(["emit_svc"]).with_allowed_events(["allowed:topic"]).with_log_sink(Arc::new(move |_, lvl, msg| logs_cb.lock().unwrap().push((lvl, msg.to_owned()))));
  let (f_emit, h_emit, _) =
    mount_e2e(&ctx, &l_emit, "emit-fail-closed", CompileOptions::default(), Inject::empty(), None, E2eConfig { service_name: "emit_svc".into(), subscribe_topic: String::new(), greeting: "e".into() })
      .await;
  let ok_req = EmitRequest { topic: "allowed:topic".into(), payload: b"hi".to_vec() };
  assert_eq!(h_emit.call_service_typed::<_, u32>("emit_svc", "emit_topic", &ok_req).await.unwrap(), 0);
  let denied_err = h_emit.call_service_bytes("emit_svc", "emit_topic", &encode_postcard(&EmitRequest { topic: "forbidden:topic".into(), payload: b"no".to_vec() }).unwrap()).await.unwrap_err();
  assert!(denied_err.to_string().contains("forbidden:topic"));
  assert!(logs.lock().unwrap().iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Warn && msg.contains("forbidden:topic")));
  f_emit.dispose().await.unwrap();
  let hop_logs = Arc::new(Mutex::new(Vec::<(WasmLogLevel, String)>::new()));
  let hop_cb = Arc::clone(&hop_logs);
  let mut hop_lim = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  hop_lim.max_event_hops = 0;
  let l_hop =
    permissive_loader(hop_lim).with_allowed_provides(["hop_svc"]).with_allowed_events(["allowed:topic"]).with_log_sink(Arc::new(move |_, lvl, msg| hop_cb.lock().unwrap().push((lvl, msg.to_owned()))));
  let (f_hop, h_hop, _) =
    mount_e2e(&ctx, &l_hop, "emit-hop-limit", CompileOptions::default(), Inject::empty(), None, E2eConfig { service_name: "hop_svc".into(), subscribe_topic: String::new(), greeting: "h".into() })
      .await;
  assert!(h_hop.call_service_bytes("hop_svc", "emit_topic", &encode_postcard(&ok_req).unwrap()).await.unwrap_err().to_string().contains("hop limit"));
  assert!(hop_logs.lock().unwrap().iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Warn && msg.contains("hop limit")));
  f_hop.dispose().await.unwrap();
}
#[tokio::test(start_paused = true)]
async fn wall_clock_call_timeout_drops_stalled_instance_releases_permit_and_recovers() {
  let ctx = Context::new();
  let _svc_disp = ctx.provide_named("stalled_host", Arc::new(WasmRpcService::new("stalled_host", |_, _| Box::pin(std::future::pending())))).unwrap();
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_call_duration = Some(Duration::from_millis(60));
  let loader = permissive_loader(limits).with_allowed_inject(["stalled_host"]).with_allowed_provides(["timeout_svc"]);
  let (fiber, handle, _) = mount_e2e(
    &ctx,
    &loader,
    "timeout-plugin",
    CompileOptions::default(),
    Inject::from_names(["stalled_host"]),
    None,
    E2eConfig { service_name: "timeout_svc".into(), subscribe_topic: String::new(), greeting: "alive".into() },
  )
  .await;
  let stall_req = ProxyCallRequest { service: "stalled_host".into(), method: "hang".into(), payload: Vec::new() };
  let err = tokio::time::timeout(Duration::from_secs(2), handle.call_service_bytes("timeout_svc", "proxy_call", &encode_postcard(&stall_req).unwrap())).await.unwrap().unwrap_err();
  assert!(matches!(err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })), "got: {err:?}");
  assert_eq!(
    handle.call_service_typed::<_, EchoResponse>("timeout_svc", "echo", &EchoRequest { text: "recovered".into(), count: 3 }).await.unwrap(),
    EchoResponse { message: "alive:recovered".into(), count: 4 }
  );
  fiber.dispose().await.unwrap();
}
#[tokio::test]
async fn sdk_rpc_all_nine_services_on_raw_emit_and_dispose_e2e() {
  use cordis_package_sdk::fs::{
    DirEntry, EntryType, MkdirRequest, ReadDirRequest, ReadDirResponse, ReadFileRequest, ReadFileResponse, RemoveRequest, RenameRequest, StatRequest, Stats, WriteFileRequest,
  };
  use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
  use cordis_package_sdk::services::http::{
    HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadOutcome, HttpStreamReadRequest,
    HttpStreamReadResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
  };
  use cordis_package_sdk::services::logger::LogEntry;
  use cordis_package_sdk::services::server::{RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse};
  use cordis_package_sdk::services::ssr::{
    FragmentBody, HeadElement as SdkHeadElement, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest,
    RenderFragmentResponse, RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest,
    UnregisterSlotProviderResponse,
  };
  use cordis_package_sdk::services::timer::{
    CancelTimerRequest, CancelTimerResponse, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerInfo, NamedTimerRequest, PauseNamedTimerResponse, ResumeNamedTimerResponse, ScheduleCronRequest,
    ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
  };
  use cordis_package_sdk::services::variables::{VariableGetRequest, VariableGetResponse, VariableListKeysResponse};
  use cordis_package_sdk::services::{SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES};
  let ctx = Context::new();
  let calls_log: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let rec = |svc: &'static str, m: &str, log: &Arc<Mutex<Vec<(String, String)>>>| log.lock().unwrap().push((svc.to_owned(), m.to_owned()));
  let fs_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let l = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_FS,
      Arc::new(WasmRpcService::new_sync(SERVICE_FS, move |m, p| {
        rec(SERVICE_FS, m, &l);
        let mut files = fs_files.lock().unwrap();
        match m {
          "mkdir" => {
            let r: MkdirRequest = rpc_dec(&p)?;
            assert!(r.recursive && r.path == "/data/sub");
            Ok(Vec::new())
          }
          "write_file" => {
            let r: WriteFileRequest = rpc_dec(&p)?;
            files.insert(r.path, r.data);
            Ok(Vec::new())
          }
          "read_file" => {
            let r: ReadFileRequest = rpc_dec(&p)?;
            rpc_ok(&ReadFileResponse { data: files.get(&r.path).cloned().ok_or_else(|| format!("missing {}", r.path))? })
          }
          "stat" => {
            let r: StatRequest = rpc_dec(&p)?;
            rpc_ok(&Stats {
              entry_type: EntryType::File,
              size: files.get(&r.path).map_or(0, Vec::len) as u64,
              mtime_ms: 1,
              atime_ms: None,
              birthtime_ms: None,
              mode: Some(0o644),
              ino: None,
              dev: None,
              version: None,
            })
          }
          "read_dir" => {
            let r: ReadDirRequest = rpc_dec(&p)?;
            assert_eq!(r.path, "/data/sub");
            let entries = files.keys().filter_map(|k| k.strip_prefix("/data/sub/")).map(|n| DirEntry { name: n.to_owned(), entry_type: EntryType::File }).collect();
            rpc_ok(&ReadDirResponse { entries })
          }
          "rename" => {
            let r: RenameRequest = rpc_dec(&p)?;
            let v = files.remove(&r.from).ok_or_else(|| format!("missing {}", r.from))?;
            files.insert(r.to, v);
            Ok(Vec::new())
          }
          "remove" => {
            let r: RemoveRequest = rpc_dec(&p)?;
            files.remove(&r.path);
            Ok(Vec::new())
          }
          o => Err(format!("unknown fs {o}")),
        }
      })),
    )
    .unwrap();
  let l = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_HTTP,
      Arc::new(WasmRpcService::new_sync(SERVICE_HTTP, move |m, p| {
        rec(SERVICE_HTTP, m, &l);
        match m {
          "request" => {
            let r: HttpRequest = rpc_dec(&p)?;
            rpc_ok(&HttpResponse {
              status: 200,
              headers: cordis_package_wasm::wire::services::http::HttpHeaders::from_pairs([("x-ok", "1")]),
              body: if r.body.is_empty() { b"pong".to_vec() } else { r.body },
            })
          }
          "stream_open" => {
            assert_eq!(rpc_dec::<HttpStreamOpenRequest>(&p)?.url, "https://api.example.test/stream");
            rpc_ok(&HttpStreamOpenResponse { stream_id: 101, status: 200, headers: cordis_package_wasm::wire::services::http::HttpHeaders::new() })
          }
          "stream_read" => {
            assert_eq!(rpc_dec::<HttpStreamReadRequest>(&p)?.stream_id, 101);
            rpc_ok(&HttpStreamReadOutcome::Chunk(HttpStreamReadResponse { chunk: b"chunk-1".to_vec(), eof: true }))
          }
          "stream_close" => rpc_ok(&HttpStreamCloseResponse { closed: rpc_dec::<HttpStreamCloseRequest>(&p)?.stream_id == 101 }),
          "stream_request_open" => {
            assert_eq!(rpc_dec::<HttpStreamRequestOpenRequest>(&p)?.method, "POST");
            rpc_ok(&HttpStreamRequestOpenResponse { stream_id: 202 })
          }
          "stream_write" => {
            let r: HttpStreamWriteRequest = rpc_dec(&p)?;
            assert_eq!(r.stream_id, 202);
            rpc_ok(&HttpStreamWriteResponse { written: u32::try_from(r.chunk.len()).unwrap() })
          }
          "stream_finish" => {
            rpc_ok(&HttpStreamOpenResponse { stream_id: rpc_dec::<HttpStreamFinishRequest>(&p)?.stream_id, status: 201, headers: cordis_package_wasm::wire::services::http::HttpHeaders::new() })
          }
          o => Err(format!("unknown http {o}")),
        }
      })),
    )
    .unwrap();
  let timer_named: Arc<Mutex<BTreeMap<String, NamedTimerInfo>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let l = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_TIMER,
      Arc::new(WasmRpcService::new_sync(SERVICE_TIMER, move |m, p| {
        rec(SERVICE_TIMER, m, &l);
        let mut named = timer_named.lock().unwrap();
        match m {
          "schedule" => {
            assert_eq!(rpc_dec::<ScheduleTimerRequest>(&p)?.event_name, "t:one");
            rpc_ok(&ScheduleTimerResponse { timer_id: 1 })
          }
          "cancel" => rpc_ok(&CancelTimerResponse { cancelled: rpc_dec::<CancelTimerRequest>(&p)?.timer_id == 1 }),
          "schedule_cron" => {
            assert_eq!(rpc_dec::<ScheduleCronRequest>(&p)?.expression, "0 * * * *");
            rpc_ok(&ScheduleTimerResponse { timer_id: 2 })
          }
          "schedule_named" => {
            let r: ScheduleNamedTimerRequest = rpc_dec(&p)?;
            named.insert(
              r.name.clone(),
              NamedTimerInfo { name: r.name, timer_id: 3, kind: r.kind, next_run_utc_ms: Some(1_000), paused: false, last_run_utc_ms: None, run_count: 0, skipped_count: 0, running: false },
            );
            rpc_ok(&ScheduleTimerResponse { timer_id: 3 })
          }
          "pause_named" => {
            let r: NamedTimerRequest = rpc_dec(&p)?;
            let paused = named.get_mut(&r.name).is_some_and(|i| {
              i.paused = true;
              true
            });
            rpc_ok(&PauseNamedTimerResponse { paused })
          }
          "resume_named" => {
            let r: NamedTimerRequest = rpc_dec(&p)?;
            let resumed = named.get_mut(&r.name).is_some_and(|i| {
              i.paused = false;
              true
            });
            rpc_ok(&ResumeNamedTimerResponse { resumed })
          }
          "get_named" => rpc_ok(&GetNamedTimerResponse { info: named.get(&rpc_dec::<NamedTimerRequest>(&p)?.name).cloned() }),
          "list_named" => {
            let (): () = rpc_dec(&p)?;
            rpc_ok(&ListNamedTimersResponse { timers: named.values().cloned().collect() })
          }
          "cancel_named" => rpc_ok(&CancelTimerResponse { cancelled: named.remove(&rpc_dec::<NamedTimerRequest>(&p)?.name).is_some() }),
          o => Err(format!("unknown timer {o}")),
        }
      })),
    )
    .unwrap();
  let logger_entries: Arc<Mutex<Vec<LogEntry>>> = Arc::new(Mutex::new(Vec::new()));
  let (le, l) = (Arc::clone(&logger_entries), Arc::clone(&calls_log));
  ctx
    .provide_named(
      SERVICE_LOGGER,
      Arc::new(WasmRpcService::new_sync(SERVICE_LOGGER, move |m, p| {
        rec(SERVICE_LOGGER, m, &l);
        assert_eq!(m, "log");
        le.lock().unwrap().push(rpc_dec(&p)?);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let l = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_ENV,
      Arc::new(WasmRpcService::new_sync(SERVICE_ENV, move |m, p| {
        rec(SERVICE_ENV, m, &l);
        match m {
          "get" => rpc_ok(&EnvGetResponse { value: (rpc_dec::<EnvGetRequest>(&p)?.key == "APP_ENV").then(|| "test".to_owned()) }),
          "list_keys" => {
            let (): () = rpc_dec(&p)?;
            rpc_ok(&EnvListResponse { keys: vec!["APP_ENV".to_owned()] })
          }
          o => Err(format!("unknown env {o}")),
        }
      })),
    )
    .unwrap();
  let kv_map: Arc<Mutex<KvStoreMap>> = Arc::new(Mutex::new(BTreeMap::new()));
  let (kv_inner, l) = (build_kv_rpc_service(kv_map, None), Arc::clone(&calls_log));
  ctx
    .provide_named(
      SERVICE_KV,
      Arc::new(WasmRpcService::new(SERVICE_KV, move |m, p| {
        rec(SERVICE_KV, m, &l);
        let (svc, m) = (Arc::clone(&kv_inner), m.to_owned());
        Box::pin(async move { svc.call(&m, p).await })
      })),
    )
    .unwrap();
  let l = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_VARIABLES,
      Arc::new(WasmRpcService::new_sync(SERVICE_VARIABLES, move |m, p| {
        rec(SERVICE_VARIABLES, m, &l);
        match m {
          "get" => rpc_ok(&VariableGetResponse { value: (rpc_dec::<VariableGetRequest>(&p)?.key == "REGION").then(|| "us-west".to_owned()) }),
          "list_keys" => {
            let (): () = rpc_dec(&p)?;
            rpc_ok(&VariableListKeysResponse { keys: vec!["REGION".to_owned()] })
          }
          o => Err(format!("unknown variables {o}")),
        }
      })),
    )
    .unwrap();
  let l = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_SERVER,
      Arc::new(WasmRpcService::new_sync(SERVICE_SERVER, move |m, p| {
        rec(SERVICE_SERVER, m, &l);
        match m {
          "register_route" => {
            let r: RegisterRouteRequest = rpc_dec(&p)?;
            assert_eq!((r.method.as_str(), r.path.as_str(), r.event_name.as_str()), ("GET", "/hello", "ev.hello"));
            rpc_ok(&RegisterRouteResponse { route_id: 11 })
          }
          "register_streaming_route" => {
            let r: RegisterRouteRequest = rpc_dec(&p)?;
            assert_eq!((r.method.as_str(), r.path.as_str(), r.event_name.as_str()), ("GET", "/stream", "ev.stream"));
            rpc_ok(&RegisterRouteResponse { route_id: 12 })
          }
          "unregister_route" => rpc_ok(&UnregisterRouteResponse { removed: rpc_dec::<UnregisterRouteRequest>(&p)?.route_id == 11 }),
          o => Err(format!("unknown server {o}")),
        }
      })),
    )
    .unwrap();
  let l = Arc::clone(&calls_log);
  ctx
    .provide_named(
      SERVICE_SSR,
      Arc::new(WasmRpcService::new_sync(SERVICE_SSR, move |m, p| {
        rec(SERVICE_SSR, m, &l);
        match m {
          "register_head_hook" => {
            let r: RegisterHeadHookRequest = rpc_dec(&p)?;
            assert_eq!((r.event_name.as_str(), r.priority), ("head.ev", 10));
            rpc_ok(&RegisterHeadHookResponse { hook_id: 21 })
          }
          "unregister_head_hook" => rpc_ok(&UnregisterHeadHookResponse { removed: rpc_dec::<UnregisterHeadHookRequest>(&p)?.hook_id == 21 }),
          "register_slot_provider" => {
            let r: RegisterSlotProviderRequest = rpc_dec(&p)?;
            let slot_id = match r.source {
              SlotProviderSource::Text(ref t) if r.slot_name == "nav" && t == "<nav/>" => 31,
              SlotProviderSource::Event(ref e) if r.slot_name == "hero" && e == "ev.hero" => 32,
              other => return Err(format!("unexpected slot provider: {other:?}")),
            };
            rpc_ok(&RegisterSlotProviderResponse { slot_id })
          }
          "unregister_slot_provider" => rpc_ok(&UnregisterSlotProviderResponse { removed: rpc_dec::<UnregisterSlotProviderRequest>(&p)?.slot_id == 31 }),
          "render_fragment" => {
            let r: RenderFragmentRequest = rpc_dec(&p)?;
            rpc_ok(&RenderFragmentResponse { head: vec![SdkHeadElement::Style("body{}".into())], body: FragmentBody::Text(format!("{}:{}", r.fragment, r.path)) })
          }
          "render_template" => rpc_ok(&RenderTemplateResponse { html: format!("<h1>{}</h1>", rpc_dec::<RenderTemplateRequest>(&p)?.template_id), nonce: None }),
          o => Err(format!("unknown ssr {o}")),
        }
      })),
    )
    .unwrap();
  let disposed_events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let disp_sink = Arc::clone(&disposed_events);
  let _ev_disp = ctx
    .on::<WasmEvent, _>(
      move |ev| {
        if ev.event_name == "e2e:disposed" {
          disp_sink.lock().unwrap().push(decode_postcard(&ev.payload).unwrap());
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let loader = standard_loader()
    .with_allowed_inject([SERVICE_FS, SERVICE_HTTP, SERVICE_TIMER, SERVICE_LOGGER, SERVICE_ENV, SERVICE_KV, SERVICE_VARIABLES, SERVICE_SERVER, SERVICE_SSR])
    .with_allowed_provides(["sdk_rpc"])
    .with_allowed_events(["raw:topic", "e2e:disposed"]);
  let inject = Inject::from_names([SERVICE_FS, SERVICE_HTTP, SERVICE_TIMER, SERVICE_LOGGER, SERVICE_ENV, SERVICE_KV, SERVICE_VARIABLES, SERVICE_SERVER, SERVICE_SSR]);
  let (fiber, handle, _) =
    mount_e2e(&ctx, &loader, "sdk-rpc-e2e", CompileOptions::default(), inject, None, E2eConfig { service_name: "sdk_rpc".into(), subscribe_topic: String::new(), greeting: "sdk".into() }).await;
  let verified_count: u32 = handle.call_service_typed("sdk_rpc", "exercise_all_sdk_rpc", &()).await.unwrap();
  assert_eq!(verified_count, 46);
  assert_eq!(*logger_entries.lock().unwrap(), vec![LogEntry::info("e2e", "sdk-rpc").field("k", "v"), LogEntry::trace("e2e", "sdk-rpc-trace").field("k1", "v1").fields([("k2", "v2")])]);
  let recorded = calls_log.lock().unwrap().clone();
  for (svc, methods) in [
    (SERVICE_FS, &["mkdir", "write_file", "read_file", "stat", "read_dir", "rename", "remove"][..]),
    (SERVICE_HTTP, &["request", "stream_open", "stream_read", "stream_close", "stream_request_open", "stream_write", "stream_finish"]),
    (SERVICE_TIMER, &["schedule", "cancel", "schedule_cron", "schedule_named", "pause_named", "resume_named", "get_named", "list_named", "cancel_named"]),
    (SERVICE_LOGGER, &["log"]),
    (SERVICE_ENV, &["get", "list_keys"]),
    (SERVICE_KV, &["set", "set_with_ttl", "get", "exists", "list_keys", "list_keys_prefix", "increment", "delete"]),
    (SERVICE_VARIABLES, &["get", "list_keys"]),
    (SERVICE_SERVER, &["register_route", "register_streaming_route", "unregister_route"]),
    (SERVICE_SSR, &["register_head_hook", "unregister_head_hook", "register_slot_provider", "unregister_slot_provider", "render_fragment", "render_template"]),
  ] {
    for &m in methods {
      assert!(recorded.iter().any(|(s, rm)| s == svc && rm == m), "missing host RPC call ({svc}, {m})");
    }
  }
  handle.call_service_bytes("sdk_rpc", "subscribe_raw", &encode_postcard("raw:topic").unwrap()).await.unwrap();
  assert_eq!(handle.call_service_typed::<_, u32>("sdk_rpc", "emit_typed", &EmitRequest { topic: "raw:topic".into(), payload: b"raw-hello".to_vec() }).await.unwrap(), 1);
  let received: Vec<(String, Vec<u8>)> = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let batch: Vec<(String, Vec<u8>)> = handle.call_service_typed("sdk_rpc", "take_events", &()).await.unwrap();
      if !batch.is_empty() {
        break batch;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("raw:topic delivery");
  assert_eq!(received.len(), 1);
  assert_eq!(received[0].0, "raw:topic");
  assert_eq!(decode_postcard::<Vec<u8>>(&received[0].1).unwrap(), b"raw-hello");
  fiber.dispose().await.unwrap();
  assert_eq!(*disposed_events.lock().unwrap(), vec!["ok".to_owned()]);
}
#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_bridge_store_pagination_cas_batch_ttl_and_zero_arg_guards() {
  use cordis_package_wasm::bridges::{VariablesStore, env_rpc_service_with_keys, variables_rpc_service};
  use cordis_package_wasm::wire::codec::{decode_bounded, encode_bounded};
  use cordis_package_wasm::wire::services::kv::{
    KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetManyRequest,
    KvGetManyResponse, KvGetRequest, KvGetResponse, KvGetVersionedRequest, KvGetVersionedResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPageRequest, KvListKeysPageResponse,
    KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest,
  };
  let shared = KvStore::new().with_max_total_bytes(8 * 1024 * 1024);
  shared.set("cache".into(), "k1".into(), b"large-shared-value".to_vec(), None).unwrap();
  let (a, b) = (shared.get_shared("cache", "k1").unwrap(), shared.get_shared("cache", "k1").unwrap());
  assert!(Arc::ptr_eq(&a, &b) && &*a == b"large-shared-value");
  let max_pb = 2 * 1024 * 1024;
  let big_val = vec![0xABu8; 1_500_000];
  let big_svc = kv_rpc_service(shared);
  let big_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits { max_payload_bytes: max_pb, ..Default::default() })
    .with_allowed_kv_stores(Arc::new(HashSet::from(["big".into()])));
  big_svc.call_with_context(&big_caller, "set", encode_bounded(&KvSetRequest { store: "big".into(), key: "blob".into(), value: big_val.clone() }, max_pb).unwrap()).await.unwrap();
  let big_resp: KvGetResponse =
    decode_bounded(&big_svc.call_with_context(&big_caller, "get", encode_bounded(&KvGetRequest { store: "big".into(), key: "blob".into() }, max_pb).unwrap()).await.unwrap(), max_pb).unwrap();
  assert_eq!(big_resp.value.as_deref(), Some(big_val.as_slice()));
  let pg = KvStore::new();
  assert_eq!(pg.list_keys_page("absent", None, None, Some(10), 1024).unwrap(), KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
  assert_eq!(pg.list_keys_page("s", None, None, Some(0), 1024).unwrap(), KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
  for lim in [0, 1] {
    assert!(pg.list_keys_page("absent", None, None, None, lim).unwrap_err().contains("exceeds maximum allowed"));
  }
  for (k, v) in [("", b"e".as_slice()), ("a", b"a"), ("b", b"b")] {
    pg.set("empty".into(), k.into(), v.to_vec(), None).unwrap();
  }
  assert_eq!(pg.list_keys_page("empty", Some(""), None, Some(10), 1024).unwrap().keys, vec!["", "a", "b"]);
  let p1 = pg.list_keys_page("empty", None, None, Some(1), 1024).unwrap();
  assert_eq!(p1, KvListKeysPageResponse { keys: vec![String::new()], next_cursor: Some(String::new()) });
  assert_eq!(pg.list_keys_page("empty", None, p1.next_cursor.as_deref(), Some(2), 1024).unwrap(), KvListKeysPageResponse { keys: vec!["a".into(), "b".into()], next_cursor: None });
  let expected: Vec<String> = (0..40u32).map(|i| format!("item:{i:02}")).collect();
  for k in &expected {
    pg.set("paged".into(), k.clone(), b"v".to_vec(), None).unwrap();
  }
  pg.set("paged".into(), "other:00".into(), b"o".to_vec(), None).unwrap();
  pg.set("paged".into(), "item:99".into(), b"exp".into(), Some(100)).unwrap();
  pg.advance_clock(Duration::from_millis(200));
  let (mut collected, mut cursor, mut pages) = (Vec::new(), None::<String>, 0usize);
  loop {
    let page = pg.list_keys_page("paged", Some("item:"), cursor.as_deref(), None, 64).unwrap();
    assert!(encode_postcard(&page).unwrap().len() <= 64 && !page.keys.is_empty());
    collected.extend(page.keys);
    pages += 1;
    cursor = page.next_cursor;
    if cursor.is_none() {
      break;
    }
    assert!(pages < 64);
  }
  assert!(pages > 1 && collected == expected);
  assert_eq!(pg.list_keys_page("paged", Some("item:"), Some("a"), Some(2), 1024).unwrap().next_cursor.as_deref(), Some("item:01"));
  assert_eq!(pg.list_keys_page("paged", Some("item:"), Some("item:37"), Some(2), 1024).unwrap(), KvListKeysPageResponse { keys: vec!["item:38".into(), "item:39".into()], next_cursor: None });
  assert_eq!(pg.list_keys_page("paged", Some("item:"), Some("z"), Some(5), 1024).unwrap(), KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
  pg.set("big".into(), "k".repeat(40), b"v".to_vec(), None).unwrap();
  let big_err1 = pg.list_keys_page("big", None, None, None, 20).unwrap_err();
  assert!(big_err1.contains("exceeds") || big_err1.contains("limit") || big_err1.contains("maximum"), "unexpected page budget error: {big_err1}");
  pg.set("big".into(), "z".into(), b"v".to_vec(), None).unwrap();
  let big_err2 = pg.list_keys_page("big", None, None, Some(1), 50).unwrap_err();
  assert!(big_err2.contains("exceeds") || big_err2.contains("limit") || big_err2.contains("maximum"), "unexpected page budget error: {big_err2}");
  let purge_store = KvStore::new();
  for i in 0..64 {
    purge_store.set("cache".into(), format!("k:{i:02}"), b"val".to_vec(), Some(1_000)).unwrap();
  }
  purge_store.advance_clock(Duration::from_millis(2_000));
  assert!(purge_store.list_keys_page("cache", Some("k:"), None, Some(10), 64 * 1024).unwrap().keys.is_empty());
  assert_eq!((purge_store.total_keys(), purge_store.store_bytes("cache")), (0, 0));
  let (host, denied, pg_svc) = (WasmRpcCallerContext::host(), WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()), kv_rpc_service(pg));
  let pg_req = KvListKeysPageRequest { store: "paged".into(), prefix: Some("item:".into()), cursor: None, limit: Some(3) };
  let pg_denied = rpc_call::<_, KvListKeysPageResponse>(&pg_svc, &denied, "list_keys_page", &pg_req).await.unwrap_err();
  assert!(pg_denied.contains("not allowed") || pg_denied.contains("denied"), "unexpected store auth error: {pg_denied}");
  assert_eq!(rpc_call::<_, KvListKeysPageResponse>(&pg_svc, &host, "list_keys_page", &pg_req).await.unwrap().keys, vec!["item:00", "item:01", "item:02"]);
  let cas = KvStore::new();
  assert!(cas.get_versioned("cas", "k").is_none());
  assert!(matches!(cas.compare_and_swap("ghost".into(), "k".into(), None, b"v".to_vec(), Some(0)).unwrap(), KvCasResult::Swapped { version } if version >= 1));
  assert_eq!(cas.compare_and_swap("ghost".into(), "k".into(), Some(1), b"v".to_vec(), Some(10_000)).unwrap(), KvCasResult::Conflict { current_version: None });
  assert_eq!((cas.total_keys(), cas.store_bytes("ghost")), (0, 0));
  let KvCasResult::Swapped { version: v1 } = cas.compare_and_swap("cas".into(), "k".into(), None, b"v1".to_vec(), Some(500)).unwrap() else { panic!("expected Swapped") };
  assert_eq!(cas.compare_and_swap("cas".into(), "k".into(), None, b"dup".to_vec(), None).unwrap(), KvCasResult::Conflict { current_version: Some(v1) });
  let KvCasResult::Swapped { version: v2 } = cas.compare_and_swap("cas".into(), "k".into(), Some(v1), b"v2".to_vec(), Some(500)).unwrap() else { panic!("expected Swapped") };
  assert!(v2 > v1);
  assert_eq!(cas.compare_and_swap("cas".into(), "k".into(), Some(v1), b"stale".to_vec(), None).unwrap(), KvCasResult::Conflict { current_version: Some(v2) });
  cas.advance_clock(Duration::from_millis(1_000));
  assert!(cas.get_versioned("cas", "k").is_none());
  assert_eq!(cas.compare_and_swap("cas".into(), "k".into(), Some(v2), b"late".to_vec(), None).unwrap(), KvCasResult::Conflict { current_version: None });
  let KvCasResult::Swapped { version: mut cur_ver } = cas.compare_and_swap("cas".into(), "k".into(), None, b"reborn".to_vec(), None).unwrap() else { panic!("expected Swapped") };
  for round in 0..8usize {
    let winners = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for w in 0..16usize {
      let (s, win) = (cas.clone(), Arc::clone(&winners));
      handles.push(tokio::spawn(async move {
        if let KvCasResult::Swapped { version } = s.compare_and_swap("cas".into(), "k".into(), Some(cur_ver), format!("r{round}-w{w}").into_bytes(), None).unwrap() {
          win.fetch_add(1, Ordering::AcqRel);
          Some(version)
        } else {
          None
        }
      }));
    }
    let mut next = None;
    for h in handles {
      if let Some(v) = h.await.unwrap() {
        next = Some(v);
      }
    }
    assert_eq!(winners.load(Ordering::Acquire), 1);
    cur_ver = next.unwrap();
  }
  assert!(matches!(cas.compare_and_swap("cas".into(), "k".into(), Some(cur_ver), Vec::new(), Some(0)).unwrap(), KvCasResult::Swapped { .. }));
  assert!(cas.get_versioned("cas", "k").is_none());
  const MAX_TTL_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;
  for bad_ttl in [MAX_TTL_MS + 1, u64::MAX - 500, u64::MAX] {
    for err in [
      cas.set("s".into(), "k".into(), b"v".to_vec(), Some(bad_ttl)).unwrap_err(),
      cas.increment("s".into(), "c".into(), 1, Some(bad_ttl)).unwrap_err(),
      cas.compare_and_swap("s".into(), "k".into(), None, b"v".to_vec(), Some(bad_ttl)).unwrap_err(),
      cas.set_many("s".into(), vec![KvSetEntry { key: "k".into(), value: b"v".to_vec(), ttl_ms: Some(bad_ttl) }], None).unwrap_err(),
    ] {
      assert!(err.contains("TTL") || err.contains("ttl") || err.contains("maximum"), "unexpected TTL overflow error for {bad_ttl}: {err}");
    }
  }
  let cas_svc = kv_rpc_service(cas);
  let tiny_allowed = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::from(["cas".into()])), &WasmResourceLimits { max_payload_bytes: 24, ..Default::default() });
  let err = rpc_call::<_, KvGetVersionedResponse>(&cas_svc, &denied, "get_versioned", &KvGetVersionedRequest { store: "cas".into(), key: "rpc".into() }).await.unwrap_err();
  assert!(err.contains("not allowed") || err.contains("denied"), "unexpected get_versioned auth error: {err}");
  let err = rpc_call::<_, KvCompareAndSwapResponse>(
    &cas_svc,
    &denied,
    "compare_and_swap",
    &KvCompareAndSwapRequest { store: "cas".into(), key: "rpc".into(), expected_version: None, value: b"x".to_vec(), ttl_ms: None },
  )
  .await
  .unwrap_err();
  assert!(err.contains("not allowed") || err.contains("denied"), "unexpected compare_and_swap auth error: {err}");
  let err = rpc_call::<_, KvCompareAndSwapResponse>(
    &cas_svc,
    &tiny_allowed,
    "compare_and_swap",
    &KvCompareAndSwapRequest { store: "cas".into(), key: "k".into(), expected_version: None, value: vec![b'z'; 64], ttl_ms: None },
  )
  .await
  .unwrap_err();
  assert!(err.contains("exceeds") || err.contains("maximum") || err.contains("payload"), "unexpected compare_and_swap payload limit error: {err}");
  assert!(matches!(
    rpc_call::<_, KvCompareAndSwapResponse>(
      &cas_svc,
      &host,
      "compare_and_swap",
      &KvCompareAndSwapRequest { store: "cas".into(), key: "rpc".into(), expected_version: None, value: b"ok".to_vec(), ttl_ms: None }
    )
    .await
    .unwrap()
    .result,
    KvCasResult::Swapped { .. }
  ));
  let err = rpc_call::<_, KvCompareAndSwapResponse>(
    &cas_svc,
    &host,
    "compare_and_swap",
    &KvCompareAndSwapRequest { store: "cas".into(), key: "rpc".into(), expected_version: None, value: b"x".to_vec(), ttl_ms: Some(u64::MAX) },
  )
  .await
  .unwrap_err();
  assert!(err.contains("TTL") || err.contains("ttl") || err.contains("maximum"), "unexpected compare_and_swap TTL error: {err}");
  assert!(matches!(
    rpc_call::<_, KvCompareAndSwapResponse>(
      &cas_svc,
      &host,
      "compare_and_swap",
      &KvCompareAndSwapRequest { store: "ghost-rpc".into(), key: "k".into(), expected_version: None, value: Vec::new(), ttl_ms: Some(0) }
    )
    .await
    .unwrap()
    .result,
    KvCasResult::Swapped { version } if version >= 1
  ));
  let bs = KvStore::new().with_max_keys_per_store(3).with_max_total_keys(4).with_max_bytes_per_store(32).with_max_total_bytes(48).with_max_batch_items(4);
  bs.set_many(
    "b".into(),
    vec![
      KvSetEntry { key: "k1".into(), value: b"old".to_vec(), ttl_ms: None },
      KvSetEntry { key: "k2".into(), value: b"exp".to_vec(), ttl_ms: Some(100) },
      KvSetEntry { key: "k1".into(), value: b"new".to_vec(), ttl_ms: None },
    ],
    Some(1024),
  )
  .unwrap();
  assert_eq!((bs.total_keys(), bs.total_bytes(), bs.store_bytes("b")), (2, 10, 10));
  assert!(
    bs.set_many("b".into(), vec![KvSetEntry { key: "k3".into(), value: b"v3".to_vec(), ttl_ms: None }, KvSetEntry { key: "k4".into(), value: b"v4".to_vec(), ttl_ms: None }], Some(1024))
      .unwrap_err()
      .contains("key limit exceeded")
  );
  bs.set("other".into(), "o1".into(), vec![b'x'; 20], None).unwrap();
  assert!(bs.set_many("b".into(), vec![KvSetEntry { key: "k3".into(), value: vec![b'y'; 20], ttl_ms: None }], Some(1024)).unwrap_err().contains("global byte limit exceeded"));
  let val_err =
    bs.set_many("b".into(), vec![KvSetEntry { key: "m1".into(), value: b"ok".to_vec(), ttl_ms: None }, KvSetEntry { key: "m2".into(), value: vec![b'z'; 16], ttl_ms: None }], Some(8)).unwrap_err();
  assert!(val_err.contains("exceeds") || val_err.contains("limit") || val_err.contains("maximum"), "unexpected value size error: {val_err}");
  assert!(bs.get("b", "m1").is_none());
  let ttl_err = bs
    .set_many("b".into(), vec![KvSetEntry { key: "m1".into(), value: b"ok".to_vec(), ttl_ms: None }, KvSetEntry { key: "m2".into(), value: b"v".to_vec(), ttl_ms: Some(u64::MAX) }], Some(1024))
    .unwrap_err();
  assert!(ttl_err.contains("TTL") || ttl_err.contains("ttl") || ttl_err.contains("maximum"), "unexpected batch TTL error: {ttl_err}");
  assert!(bs.get("b", "m1").is_none());
  let five: Vec<String> = (0..5).map(|i| format!("k{i}")).collect();
  assert!(bs.get_many("b", &five).unwrap_err().contains("batch size"));
  assert!(bs.delete_many("b", &five).unwrap_err().contains("batch size"));
  bs.advance_clock(Duration::from_millis(200));
  let keys = vec!["k2".into(), "k1".into(), "missing".into(), "k1".into()];
  assert_eq!(bs.get_many("b", &keys).unwrap(), vec![None, Some(b"new".to_vec()), None, Some(b"new".to_vec())]);
  assert!(bs.get_many_bounded("b", &keys, 6).unwrap_err().contains("exceeds maximum allowed"));
  assert_eq!(bs.delete_many("b", &keys).unwrap(), 1);
  assert_eq!((bs.total_keys(), bs.store_bytes("b")), (1, 0));
  let retry_store = KvStore::new().with_max_keys_per_store(4).with_max_total_keys(2).with_max_bytes_per_store(64).with_max_total_bytes(32);
  retry_store.set("stale".into(), "s1".into(), vec![b'a'; 12], Some(50)).unwrap();
  retry_store.set("stale".into(), "s2".into(), vec![b'b'; 12], Some(50)).unwrap();
  retry_store.advance_clock(Duration::from_millis(100));
  retry_store
    .set_many("fresh".into(), vec![KvSetEntry { key: "f1".into(), value: vec![b'c'; 10], ttl_ms: None }, KvSetEntry { key: "f2".into(), value: vec![b'd'; 10], ttl_ms: None }], Some(1024))
    .unwrap();
  assert_eq!((retry_store.total_keys(), retry_store.store_bytes("stale"), retry_store.store_bytes("fresh")), (2, 0, 24));
  let svc = kv_rpc_service(KvStore::new());
  svc.call_with_context(&host, "set", encode_postcard(&KvSetRequest { store: "s".into(), key: "a".into(), value: b"v1".to_vec() }).unwrap()).await.unwrap();
  svc.call_with_context(&host, "set_with_ttl", encode_postcard(&KvSetWithTtlRequest { store: "s".into(), key: "p:b".into(), value: b"v2".to_vec(), ttl_ms: 60_000 }).unwrap()).await.unwrap();
  assert_eq!(rpc_call::<_, KvGetResponse>(&svc, &host, "get", &KvGetRequest { store: "s".into(), key: "a".into() }).await.unwrap().value.as_deref(), Some(b"v1".as_slice()));
  assert!(rpc_call::<_, KvExistsResponse>(&svc, &host, "exists", &KvExistsRequest { store: "s".into(), key: "p:b".into() }).await.unwrap().exists);
  assert_eq!(rpc_call::<_, KvListKeysResponse>(&svc, &host, "list_keys", &KvListKeysRequest { store: "s".into() }).await.unwrap().keys, vec!["a", "p:b"]);
  assert_eq!(rpc_call::<_, KvListKeysResponse>(&svc, &host, "list_keys_prefix", &KvListKeysPrefixRequest { store: "s".into(), prefix: "p:".into() }).await.unwrap().keys, vec!["p:b"]);
  let page: KvListKeysPageResponse = rpc_call(&svc, &host, "list_keys_page", &KvListKeysPageRequest { store: "s".into(), prefix: None, cursor: None, limit: Some(1) }).await.unwrap();
  assert_eq!((page.keys, page.next_cursor.as_deref()), (vec!["a".to_owned()], Some("a")));
  assert_eq!(rpc_call::<_, KvIncrementResponse>(&svc, &host, "increment", &KvIncrementRequest { store: "s".into(), key: "cnt".into(), delta: 7, ttl_ms: Some(60_000) }).await.unwrap().value, 7);
  let ver = rpc_call::<_, KvGetVersionedResponse>(&svc, &host, "get_versioned", &KvGetVersionedRequest { store: "s".into(), key: "a".into() }).await.unwrap().entry.unwrap();
  assert!(
    matches!(rpc_call::<_, KvCompareAndSwapResponse>(&svc, &host, "compare_and_swap", &KvCompareAndSwapRequest { store: "s".into(), key: "a".into(), expected_version: Some(ver.version), value: b"v1-cas".to_vec(), ttl_ms: None }).await.unwrap().result, KvCasResult::Swapped { version } if version > ver.version)
  );
  assert!(
    svc
      .call_with_context(
        &host,
        "set_many",
        encode_postcard(&KvSetManyRequest {
          store: "s".into(),
          entries: vec![KvSetEntry { key: "m1".into(), value: b"1".to_vec(), ttl_ms: None }, KvSetEntry { key: "m2".into(), value: b"2".to_vec(), ttl_ms: None }]
        })
        .unwrap()
      )
      .await
      .unwrap()
      .is_empty()
  );
  let gm: KvGetManyResponse = rpc_call(&svc, &host, "get_many", &KvGetManyRequest { store: "s".into(), keys: vec!["m1".into(), "m2".into(), "missing".into()] }).await.unwrap();
  assert_eq!(gm.values, vec![Some(b"1".to_vec()), Some(b"2".to_vec()), None]);
  assert_eq!(rpc_call::<_, KvDeleteManyResponse>(&svc, &host, "delete_many", &KvDeleteManyRequest { store: "s".into(), keys: vec!["m1".into(), "missing".into()] }).await.unwrap().deleted, 1);
  assert!(rpc_call::<_, KvDeleteResponse>(&svc, &host, "delete", &KvDeleteRequest { store: "s".into(), key: "a".into() }).await.unwrap().deleted);
  let env_svc = env_rpc_service_with_keys(HashSet::new(), |_| None);
  let env_keys: cordis_package_wasm::wire::services::env::EnvListResponse = decode_postcard(&env_svc.call_with_context(&denied, "list_keys", Vec::new()).await.unwrap()).unwrap();
  assert!(env_keys.keys.is_empty(), "denied env.list_keys must return empty key list, got: {:?}", env_keys.keys);
  assert!(env_svc.call_with_context(&denied, "list_keys", vec![0x01]).await.unwrap_err().contains("trailing"));
  let var_svc = variables_rpc_service(VariablesStore::new());
  let var_keys: cordis_package_wasm::wire::services::variables::VariableListKeysResponse = decode_postcard(&var_svc.call_with_context(&denied, "list_keys", Vec::new()).await.unwrap()).unwrap();
  assert!(var_keys.keys.is_empty(), "denied variables.list_keys must return empty key list, got: {:?}", var_keys.keys);
  assert!(var_svc.call_with_context(&denied, "list_keys", vec![0x01]).await.unwrap_err().contains("trailing"));
  let (env_allow, var_store) = (env_rpc_service_with_keys(["A".to_owned(), "".to_owned()].into_iter().collect(), |_| Some("v".to_owned())), VariablesStore::new());
  var_store.set("A", "v");
  var_store.set("", "v");
  let var_allow = variables_rpc_service(var_store);
  let bad_varints: &[&[u8]] = &[
    &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02], // overflowing 10th byte
    &[0x80, 0x00],                                                 // overlong 0
    &[0x81, 0x00, b'A'],                                           // overlong 1 + "A"
    &[0x80],                                                       // truncated varint
  ];
  let is_bad_varint_err = |err: &str| ["invalid", "decode", "varint", "EOF", "overlong", "end of buffer"].iter().any(|needle| err.contains(needle));
  for bad in bad_varints {
    let env_err = env_allow.call_with_context(&host, "get", bad.to_vec()).await.unwrap_err();
    assert!(is_bad_varint_err(&env_err), "env.get unexpected error for {bad:02x?}: {env_err}");
    let var_err = var_allow.call_with_context(&host, "get", bad.to_vec()).await.unwrap_err();
    assert!(is_bad_varint_err(&var_err), "variables.get unexpected error for {bad:02x?}: {var_err}");
    for method in ["get", "delete", "exists"] {
      let store_err = svc.call_with_context(&host, method, bad.to_vec()).await.unwrap_err();
      assert!(is_bad_varint_err(&store_err), "kv.{method} unexpected store varint error for {bad:02x?}: {store_err}");
      let mut bad_key = vec![0x01, b's'];
      bad_key.extend_from_slice(bad);
      let key_err = svc.call_with_context(&host, method, bad_key).await.unwrap_err();
      assert!(is_bad_varint_err(&key_err), "kv.{method} unexpected key varint error for {bad:02x?}: {key_err}");
    }
  }
}
#[cfg(feature = "bridges")]
#[tokio::test]
async fn byte_bus_kv_pagination_cas_and_batch_e2e() {
  use cordis_package_sdk::services::kv::{
    KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvGetManyRequest, KvGetManyResponse, KvGetVersionedRequest, KvGetVersionedResponse,
    KvListKeysPageRequest, KvListKeysPageResponse, KvSetEntry, KvSetManyRequest,
  };
  let ctx = Context::new();
  ctx.provide_named(SERVICE_KV, Arc::new(kv_rpc_service(KvStore::new()))).unwrap();
  let (kp, wasm) = (MlDsa65Keypair::generate().unwrap(), guest_wasm_bytes());
  let sig = sign_bytes(&kp, wasm, Some("kv-e2e"));
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.max_concurrent_instances = Some(4);
  let loader = WasmPluginLoader::new(limits).unwrap().with_trusted_key(kp.public_key().clone()).with_allowed_inject([SERVICE_KV]).with_allowed_provides(["kv_e2e"]).with_allowed_kv_stores(["app"]);
  let manifest = with_inline_sig(&kp, wasm, WasmPluginManifest::new("kv-e2e").with_inject([SERVICE_KV]).with_allowed_provides(["kv_e2e"]).with_allowed_kv_stores(["app"]));
  let (fiber, handle, _) =
    mount_e2e(&ctx, &loader, "kv-e2e", opts_envelope(sig), Inject::default(), Some(manifest), E2eConfig { service_name: "kv_e2e".into(), subscribe_topic: String::new(), greeting: "kv".into() }).await;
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
  assert_eq!(
    guest_kv_call::<_, KvGetManyResponse>(&handle, "kv_e2e", "get_many", &KvGetManyRequest { store: "app".into(), keys: vec!["u:02".into(), "missing".into(), "u:01".into()] }).await.values,
    vec![Some(b"bob".to_vec()), None, Some(b"alice".to_vec())]
  );
  let p1: KvListKeysPageResponse = guest_kv_call(&handle, "kv_e2e", "list_keys_page", &KvListKeysPageRequest { store: "app".into(), prefix: Some("u:".into()), cursor: None, limit: Some(2) }).await;
  assert_eq!((p1.keys, p1.next_cursor.as_deref()), (vec!["u:01".into(), "u:02".into()], Some("u:02")));
  let p2: KvListKeysPageResponse =
    guest_kv_call(&handle, "kv_e2e", "list_keys_page", &KvListKeysPageRequest { store: "app".into(), prefix: Some("u:".into()), cursor: p1.next_cursor, limit: Some(2) }).await;
  assert_eq!((p2.keys, p2.next_cursor), (vec!["u:03".into()], None));
  let initial_ver = guest_kv_call::<_, KvGetVersionedResponse>(&handle, "kv_e2e", "get_versioned", &KvGetVersionedRequest { store: "app".into(), key: "cfg".into() }).await.entry.unwrap().version;
  let mut tasks = Vec::new();
  for i in 0..4usize {
    let h = handle.clone();
    tasks.push(tokio::spawn(async move {
      matches!(
        guest_kv_call::<_, KvCompareAndSwapResponse>(
          &h,
          "kv_e2e",
          "compare_and_swap",
          &KvCompareAndSwapRequest { store: "app".into(), key: "cfg".into(), expected_version: Some(initial_ver), value: format!("w{i}").into_bytes(), ttl_ms: None }
        )
        .await
        .result,
        KvCasResult::Swapped { .. }
      )
    }));
  }
  let mut swapped = 0usize;
  for t in tasks {
    if t.await.unwrap() {
      swapped += 1;
    }
  }
  assert_eq!(swapped, 1);
  assert_eq!(
    guest_kv_call::<_, KvDeleteManyResponse>(&handle, "kv_e2e", "delete_many", &KvDeleteManyRequest { store: "app".into(), keys: vec!["u:01".into(), "u:03".into(), "missing".into()] }).await.deleted,
    2
  );
  fiber.dispose().await.unwrap();
}
#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_bridge_lazy_snapshot_bulk_register_and_remove() {
  use cordis_package_wasm::wire::services::ssr::{RegisterSlotProviderRequest, RegisterSlotProviderResponse, SlotProviderSource, UnregisterSlotProviderRequest};
  let bridge = SsrBridge::new();
  let (svc, caller) = (ssr_rpc_service(bridge.clone()), WasmRpcCallerContext::host());
  let mut ids = Vec::new();
  for i in 0..60i32 {
    let resp: RegisterSlotProviderResponse =
      rpc_call(&svc, &caller, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text(format!("item-{i}")), priority: i }).await.unwrap();
    ids.push(resp.slot_id);
  }
  assert_eq!(bridge.slot_provider_count(), 60);
  assert_eq!(bridge.render_slot("footer", b"").await.as_deref(), Some("item-0"));
  for id in ids.iter().step_by(2) {
    svc.call_with_context(&caller, "unregister_slot_provider", encode_postcard(&UnregisterSlotProviderRequest { slot_id: *id }).unwrap()).await.unwrap();
  }
  assert_eq!(bridge.slot_provider_count(), 30);
  assert_eq!(bridge.render_slot("footer", b"").await.as_deref(), Some("item-1"));
  for id in ids.iter().skip(1).step_by(2) {
    svc.call_with_context(&caller, "unregister_slot_provider", encode_postcard(&UnregisterSlotProviderRequest { slot_id: *id }).unwrap()).await.unwrap();
  }
  assert_eq!((bridge.slot_provider_count(), bridge.render_slot("footer", b"").await), (0, None));
  let oversized_default =
    RegisterSlotProviderRequest { slot_name: "hero".into(), source: SlotProviderSource::Text("x".repeat(cordis_package_wasm::bridges::ssr::MAX_RENDERED_SLOT_BYTES + 1)), priority: 0 };
  let err = svc.call_with_context(&caller, "register_slot_provider", encode_postcard(&oversized_default).unwrap()).await.unwrap_err();
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");
  assert_eq!(bridge.slot_provider_count(), 0);
  let capped = SsrBridge::new().with_max_rendered_slot_bytes(64);
  let capped_svc = ssr_rpc_service(capped.clone());
  let ok_at_cap: RegisterSlotProviderResponse =
    rpc_call(&capped_svc, &caller, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "banner".into(), source: SlotProviderSource::Text("a".repeat(64)), priority: 0 }).await.unwrap();
  assert!(ok_at_cap.slot_id > 0 && capped.slot_provider_count() == 1);
  let over_cap = RegisterSlotProviderRequest { slot_name: "banner".into(), source: SlotProviderSource::Text("a".repeat(65)), priority: 1 };
  let err = capped_svc.call_with_context(&caller, "register_slot_provider", encode_postcard(&over_cap).unwrap()).await.unwrap_err();
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");
  assert_eq!(capped.slot_provider_count(), 1);
}
#[cfg(feature = "bridge-timer")]
#[tokio::test]
async fn timer_bridge_rejects_trailing_bytes_and_oversized_named_timer_name() {
  use cordis_package_wasm::wire::services::timer::{ConflictPolicy, NamedTimerKind, ScheduleNamedTimerRequest};
  let (svc, caller) = (timer_rpc_service(Context::new()), WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::from(["tick".into()])), &WasmResourceLimits::default()));
  assert!(svc.call_with_context(&caller, "list_named", Vec::new()).await.is_ok());
  assert!(svc.call_with_context(&caller, "list_named", vec![0x01]).await.unwrap_err().contains("trailing"));
  let oversized = ScheduleNamedTimerRequest { name: "a".repeat(257), kind: NamedTimerKind::Timeout { delay_ms: 100 }, event_name: "tick".into(), payload: Vec::new(), policy: ConflictPolicy::Replace };
  assert!(svc.call_with_context(&caller, "schedule_named", encode_postcard(&oversized).unwrap()).await.unwrap_err().contains("exceeds maximum allowed"));
}
#[cfg(feature = "bridge-timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_native_pause_resume_trigger_and_introspection() {
  use cordis_package_wasm::wire::services::timer::{
    ActiveTimerCountResponse, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, GetTimerResponse, ListNamedTimersResponse, ListTimersResponse, NamedTimerKind, NamedTimerRequest,
    NextRunsRequest, NextRunsResponse, PauseNamedTimerResponse, PauseTimerResponse, ResumeNamedTimerResponse, ResumeTimerResponse, ScheduleCronRequest, ScheduleNamedTimerRequest,
    ScheduleTimerRequest, ScheduleTimerResponse, TimerIdRequest, TriggerTimerResponse, WireTimerKind,
  };
  let root = Context::new();
  let (svc, events, ev_notify) = (timer_rpc_service(root.clone()), Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new())), Arc::new(Notify::new()));
  let (ev_c, en_c) = (Arc::clone(&events), Arc::clone(&ev_notify));
  let _sub = root
    .on::<WasmEvent, _>(
      move |env| {
        ev_c.lock().unwrap().push((env.event_name.clone(), env.payload.to_vec()));
        en_c.notify_waiters();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let (allowed, limits) = (Arc::new(HashSet::from(["tick".to_owned(), "cron".to_owned(), "once".to_owned()])), WasmResourceLimits::default());
  let plugin_a = WasmRpcCallerContext::for_plugin(1, Arc::clone(&allowed), &limits).with_context(root.clone());
  let (plugin_b, host) = (WasmRpcCallerContext::for_plugin(2, Arc::clone(&allowed), &limits).with_context(root.clone()), WasmRpcCallerContext::host().with_context(root.clone()));
  let iv_resp: ScheduleTimerResponse = rpc_call(
    &svc,
    &plugin_a,
    "schedule_named",
    &ScheduleNamedTimerRequest { name: "heartbeat".into(), kind: NamedTimerKind::Interval { delay_ms: 100 }, policy: ConflictPolicy::Reject, event_name: "tick".into(), payload: b"iv".to_vec() },
  )
  .await
  .unwrap();
  assert!(iv_resp.timer_id > 0);
  let info_initial: GetNamedTimerResponse = rpc_call(&svc, &plugin_a, "get_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap();
  let info_initial = info_initial.info.expect("heartbeat info");
  assert_eq!((info_initial.timer_id, info_initial.paused, info_initial.run_count, info_initial.skipped_count), (iv_resp.timer_id, false, 0, 0));
  assert!(info_initial.next_run_utc_ms.is_some());
  let next3: NextRunsResponse = rpc_call(&svc, &plugin_a, "next_runs", &NextRunsRequest { timer_id: iv_resp.timer_id, count: 3 }).await.unwrap();
  assert_eq!(next3.timestamps_utc_ms.len(), 3);
  assert!(next3.timestamps_utc_ms[0] < next3.timestamps_utc_ms[1] && next3.timestamps_utc_ms[1] < next3.timestamps_utc_ms[2]);
  let paused: PauseNamedTimerResponse = rpc_call(&svc, &plugin_a, "pause_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap();
  assert!(paused.paused);
  assert!(!rpc_call::<_, PauseNamedTimerResponse>(&svc, &plugin_a, "pause_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap().paused);
  let info_paused: GetTimerResponse = rpc_call(&svc, &plugin_a, "get", &TimerIdRequest { timer_id: iv_resp.timer_id }).await.unwrap();
  let info_paused = info_paused.info.expect("timer info while paused");
  assert_eq!((info_paused.kind, info_paused.active, info_paused.paused, info_paused.next_run_utc_ms, info_paused.runs), (WireTimerKind::Every, true, true, None, 0));
  assert!(rpc_call::<_, NextRunsResponse>(&svc, &plugin_a, "next_runs", &NextRunsRequest { timer_id: iv_resp.timer_id, count: 3 }).await.unwrap().timestamps_utc_ms.is_empty());
  tokio::time::advance(Duration::from_millis(500)).await;
  assert!(events.lock().unwrap().is_empty(), "paused interval must not fire on schedule");
  let trig: TriggerTimerResponse = rpc_call(&svc, &plugin_a, "trigger_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap();
  assert!(trig.triggered);
  common::wait_until(&ev_notify, Duration::from_secs(2), "triggered named interval event", || events.lock().unwrap().len() == 1).await;
  assert_eq!(events.lock().unwrap()[0], ("tick".to_owned(), b"iv".to_vec()));
  let info_after_trig: GetNamedTimerResponse = rpc_call(&svc, &plugin_a, "get_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap();
  let info_after_trig = info_after_trig.info.expect("info after trigger");
  assert_eq!((info_after_trig.paused, info_after_trig.run_count, info_after_trig.skipped_count), (true, 1, 0));
  assert!(info_after_trig.last_run_utc_ms.is_some());
  assert!(info_after_trig.next_run_utc_ms.is_none());
  tokio::time::advance(Duration::from_millis(300)).await;
  assert_eq!(events.lock().unwrap().len(), 1);
  let resumed: ResumeNamedTimerResponse = rpc_call(&svc, &plugin_a, "resume_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap();
  assert!(resumed.resumed);
  assert!(!rpc_call::<_, ResumeNamedTimerResponse>(&svc, &plugin_a, "resume_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap().resumed);
  tokio::time::advance(Duration::from_millis(100)).await;
  common::wait_until(&ev_notify, Duration::from_secs(2), "resumed interval tick", || events.lock().unwrap().len() == 2).await;
  let info_resumed: GetNamedTimerResponse = rpc_call(&svc, &plugin_a, "get_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap();
  assert_eq!(info_resumed.info.expect("resumed info").run_count, 2);
  let after_resp: ScheduleTimerResponse =
    rpc_call(&svc, &plugin_a, "schedule", &ScheduleTimerRequest { delay_ms: 200, event_name: "once".into(), payload: b"a1".to_vec(), repeat: false }).await.unwrap();
  let cron_resp: ScheduleTimerResponse =
    rpc_call(&svc, &plugin_a, "schedule_cron", &ScheduleCronRequest { expression: "0 * * * * *".into(), utc_offset_secs: 0, event_name: "cron".into(), payload: b"cr".to_vec() }).await.unwrap();
  let count_a: ActiveTimerCountResponse = rpc_call(&svc, &plugin_a, "active_count", &()).await.unwrap();
  let count_b: ActiveTimerCountResponse = rpc_call(&svc, &plugin_b, "active_count", &()).await.unwrap();
  let count_host: ActiveTimerCountResponse = rpc_call(&svc, &host, "active_count", &()).await.unwrap();
  assert_eq!((count_a.count, count_b.count, count_host.count), (3, 0, 3));
  let list_a: ListTimersResponse = rpc_call(&svc, &plugin_a, "list", &()).await.unwrap();
  assert_eq!(list_a.timers.len(), 3);
  assert_eq!(
    list_a.timers.iter().map(|t| (t.timer_id, t.kind, t.name.as_deref())).collect::<Vec<_>>(),
    vec![(iv_resp.timer_id, WireTimerKind::Every, Some("heartbeat")), (after_resp.timer_id, WireTimerKind::After, None), (cron_resp.timer_id, WireTimerKind::Cron, None)]
  );
  assert!(rpc_call::<_, ListTimersResponse>(&svc, &plugin_b, "list", &()).await.unwrap().timers.is_empty());
  assert!(rpc_call::<_, GetTimerResponse>(&svc, &plugin_b, "get", &TimerIdRequest { timer_id: cron_resp.timer_id }).await.unwrap().info.is_none());
  assert!(!rpc_call::<_, PauseTimerResponse>(&svc, &plugin_b, "pause", &TimerIdRequest { timer_id: cron_resp.timer_id }).await.unwrap().paused);
  assert!(!rpc_call::<_, TriggerTimerResponse>(&svc, &plugin_b, "trigger", &TimerIdRequest { timer_id: cron_resp.timer_id }).await.unwrap().triggered);
  assert!(!rpc_call::<_, TriggerTimerResponse>(&svc, &plugin_b, "trigger_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap().triggered);
  assert!(rpc_call::<_, NextRunsResponse>(&svc, &plugin_b, "next_runs", &NextRunsRequest { timer_id: cron_resp.timer_id, count: 3 }).await.unwrap().timestamps_utc_ms.is_empty());
  let cron_next: NextRunsResponse = rpc_call(&svc, &plugin_a, "next_runs", &NextRunsRequest { timer_id: cron_resp.timer_id, count: 3 }).await.unwrap();
  assert_eq!(cron_next.timestamps_utc_ms.len(), 3);
  assert!(cron_next.timestamps_utc_ms[0] < cron_next.timestamps_utc_ms[1] && cron_next.timestamps_utc_ms[1] < cron_next.timestamps_utc_ms[2]);
  assert!(rpc_call::<_, PauseTimerResponse>(&svc, &plugin_a, "pause", &TimerIdRequest { timer_id: cron_resp.timer_id }).await.unwrap().paused);
  assert!(rpc_call::<_, TriggerTimerResponse>(&svc, &plugin_a, "trigger", &TimerIdRequest { timer_id: cron_resp.timer_id }).await.unwrap().triggered);
  common::wait_until(&ev_notify, Duration::from_secs(2), "triggered cron event", || events.lock().unwrap().iter().any(|(e, p)| e == "cron" && p == b"cr")).await;
  assert!(rpc_call::<_, PauseTimerResponse>(&svc, &plugin_a, "pause", &TimerIdRequest { timer_id: after_resp.timer_id }).await.unwrap().paused);
  tokio::time::advance(Duration::from_millis(500)).await;
  assert!(!events.lock().unwrap().iter().any(|(e, _)| e == "once"), "paused anonymous After timer must not fire");
  assert!(rpc_call::<_, ResumeTimerResponse>(&svc, &plugin_a, "resume", &TimerIdRequest { timer_id: after_resp.timer_id }).await.unwrap().resumed);
  tokio::time::advance(Duration::from_millis(200)).await;
  common::wait_until(&ev_notify, Duration::from_secs(2), "resumed anonymous After event", || events.lock().unwrap().iter().any(|(e, p)| e == "once" && p == b"a1")).await;
  let _named_to: ScheduleTimerResponse = rpc_call(
    &svc,
    &plugin_a,
    "schedule_named",
    &ScheduleNamedTimerRequest { name: "oneshot-trig".into(), kind: NamedTimerKind::Timeout { delay_ms: 5_000 }, policy: ConflictPolicy::Reject, event_name: "once".into(), payload: b"nt".to_vec() },
  )
  .await
  .unwrap();
  assert!(rpc_call::<_, PauseNamedTimerResponse>(&svc, &plugin_a, "pause_named", &NamedTimerRequest { name: "oneshot-trig".into() }).await.unwrap().paused);
  assert!(rpc_call::<_, TriggerTimerResponse>(&svc, &plugin_a, "trigger_named", &NamedTimerRequest { name: "oneshot-trig".into() }).await.unwrap().triggered);
  common::wait_until(&ev_notify, Duration::from_secs(2), "triggered paused named timeout", || events.lock().unwrap().iter().any(|(e, p)| e == "once" && p == b"nt")).await;
  assert!(rpc_call::<_, CancelTimerResponse>(&svc, &plugin_a, "cancel_named", &NamedTimerRequest { name: "heartbeat".into() }).await.unwrap().cancelled);
  assert!(rpc_call::<_, CancelTimerResponse>(&svc, &plugin_a, "cancel", &TimerIdRequest { timer_id: cron_resp.timer_id }).await.unwrap().cancelled);
  let named_left: ListNamedTimersResponse = rpc_call(&svc, &plugin_a, "list_named", &()).await.unwrap();
  assert!(named_left.timers.is_empty());
  assert_eq!(rpc_call::<_, ActiveTimerCountResponse>(&svc, &plugin_a, "active_count", &()).await.unwrap().count, 0);
  root.fiber().dispose().await.unwrap();
}
#[cfg(feature = "bridge-timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_hop_limit_trigger_throttle_and_cron_min_interval() {
  use cordis_package_wasm::wire::services::SERVICE_TIMER;
  use cordis_package_wasm::wire::services::timer::{
    ConflictPolicy, NamedTimerKind, NamedTimerRequest, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse, TimerIdRequest, TriggerTimerResponse,
  };
  let root = Context::new();
  let (svc, allowed) = (timer_rpc_service(root.clone()), Arc::new(HashSet::from(["tick".to_owned(), "cron".to_owned()])));
  let cron_limits = WasmResourceLimits { min_timer_interval_ms: 5_000, ..Default::default() };
  let cron_caller = WasmRpcCallerContext::for_plugin(10, Arc::clone(&allowed), &cron_limits).with_context(root.clone());
  for bad_expr in ["* * * * * *", "0,1 * * * * *", "*/2 * * * * *"] {
    let err = rpc_call::<_, ScheduleTimerResponse>(
      &svc,
      &cron_caller,
      "schedule_cron",
      &ScheduleCronRequest { expression: bad_expr.into(), utc_offset_secs: 0, event_name: "cron".into(), payload: Vec::new() },
    )
    .await
    .unwrap_err();
    assert!(err.contains("below minimum allowed"), "expected min-interval rejection for {bad_expr}, got: {err}");
  }
  let named_bad = rpc_call::<_, ScheduleTimerResponse>(
    &svc,
    &cron_caller,
    "schedule_named",
    &ScheduleNamedTimerRequest {
      name: "fast-cron".into(),
      kind: NamedTimerKind::Cron { expression: "*/2 * * * * *".into(), utc_offset_secs: 0 },
      policy: ConflictPolicy::Reject,
      event_name: "cron".into(),
      payload: Vec::new(),
    },
  )
  .await
  .unwrap_err();
  assert!(named_bad.contains("below minimum allowed"), "expected named cron min-interval rejection, got: {named_bad}");
  assert!(
    rpc_call::<_, ScheduleTimerResponse>(
      &svc,
      &cron_caller,
      "schedule_cron",
      &ScheduleCronRequest { expression: "*/5 * * * * *".into(), utc_offset_secs: 0, event_name: "cron".into(), payload: Vec::new() }
    )
    .await
    .is_ok()
  );
  assert!(
    rpc_call::<_, ScheduleTimerResponse>(
      &svc,
      &cron_caller,
      "schedule_cron",
      &ScheduleCronRequest { expression: "* * * * *".into(), utc_offset_secs: 0, event_name: "cron".into(), payload: Vec::new() }
    )
    .await
    .is_ok()
  );
  let throttle_limits = WasmResourceLimits { min_timer_interval_ms: 500, ..Default::default() };
  let throttle_caller = WasmRpcCallerContext::for_plugin(11, Arc::clone(&allowed), &throttle_limits).with_context(root.clone());
  let anon: ScheduleTimerResponse =
    rpc_call(&svc, &throttle_caller, "schedule", &ScheduleTimerRequest { delay_ms: 10_000, event_name: "tick".into(), payload: b"a".to_vec(), repeat: true }).await.unwrap();
  let named: ScheduleTimerResponse = rpc_call(
    &svc,
    &throttle_caller,
    "schedule_named",
    &ScheduleNamedTimerRequest { name: "manual-job".into(), kind: NamedTimerKind::Interval { delay_ms: 10_000 }, policy: ConflictPolicy::Reject, event_name: "tick".into(), payload: b"n".to_vec() },
  )
  .await
  .unwrap();
  assert!(rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger", &TimerIdRequest { timer_id: anon.timer_id }).await.unwrap().triggered);
  let err_imm = rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger", &TimerIdRequest { timer_id: anon.timer_id }).await.unwrap_err();
  assert!(err_imm.contains("throttled"), "expected immediate trigger throttle, got: {err_imm}");
  tokio::time::advance(Duration::from_millis(499)).await;
  let err_early = rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger", &TimerIdRequest { timer_id: anon.timer_id }).await.unwrap_err();
  assert!(err_early.contains("throttled"), "expected early trigger throttle, got: {err_early}");
  tokio::time::advance(Duration::from_millis(1)).await;
  assert!(rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger", &TimerIdRequest { timer_id: anon.timer_id }).await.unwrap().triggered);
  assert!(rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger_named", &NamedTimerRequest { name: "manual-job".into() }).await.unwrap().triggered);
  let err_named = rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger_named", &NamedTimerRequest { name: "manual-job".into() }).await.unwrap_err();
  assert!(err_named.contains("throttled"), "expected trigger_named throttle, got: {err_named}");
  let err_cross = rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger", &TimerIdRequest { timer_id: named.timer_id }).await.unwrap_err();
  assert!(err_cross.contains("throttled"), "expected cross trigger throttle, got: {err_cross}");
  tokio::time::advance(Duration::from_millis(500)).await;
  assert!(rpc_call::<_, TriggerTimerResponse>(&svc, &throttle_caller, "trigger_named", &NamedTimerRequest { name: "manual-job".into() }).await.unwrap().triggered);
  let zero_hop_limits = WasmResourceLimits { max_event_hops: 0, ..Default::default() };
  let zero_hop_caller = WasmRpcCallerContext::for_plugin(12, Arc::clone(&allowed), &zero_hop_limits).with_context(root.clone());
  let err_zero =
    rpc_call::<_, ScheduleTimerResponse>(&svc, &zero_hop_caller, "schedule", &ScheduleTimerRequest { delay_ms: 50, event_name: "tick".into(), payload: Vec::new(), repeat: false }).await.unwrap_err();
  assert!(err_zero.contains("event hop limit exceeded"), "expected hop limit error, got: {err_zero}");
  let loop_ctx = Context::new();
  loop_ctx.provide_named(SERVICE_TIMER, Arc::new(timer_rpc_service(loop_ctx.clone()))).unwrap();
  let (deliveries, hop_rejected) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (del_c, del_notify) = (Arc::clone(&deliveries), Arc::new(Notify::new()));
  let del_n = Arc::clone(&del_notify);
  loop_ctx
    .provide_named(
      "recorder",
      Arc::new(WasmRpcService::new_sync("recorder", move |_, _| {
        del_c.fetch_add(1, Ordering::SeqCst);
        del_n.notify_waiters();
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let hop_rej_c = Arc::clone(&hop_rejected);
  let loop_loader = permissive_loader(WasmResourceLimits { max_event_hops: 2, min_timer_interval_ms: 10, ..Default::default() })
    .with_allowed_inject([SERVICE_TIMER, "recorder"])
    .with_allowed_events(["timer:loop"])
    .with_log_sink(Arc::new(move |_plugin, level, msg| {
      if level == WasmLogLevel::Warn && msg.contains("event hop limit exceeded") {
        hop_rej_c.notify_waiters();
      }
    }));
  let sched_bytes = encode_postcard(&ScheduleTimerRequest { delay_ms: 20, event_name: "timer:loop".into(), payload: b"x".to_vec(), repeat: false }).unwrap();
  let loop_wasm = common::build_timer_loop_plugin_wasm("timer:loop", "recorder", &sched_bytes);
  let comp = loop_loader.load_bytes("timer-loop", loop_wasm, ComponentOptions::new().with_inject(Inject::from([SERVICE_TIMER, "recorder"]))).await.unwrap();
  let fiber = loop_ctx.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  let rejected_fut = hop_rejected.notified();
  tokio::pin!(rejected_fut);
  rejected_fut.as_mut().enable();
  tokio::time::advance(Duration::from_millis(20)).await;
  common::wait_until(&del_notify, Duration::from_secs(2), "hop 1 delivery", || deliveries.load(Ordering::SeqCst) >= 1).await;
  tokio::time::advance(Duration::from_millis(20)).await;
  common::wait_until(&del_notify, Duration::from_secs(2), "hop 2 delivery", || deliveries.load(Ordering::SeqCst) >= 2).await;
  tokio::time::timeout(Duration::from_secs(2), rejected_fut).await.expect("timer hop limit warning on hop 3 attempt");
  tokio::time::advance(Duration::from_millis(200)).await;
  tokio::task::yield_now().await;
  assert_eq!(deliveries.load(Ordering::SeqCst), 2);
  fiber.dispose().await.unwrap();
  loop_ctx.fiber().dispose().await.unwrap();
  root.fiber().dispose().await.unwrap();
}
#[cfg(feature = "bridge-http")]
#[tokio::test]
async fn outbound_http_stream_download_cap_and_close_race() {
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_limits, http_client_rpc_service_with_policy};
  use cordis_package_wasm::wire::services::http::{
    HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadOutcome, HttpStreamReadRequest,
    HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest,
  };
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let (addr, server_task) = common::spawn_tcp_server_concurrent(2, |_, mut s| async move {
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await.unwrap_or(0);
    let body = if String::from_utf8_lossy(&buf[..n]).starts_with("GET /small ") { vec![b's'; 700] } else { vec![b'L'; 3000] };
    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await;
    let _ = s.write_all(&body).await;
    let _ = s.shutdown().await;
  })
  .await;
  let ctx = Context::new();
  let (http, policy) = (Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap()), WasmHttpPolicy::default().with_allow_loopback(true).with_block_private_ips(false));
  let (svc, host) = (http_client_rpc_service_with_limits(Arc::clone(&http), policy.clone(), 1024, 1500), WasmRpcCallerContext::host());
  let opened: HttpStreamOpenResponse =
    rpc_call(&svc, &host, "stream_open", &HttpStreamOpenRequest { url: format!("http://{addr}/small"), method: "GET".into(), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) })
      .await
      .unwrap();
  let mut received = Vec::new();
  loop {
    let HttpStreamReadOutcome::Chunk(chunk) = rpc_call(&svc, &host, "stream_read", &HttpStreamReadRequest { stream_id: opened.stream_id, max_bytes: Some(256) }).await.unwrap() else {
      panic!("unexpected closed outcome");
    };
    received.extend_from_slice(&chunk.chunk);
    if chunk.eof {
      break;
    }
  }
  assert!(received.len() == 700 && received.iter().all(|&b| b == b's'));
  let large: HttpStreamOpenResponse =
    rpc_call(&svc, &host, "stream_open", &HttpStreamOpenRequest { url: format!("http://{addr}/large"), method: "GET".into(), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) })
      .await
      .unwrap();
  let mut cap_err = None;
  for _ in 0..16 {
    match rpc_call::<_, HttpStreamReadOutcome>(&svc, &host, "stream_read", &HttpStreamReadRequest { stream_id: large.stream_id, max_bytes: Some(512) }).await.unwrap() {
      HttpStreamReadOutcome::Chunk(c) if c.eof => break,
      HttpStreamReadOutcome::Chunk(_) => {}
      HttpStreamReadOutcome::Closed { message } => {
        cap_err = Some(message);
        break;
      }
    }
  }
  assert!(cap_err.expect("must hit cap").contains("exceeds maximum cumulative download size"));
  let after_cap = rpc_call::<_, HttpStreamReadOutcome>(&svc, &host, "stream_read", &HttpStreamReadRequest { stream_id: large.stream_id, max_bytes: Some(64) }).await.unwrap();
  assert!(matches!(after_cap, HttpStreamReadOutcome::Closed { message } if message.contains("not found or already closed")));
  server_task.abort();
  let (req_rx, rel_tx) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (rn, rln) = (Arc::clone(&req_rx), Arc::clone(&rel_tx));
  let (addr2, t2) = common::spawn_tcp_server(1, move |_, mut s| {
    let (rn, rln) = (Arc::clone(&rn), Arc::clone(&rln));
    async move {
      let mut buf = vec![0u8; 4096];
      let _ = s.read(&mut buf).await;
      rn.notify_one();
      tokio::time::timeout(Duration::from_secs(5), rln.notified()).await.expect("release upload test server");
      let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone").await;
      let _ = s.shutdown().await;
    }
  })
  .await;
  let svc2 = http_client_rpc_service_with_policy(http, policy);
  let open2: HttpStreamRequestOpenResponse =
    rpc_call(&svc2, &host, "stream_request_open", &HttpStreamRequestOpenRequest { method: "POST".into(), url: format!("http://{addr2}/upload"), headers: Default::default(), timeout_ms: Some(5_000) })
      .await
      .unwrap();
  svc2.call_with_context(&host, "stream_write", encode_postcard(&HttpStreamWriteRequest { stream_id: open2.stream_id, chunk: b"payload".to_vec() }).unwrap()).await.unwrap();
  let (sf, hf, sid) = (svc2.clone(), host.clone(), open2.stream_id);
  let finish_task = tokio::spawn(async move { sf.call_with_context(&hf, "stream_finish", encode_postcard(&HttpStreamFinishRequest { stream_id: sid }).unwrap()).await });
  tokio::time::timeout(Duration::from_secs(5), req_rx.notified()).await.expect("upload request reached test server");
  assert!(rpc_call::<_, HttpStreamCloseResponse>(&svc2, &host, "stream_close", &HttpStreamCloseRequest { stream_id: sid }).await.unwrap().closed);
  rel_tx.notify_one();
  let finish_err = finish_task.await.unwrap().unwrap_err();
  assert!(finish_err.contains("closed") || finish_err.contains("not found") || finish_err.contains("cancelled"), "unexpected stream_finish error after close: {finish_err}");
  let read_after_close = rpc_call::<_, HttpStreamReadOutcome>(&svc2, &host, "stream_read", &HttpStreamReadRequest { stream_id: sid, max_bytes: Some(64) }).await.unwrap();
  assert!(
    matches!(read_after_close, HttpStreamReadOutcome::Closed { ref message } if message.contains("not found") || message.contains("closed")),
    "unexpected stream_read outcome after close: {read_after_close:?}"
  );
  let _ = t2.await;
}
#[cfg(feature = "bridge-server")]
#[tokio::test]
async fn server_bridge_route_validation_and_pooled_streaming_affinity() {
  use cordis_package_wasm::wire::services::SERVICE_SERVER;
  use cordis_package_wasm::wire::services::server::{HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse, RegisterRouteRequest, RegisterRouteResponse};
  let val_svc = server_rpc_service(ServerRouteRegistry::new().with_reserved_route_prefixes(["/hmr", "/admin/internal"]));
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default());
  for bad in [
    "/hmr", "/hmr/", "/hmr/events", "//hmr", "///hmr/ws", "/HMR/events", " /hmr", "/hmr ", "/hmr\t/ws", "/./hmr", "/foo/../hmr", "/%2e/hmr", "/%2E%2E/hmr", "/%2fhmr", "/%5chmr", "/*", "/*rest",
    "/:any", "/:any/events", "/admin/internal", "/admin/:section", "/admin/*rest",
  ] {
    let err = rpc_call::<_, RegisterRouteResponse>(&val_svc, &caller, "register_route", &RegisterRouteRequest { method: "GET".into(), path: bad.into(), event_name: "h".into() }).await.unwrap_err();
    assert!(
      err.contains("reserved") || err.contains("invalid") || err.contains("route") || err.contains("path") || err.contains("wildcard") || err.contains("whitespace") || err.contains("encoded"),
      "bad={bad:?}, err={err}"
    );
  }
  for ok in ["/", "/api/hello", "/api/:id", "/api/*rest", "/hmr-status", "/admin/public"] {
    assert!(
      rpc_call::<_, RegisterRouteResponse>(&val_svc, &caller, "register_route", &RegisterRouteRequest { method: "GET".into(), path: ok.into(), event_name: "h".into() }).await.unwrap().route_id > 0
    );
  }
  let open1 = encode_postcard(&HttpStreamRouteResponse { status: 200, status_text: "OK".into(), headers: Default::default(), stream_id: 1, initial_chunk: b"init1-".to_vec(), eof: false }).unwrap();
  let open2 = encode_postcard(&HttpStreamRouteResponse { status: 200, status_text: "OK".into(), headers: Default::default(), stream_id: 2, initial_chunk: b"init2-".to_vec(), eof: false }).unwrap();
  let chunk1 = encode_postcard(&HttpStreamChunkResponse { chunk: b"mid1-".to_vec(), eof: false }).unwrap();
  let chunk2 = encode_postcard(&HttpStreamChunkResponse { chunk: b"mid2-".to_vec(), eof: false }).unwrap();
  let eof1 = encode_postcard(&HttpStreamChunkResponse { chunk: b"end1".to_vec(), eof: true }).unwrap();
  let (eof2, close_b) = (encode_postcard(&HttpStreamChunkResponse { chunk: b"end2".to_vec(), eof: true }).unwrap(), encode_postcard(&HttpStreamRouteCloseResponse { closed: true }).unwrap());
  let (reg_req, mem) = (encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/stream".into(), event_name: "open_stream".into() }).unwrap(), common::mem_mod_wat(2, 8192, ""));
  let wat = format!(
    r#"(component (import "cordis:plugin/host@1.0.0" (instance $host (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))))) )) {mem} (alias export $host "call" (func $host_call)) (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc))) (core module $impl_mod (import "env" "memory" (memory 2)) (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32))) (global $active_stream (mut i32) (i32.const 0)) (global $stage (mut i32) (i32.const 0)) (data (i32.const 64) "server") (data (i32.const 80) "register_streaming_route") (data (i32.const 128) "stream_gate") (data (i32.const 160) "open") (data (i32.const 176) "close") (data (i32.const 200) "wrong instance affinity") (data (i32.const 1024) "{reg_req_b}") (data (i32.const 1280) "{open1_b}") (data (i32.const 1536) "{open2_b}") (data (i32.const 1792) "{chunk1_b}") (data (i32.const 2048) "{chunk2_b}") (data (i32.const 2304) "{eof1_b}") (data (i32.const 2560) "{eof2_b}") (data (i32.const 2816) "{close_b}") (func (export "apply") (param i32 i32) (result i32) (call $host_call (i32.const 64) (i32.const 6) (i32.const 80) (i32.const 24) (i32.const 1024) (i32.const {reg_req_len}) (i32.const 320)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-call") (param $svc_ptr i32) (param $svc_len i32) (param $meth_ptr i32) (param $meth_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32) (local $m0 i32) (local $id i32) (local $ret_ptr i32) (local $ret_len i32) (local.set $m0 (i32.load8_u (local.get $meth_ptr))) (if (i32.eq (local.get $m0) (i32.const 111)) (then (call $host_call (i32.const 128) (i32.const 11) (i32.const 160) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 384)) (local.set $id (i32.load8_u (i32.load (i32.const 388)))) (global.set $active_stream (local.get $id)) (global.set $stage (i32.const 0)) (if (i32.eq (local.get $id) (i32.const 1)) (then (local.set $ret_ptr (i32.const 1280)) (local.set $ret_len (i32.const {open1_len}))) (else (local.set $ret_ptr (i32.const 1536)) (local.set $ret_len (i32.const {open2_len})))) (i32.store (i32.const 512) (i32.const 0)) (i32.store (i32.const 516) (local.get $ret_ptr)) (i32.store (i32.const 520) (local.get $ret_len)) (return (i32.const 512)) )) (local.set $id (i32.load8_u (local.get $payload_ptr))) (if (i32.ne (local.get $id) (global.get $active_stream)) (then (i32.store (i32.const 512) (i32.const 1)) (i32.store (i32.const 516) (i32.const 200)) (i32.store (i32.const 520) (i32.const 23)) (return (i32.const 512)) )) (if (i32.eq (i32.load8_u (i32.add (local.get $meth_ptr) (i32.const 8))) (i32.const 104)) (then (if (i32.eq (global.get $stage) (i32.const 0)) (then (global.set $stage (i32.const 1)) (if (i32.eq (local.get $id) (i32.const 1)) (then (local.set $ret_ptr (i32.const 1792)) (local.set $ret_len (i32.const {chunk1_len}))) (else (local.set $ret_ptr (i32.const 2048)) (local.set $ret_len (i32.const {chunk2_len})))) ) (else (if (i32.eq (local.get $id) (i32.const 1)) (then (local.set $ret_ptr (i32.const 2304)) (local.set $ret_len (i32.const {eof1_len}))) (else (local.set $ret_ptr (i32.const 2560)) (local.set $ret_len (i32.const {eof2_len})))) )) (i32.store (i32.const 512) (i32.const 0)) (i32.store (i32.const 516) (local.get $ret_ptr)) (i32.store (i32.const 520) (local.get $ret_len)) (return (i32.const 512)) )) (i32.store8 (i32.const 448) (local.get $id)) (call $host_call (i32.const 128) (i32.const 11) (i32.const 176) (i32.const 5) (i32.const 448) (i32.const 1) (i32.const 384)) (i32.store (i32.const 512) (i32.const 0)) (i32.store (i32.const 516) (i32.const 2816)) (i32.store (i32.const 520) (i32.const {close_len})) (i32.const 512)) (func (export "dispose")) ) (core instance $impl_inst (instantiate $impl_mod (with "env" (instance (export "memory" (memory $memory)) (export "host_call" (func $core_host_call)))))) {} )"#,
    common::GUEST_LIFTS_AND_EXPORT_WAT,
    reg_req_b = escape_wat_bytes(&reg_req),
    reg_req_len = reg_req.len(),
    open1_b = escape_wat_bytes(&open1),
    open1_len = open1.len(),
    open2_b = escape_wat_bytes(&open2),
    open2_len = open2.len(),
    chunk1_b = escape_wat_bytes(&chunk1),
    chunk1_len = chunk1.len(),
    chunk2_b = escape_wat_bytes(&chunk2),
    chunk2_len = chunk2.len(),
    eof1_b = escape_wat_bytes(&eof1),
    eof1_len = eof1.len(),
    eof2_b = escape_wat_bytes(&eof2),
    eof2_len = eof2.len(),
    close_b = escape_wat_bytes(&close_b),
    close_len = close_b.len(),
  );
  let ctx = Context::new();
  let (server, registry) = (Server::new_in_memory(&ctx, ServerConfig::default()).unwrap(), ServerRouteRegistry::new());
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
  let _srv_disp = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry))).unwrap();
  let (open_counter, closed_ids, close_notify) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::<u8>::new())), Arc::new(Notify::new()));
  let (oc, ci, cn) = (Arc::clone(&open_counter), Arc::clone(&closed_ids), Arc::clone(&close_notify));
  let _gate_disp = ctx
    .provide_named(
      "stream_gate",
      Arc::new(WasmRpcService::new("stream_gate", move |m, p| {
        let (oc, ci, cn, m) = (Arc::clone(&oc), Arc::clone(&ci), Arc::clone(&cn), m.to_owned());
        Box::pin(async move {
          if m == "open" {
            let n = oc.fetch_add(1, Ordering::AcqRel) + 1;
            Ok(vec![if n <= 2 { n as u8 } else { 1u8 }])
          } else if m == "close" {
            if let Some(&id) = p.first() {
              ci.lock().unwrap().push(id);
              cn.notify_waiters();
            }
            Ok(Vec::new())
          } else {
            Err(format!("unknown {m}"))
          }
        })
      })),
    )
    .unwrap();
  let limits = WasmResourceLimits { max_call_duration: Some(Duration::from_secs(5)), ..Default::default() };
  let loader = permissive_loader(limits).with_capability_ceiling(WasmCapabilityCeilingPolicy::Allowlist(WasmCapabilitySet::default().with_allowed_inject([SERVICE_SERVER, "stream_gate"])));
  let compiled = compile_bytes(&loader, "stream-pool", wat::parse_str(&wat).unwrap(), CompileOptions::default()).await.unwrap();
  let (fiber, _, _) = mount_plugin(&ctx, &loader, compiled, None, Inject::from_names([SERVICE_SERVER, "stream_gate"])).await;
  let mut collected = Vec::new();
  for _ in 0..2 {
    let res = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
    let FinalizedBody::Stream { mut stream, .. } = res.body else { panic!() };
    let mut buf = Vec::new();
    while let Some(c) = stream.next().await {
      buf.extend_from_slice(&c.unwrap());
    }
    collected.push(String::from_utf8(buf).unwrap());
  }
  assert_eq!(collected, ["init1-mid1-end1", "init2-mid2-end2"]);
  let res3 = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
  let FinalizedBody::Stream { stream: mut stream3, .. } = res3.body else { panic!() };
  assert_eq!(&stream3.next().await.unwrap().unwrap()[..], b"init1-");
  drop(stream3);
  common::wait_until(&close_notify, Duration::from_secs(2), "stream_close on drop", || !closed_ids.lock().unwrap().is_empty()).await;
  assert_eq!(*closed_ids.lock().unwrap(), vec![1u8]);
  fiber.dispose().await.unwrap();
}
#[cfg(feature = "bridge-server")]
#[tokio::test]
async fn inbound_streaming_large_body_reject_ownership_duplex_and_limit_e2e() {
  use cordis_package_sdk::services::SERVICE_SERVER;
  use cordis_package_wasm::wire::services::server::{HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest};
  use tokio::sync::oneshot;
  let ctx = Context::new();
  let (server, registry) = (Server::new_in_memory(&ctx, ServerConfig::default()).unwrap(), ServerRouteRegistry::new());
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
  let srv_svc = Arc::new(server_rpc_service(registry.clone()));
  let _srv_disp = ctx.provide_named(SERVICE_SERVER, Arc::clone(&srv_svc)).unwrap();
  let (tx_sid, rx_sid) = oneshot::channel::<u64>();
  let (tx_sid, release_gate) = (Arc::new(Mutex::new(Some(tx_sid))), Arc::new(Notify::new()));
  let release_cb = Arc::clone(&release_gate);
  let _gate_disp = ctx
    .provide_named(
      "stream_gate",
      Arc::new(WasmRpcService::new("stream_gate", move |_, payload| {
        let (tx_sid, release_cb) = (Arc::clone(&tx_sid), Arc::clone(&release_cb));
        Box::pin(async move {
          let sid = u64::from_le_bytes(payload.try_into().map_err(|_| "expected 8-byte stream_id".to_owned())?);
          if let Some(tx) = tx_sid.lock().unwrap().take() {
            let _ = tx.send(sid);
          }
          tokio::time::timeout(Duration::from_secs(5), release_cb.notified()).await.expect("release stream_gate");
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  limits.initial_fuel = None;
  let loader = permissive_loader(limits).with_allowed_inject([SERVICE_SERVER, "stream_gate"]).with_allowed_provides(["stream_e2e", SERVICE_SERVER]).with_allowed_events(["e2e:disposed"]);
  let (fiber, handle, _) = mount_e2e(
    &ctx,
    &loader,
    "inbound-stream-e2e",
    CompileOptions::default(),
    Inject::from_names([SERVICE_SERVER, "stream_gate"]),
    None,
    E2eConfig { service_name: "stream_e2e".into(), subscribe_topic: String::new(), greeting: "s".into() },
  )
  .await;
  assert_eq!(handle.call_service_typed::<_, Vec<u64>>("stream_e2e", "register_inbound_streaming_routes", &()).await.unwrap().len(), 2);
  let payload_len = 1_536 * 1024usize;
  let big_payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
  let (mut chunks, mut sig) = (0u64, 0u64);
  for c in big_payload.chunks(64 * 1024) {
    chunks += 1;
    sig = sig.wrapping_mul(31).wrapping_add(u64::from(c[0])).wrapping_mul(31).wrapping_add(u64::from(c[c.len() - 1]));
  }
  let mut headers = Headers::new();
  headers.append("content-length", payload_len.to_string());
  let resp = server.inject(Request::new("POST", "/stream-upload", headers, Some(big_payload), BodyLimit::from_bytes(usize::MAX))).await;
  let FinalizedBody::Bytes(body_bytes) = resp.body else { panic!() };
  assert_eq!((resp.status, String::from_utf8(body_bytes.to_vec()).unwrap(), registry.active_inbound_stream_count()), (200, format!("{payload_len}:{chunks}:{sig}"), 0));
  let mut reject_h = Headers::new();
  reject_h.append("x-reject", "1");
  assert_eq!(server.inject(Request::new("POST", "/stream-upload", reject_h, Some(vec![0xAB; 256 * 1024]), BodyLimit::from_bytes(usize::MAX))).await.status, 401);
  assert_eq!(registry.active_inbound_stream_count(), 0);
  let mut gate_h = Headers::new();
  gate_h.append("x-gate", "1");
  let server_bg = server.clone();
  let gated_req = tokio::spawn(async move { server_bg.inject(Request::new("POST", "/stream-upload", gate_h, Some(b"owned-secret".to_vec()), BodyLimit::from_bytes(1024))).await });
  let active_sid = tokio::time::timeout(Duration::from_secs(5), rx_sid).await.unwrap().unwrap();
  assert_eq!(registry.active_inbound_stream_count(), 1);
  let other = WasmRpcCallerContext::for_plugin(999_999, Arc::new(HashSet::new()), &WasmResourceLimits::default());
  assert!(
    srv_svc
      .call_with_context(&other, "request_body_read", encode_postcard(&HttpRequestBodyReadRequest { stream_id: active_sid, max_bytes: Some(64) }).unwrap())
      .await
      .unwrap_err()
      .contains("does not belong to caller")
  );
  assert!(!rpc_call::<_, HttpRequestBodyCloseResponse>(&srv_svc, &other, "request_body_close", &HttpRequestBodyCloseRequest { stream_id: active_sid }).await.unwrap().closed);
  assert_eq!(registry.active_inbound_stream_count(), 1);
  release_gate.notify_one();
  assert_eq!((gated_req.await.unwrap().status, registry.active_inbound_stream_count()), (200, 0));
  let duplex_in: Vec<u8> = (0..(96 * 1024)).map(|i| b'a' + (i % 26) as u8).collect();
  let duplex_expected: Vec<u8> = duplex_in.iter().map(u8::to_ascii_uppercase).collect();
  let duplex_resp = server.inject(Request::new("POST", "/duplex-echo", Headers::new(), Some(duplex_in), BodyLimit::from_bytes(usize::MAX))).await;
  assert_eq!(duplex_resp.status, 200);
  let FinalizedBody::Stream { mut stream, .. } = duplex_resp.body else { panic!() };
  let mut collected = Vec::new();
  while let Some(chunk) = stream.next().await {
    collected.extend_from_slice(&chunk.unwrap());
  }
  drop(stream);
  assert_eq!((collected, registry.active_inbound_stream_count()), (duplex_expected, 0));
  fiber.dispose().await.unwrap();
  let ctx2 = Context::new();
  let (server2, reg2) = (Server::new_in_memory(&ctx2, ServerConfig::default()).unwrap(), ServerRouteRegistry::new().with_max_inbound_stream_bytes(64 * 1024));
  reg2.attach_http_bridge(WasmHttpBridge::new(server2.clone())).unwrap();
  let _d2 = ctx2.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(reg2.clone()))).unwrap();
  let mut lim2 = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  lim2.max_inbound_stream_bytes = 64 * 1024;
  let loader2 = permissive_loader(lim2).with_allowed_inject([SERVICE_SERVER]).with_allowed_provides(["limit_e2e", SERVICE_SERVER]).with_allowed_events(["e2e:disposed"]);
  let (f2, h2, _) = mount_e2e(
    &ctx2,
    &loader2,
    "inbound-limit-e2e",
    CompileOptions::default(),
    Inject::from_names([SERVICE_SERVER]),
    None,
    E2eConfig { service_name: "limit_e2e".into(), subscribe_topic: String::new(), greeting: "l".into() },
  )
  .await;
  let _: Vec<u64> = h2.call_service_typed("limit_e2e", "register_inbound_streaming_routes", &()).await.unwrap();
  assert_eq!(server2.inject(Request::new("POST", "/stream-upload", Headers::new(), Some(vec![0x55; 128 * 1024]), BodyLimit::from_bytes(usize::MAX))).await.status, 413);
  assert_eq!(reg2.active_inbound_stream_count(), 0);
  f2.dispose().await.unwrap();
}
#[cfg(all(feature = "bridge-ssr", feature = "bridge-template", feature = "bridge-server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_rpc_service_shares_template_service_render_permit_pool_with_http() {
  use cordis_package_wasm::wire::services::ssr::{RenderTemplateRequest, RenderTemplateResponse};
  use cordis_template::{TemplateConfig, TemplateService, TemplateValue as CTemplateValue, mount_template_route, template_component_with_config};
  let ctx = Context::new();
  let (server, cfg) = (Server::new_in_memory(&ctx, ServerConfig::default()).unwrap(), TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::ZERO, ..Default::default() });
  let tpl_fiber = ctx.use_component(template_component_with_config(cfg)).unwrap();
  tpl_fiber.await_active().await.unwrap();
  let (templates, entered, release) = (ctx.get_service::<TemplateService>().unwrap(), Arc::new(Notify::new()), Arc::new(std::sync::Barrier::new(2)));
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  templates.register_host_fn("hold", move |_| {
    e_cl.notify_one();
    r_cl.wait();
    Ok(CTemplateValue::String("done".into()))
  });
  templates.register_template("hold.cordis", "<p>{hold()}</p>").unwrap();
  let (_route, ssr_svc) = (mount_template_route(&ctx, "/hold", "hold.cordis", |_| HashMap::new()).unwrap(), Arc::new(ssr_rpc_service(SsrBridge::new())));
  let (caller, req_bytes) = (WasmRpcCallerContext::host().with_context(ctx.clone()), encode_postcard(&RenderTemplateRequest { template_id: "hold.cordis".into(), props: Vec::new() }).unwrap());
  let http_in_flight = tokio::spawn({
    let srv = server.clone();
    async move { srv.inject(Request::new("GET", "/hold", Headers::new(), None, BodyLimit::default())).await }
  });
  tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("http template render entered hold host fn");
  assert_eq!(ssr_svc.call_with_context(&caller, "render_template", req_bytes.clone()).await.unwrap_err(), "TEMPLATE_OVERLOADED");
  release.wait();
  let http_resp = http_in_flight.await.unwrap();
  assert_eq!(http_resp.status, 200);
  let FinalizedBody::Bytes(http_body) = http_resp.body else { panic!("expected bytes body") };
  assert_eq!(std::str::from_utf8(&http_body).unwrap(), "<p>done</p>");
  let wasm_in_flight = tokio::spawn({
    let (svc, c, payload) = (Arc::clone(&ssr_svc), caller.clone(), req_bytes);
    async move { svc.call_with_context(&c, "render_template", payload).await }
  });
  tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("wasm template render entered hold host fn");
  let overloaded_http = server.inject(Request::new("GET", "/hold", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(overloaded_http.status, 503);
  release.wait();
  let wasm_resp_bytes = wasm_in_flight.await.unwrap().unwrap();
  let wasm_resp: RenderTemplateResponse = decode_postcard(&wasm_resp_bytes).unwrap();
  assert_eq!(wasm_resp.html, "<p>done</p>");
  tpl_fiber.dispose().await.unwrap();
}
#[cfg(all(feature = "bridge-server", feature = "bridge-ssr", feature = "bridge-timer"))]
#[tokio::test(start_paused = true)]
async fn wasm_reapply_deduplicates_stateful_bridges_across_pool_lifecycle() {
  use cordis_package_wasm::wire::services::timer::ActiveTimerCountResponse;
  use cordis_package_wasm::wire::services::{SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER};
  async fn mount_stateful_plugin(ctx: &Context, limits: WasmResourceLimits) -> (Fiber, WasmPluginHandle, ServerRouteRegistry, SsrBridge, Arc<WasmRpcService>) {
    let (server, reg) = (Server::new_in_memory(ctx, ServerConfig::default()).unwrap(), ServerRouteRegistry::new());
    reg.attach_http_bridge(WasmHttpBridge::new(server)).unwrap();
    let (ssr, timer_svc, _ds) = (SsrBridge::new(), Arc::new(timer_rpc_service(ctx.clone())), ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(reg.clone()))).unwrap());
    let (_dr, _dt) = (ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(ssr.clone()))).unwrap(), ctx.provide_named(SERVICE_TIMER, Arc::clone(&timer_svc)).unwrap());
    let loader = permissive_loader(limits)
      .with_allowed_inject([SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, "reapply_gate"])
      .with_allowed_provides(["reapply_e2e", SERVICE_SERVER, SERVICE_SSR])
      .with_allowed_events(["e2e:disposed", "reapply:anon", "reapply:cron", "reapply:named"]);
    let (fiber, handle, _) = mount_e2e(
      ctx,
      &loader,
      "reapply-stateful-e2e",
      CompileOptions::default(),
      Inject::from_names([SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, "reapply_gate"]),
      None,
      E2eConfig { service_name: "reapply_e2e".into(), subscribe_topic: String::new(), greeting: "reapply_stateful_bridges".into() },
    )
    .await;
    (fiber, handle, reg, ssr, timer_svc)
  }
  async fn assert_counts(reg: &ServerRouteRegistry, ssr: &SsrBridge, timer_svc: &Arc<WasmRpcService>, label: &str) {
    assert_eq!(reg.route_count(), 1, "{label}: route count must stay 1");
    assert_eq!(ssr.head_hook_count(), 1, "{label}: SSR head hook count must stay 1");
    assert_eq!(ssr.slot_provider_count(), 1, "{label}: SSR slot provider count must stay 1");
    let host = WasmRpcCallerContext::host();
    let active: ActiveTimerCountResponse = rpc_call(timer_svc, &host, "active_count", &()).await.unwrap();
    assert_eq!(active.count, 3, "{label}: active timer count (1 anon + 1 cron + 1 named) must stay 3");
  }
  {
    let (ctx, entered, release) = (Context::new(), Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (en, rel) = (Arc::clone(&entered), Arc::clone(&release));
    let _dg = ctx
      .provide_named(
        "reapply_gate",
        Arc::new(WasmRpcService::new("reapply_gate", move |_, _| {
          let (en, rel) = (Arc::clone(&en), Arc::clone(&rel));
          Box::pin(async move {
            en.notify_one();
            tokio::time::timeout(Duration::from_secs(5), rel.notified()).await.expect("release reapply_gate");
            Ok(Vec::new())
          })
        })),
      )
      .unwrap();
    let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
    limits.max_concurrent_instances = Some(2);
    limits.max_routes_per_plugin = 1;
    limits.max_head_hooks_per_plugin = 1;
    limits.max_active_timers = 3;
    let (fiber, handle, reg, ssr, timer_svc) = mount_stateful_plugin(&ctx, limits).await;
    let initial_ids: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    assert_eq!(initial_ids.len(), 6);
    assert_counts(&reg, &ssr, &timer_svc, "initial apply").await;
    let h1 = handle.clone();
    let first_call = tokio::spawn(async move { h1.call_service_typed::<(), Vec<u64>>("reapply_e2e", "reapply_hold_and_ids", &()).await });
    tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("first call entered gate");
    let scaleup_ids: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    release.notify_one();
    let held_ids = first_call.await.unwrap().unwrap();
    assert_eq!(scaleup_ids, initial_ids, "scale-up re-apply must return original bridge IDs");
    assert_eq!(held_ids, initial_ids);
    assert_counts(&reg, &ssr, &timer_svc, "after pool scale-up").await;
    assert!(handle.call_service_typed::<(), Vec<u8>>("reapply_e2e", "trap_now", &()).await.unwrap_err().trap_kind().is_some());
    assert!(handle.call_service_typed::<(), Vec<u8>>("reapply_e2e", "trap_now", &()).await.unwrap_err().trap_kind().is_some());
    let recovered_ids: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    assert_eq!(recovered_ids, initial_ids, "trap recovery re-apply must return original bridge IDs");
    assert_counts(&reg, &ssr, &timer_svc, "after trap recovery").await;
    let err = handle.call_service_typed::<(), u64>("reapply_e2e", "schedule_named_reject", &()).await.unwrap_err().to_string();
    assert!(err.contains("already exists"), "expected ConflictPolicy::Reject error outside re-apply, got: {err}");
    assert_counts(&reg, &ssr, &timer_svc, "after runtime reject").await;
    fiber.dispose().await.unwrap();
    assert_eq!(reg.route_count(), 0);
    assert_eq!(ssr.head_hook_count(), 0);
    assert_eq!(ssr.slot_provider_count(), 0);
  }
  {
    let ctx = Context::new();
    let _dg = ctx.provide_named("reapply_gate", Arc::new(WasmRpcService::new_sync("reapply_gate", |_, _| Ok(Vec::new())))).unwrap();
    let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
    limits.max_concurrent_instances = Some(1);
    limits.max_invocations_per_instance = Some(1);
    limits.max_routes_per_plugin = 1;
    limits.max_head_hooks_per_plugin = 1;
    limits.max_active_timers = 3;
    let (fiber, handle, reg, ssr, timer_svc) = mount_stateful_plugin(&ctx, limits).await;
    let id1: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    let id2: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    let id3: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    assert_eq!(id2, id1, "first recycle re-apply must return original bridge IDs");
    assert_eq!(id3, id1, "second recycle re-apply must return original bridge IDs");
    assert_counts(&reg, &ssr, &timer_svc, "after max_invocations_per_instance recycle").await;
    fiber.dispose().await.unwrap();
  }
  {
    let ctx = Context::new();
    let _dg = ctx.provide_named("reapply_gate", Arc::new(WasmRpcService::new_sync("reapply_gate", |_, _| Ok(Vec::new())))).unwrap();
    let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
    limits.max_concurrent_instances = Some(1);
    limits.idle_ttl = Some(Duration::from_secs(10));
    limits.max_routes_per_plugin = 1;
    limits.max_head_hooks_per_plugin = 1;
    limits.max_active_timers = 3;
    let (fiber, handle, reg, ssr, timer_svc) = mount_stateful_plugin(&ctx, limits).await;
    let id1: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    tokio::time::advance(Duration::from_secs(11)).await;
    let id2: Vec<u64> = handle.call_service_typed("reapply_e2e", "reapply_ids", &()).await.unwrap();
    assert_eq!(id2, id1, "idle_ttl expiry re-apply must return original bridge IDs");
    assert_counts(&reg, &ssr, &timer_svc, "after idle_ttl expiry").await;
    fiber.dispose().await.unwrap();
  }
}
#[cfg(feature = "bridge-http")]
#[tokio::test]
async fn http_stream_open_oversized_headers_fails_without_leaking_stream_or_quota() {
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_package_wasm::wire::services::http::{HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadOutcome, HttpStreamReadRequest};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let (addr, server_task) = common::spawn_tcp_server_concurrent(2, |_, mut s| async move {
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await.unwrap_or(0);
    let req_line = String::from_utf8_lossy(&buf[..n]);
    if req_line.starts_with("GET /oversized ") {
      let huge_val = "x".repeat(4096);
      let resp = format!("HTTP/1.1 200 OK\r\nX-Huge: {huge_val}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
      let _ = s.write_all(resp.as_bytes()).await;
    } else {
      let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
    let _ = s.shutdown().await;
  })
  .await;
  let ctx = Context::new();
  let (http, policy) = (Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap()), WasmHttpPolicy::default().with_allow_loopback(true).with_block_private_ips(false));
  let (svc, limits) = (http_client_rpc_service_with_policy(http, policy), WasmResourceLimits { max_payload_bytes: 512, max_open_http_streams: 1, ..Default::default() });
  let origin = format!("http://{addr}");
  let outbound = Arc::new(cordis_package_wasm::OutboundHostMatcher::compile([origin.as_str()]).unwrap());
  let caller = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &limits).with_context(ctx.clone()).with_allowed_outbound_hosts(outbound);
  let err = rpc_call::<_, HttpStreamOpenResponse>(
    &svc,
    &caller,
    "stream_open",
    &HttpStreamOpenRequest { url: format!("http://{addr}/oversized"), method: "GET".into(), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) },
  )
  .await
  .unwrap_err();
  assert!(err.contains("exceeds maximum") || err.contains("too large") || err.contains("512"), "expected bounded encode error, got: {err}");
  let close_res: HttpStreamCloseResponse = rpc_call(&svc, &caller, "stream_close", &HttpStreamCloseRequest { stream_id: 1 }).await.unwrap();
  assert!(!close_res.closed, "failed stream_open must not leave stream_id 1 in HttpStreamRegistry");
  let ok_open: HttpStreamOpenResponse =
    rpc_call(&svc, &caller, "stream_open", &HttpStreamOpenRequest { url: format!("http://{addr}/ok"), method: "GET".into(), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) })
      .await
      .unwrap();
  assert_eq!(ok_open.status, 200);
  let HttpStreamReadOutcome::Chunk(chunk) = rpc_call(&svc, &caller, "stream_read", &HttpStreamReadRequest { stream_id: ok_open.stream_id, max_bytes: Some(64) }).await.unwrap() else {
    panic!("expected chunk");
  };
  assert_eq!(chunk.chunk, b"ok");
  let HttpStreamReadOutcome::Chunk(eof) = rpc_call(&svc, &caller, "stream_read", &HttpStreamReadRequest { stream_id: ok_open.stream_id, max_bytes: Some(64) }).await.unwrap() else {
    panic!("expected eof chunk");
  };
  assert!(eof.eof);
  server_task.abort();
}
#[cfg(feature = "bridges")]
#[test]
fn kv_increment_zero_ttl_applies_purged_counters_before_early_errors_and_without_double_subtract() {
  let kv_parse = KvStore::new().with_max_total_keys(2).with_max_total_bytes(32);
  kv_parse.set("s".into(), "exp".into(), b"12345678".to_vec(), Some(50)).unwrap();
  kv_parse.set("s".into(), "bad".into(), b"not-an-int".to_vec(), None).unwrap();
  let bad_bytes = "bad".len() + b"not-an-int".len();
  kv_parse.advance_clock(Duration::from_millis(100));
  let err = kv_parse.increment("s".into(), "bad".into(), 1, Some(0)).unwrap_err();
  assert!(err.contains("valid i64"), "expected parse error, got: {err}");
  assert_eq!(kv_parse.total_keys(), 1, "expired key must be subtracted from total_keys on parse error");
  assert_eq!(kv_parse.total_bytes(), bad_bytes, "expired key bytes must be subtracted from total_bytes on parse error");
  kv_parse.set("other".into(), "ok".into(), b"12345678".to_vec(), None).unwrap();
  assert_eq!(kv_parse.total_keys(), 2);
  let (kv_overflow, max_val) = (KvStore::new().with_max_total_keys(2).with_max_total_bytes(64), i64::MAX.to_string().into_bytes());
  let max_bytes = "max".len() + max_val.len();
  kv_overflow.set("s".into(), "exp".into(), b"abcdef".to_vec(), Some(50)).unwrap();
  kv_overflow.set("s".into(), "max".into(), max_val, None).unwrap();
  kv_overflow.advance_clock(Duration::from_millis(100));
  let err = kv_overflow.increment("s".into(), "max".into(), 1, Some(0)).unwrap_err();
  assert!(err.contains("overflow"), "expected overflow error, got: {err}");
  assert_eq!(kv_overflow.total_keys(), 1, "expired key must be subtracted from total_keys on overflow error");
  assert_eq!(kv_overflow.total_bytes(), max_bytes, "expired key bytes must be subtracted from total_bytes on overflow error");
  kv_overflow.set("other".into(), "ok".into(), b"123456".to_vec(), None).unwrap();
  assert_eq!(kv_overflow.total_keys(), 2);
  let kv_ok = KvStore::new().with_max_total_keys(3).with_max_total_bytes(64);
  kv_ok.set("other".into(), "keep".into(), b"stay".to_vec(), None).unwrap();
  let keep_bytes = "keep".len() + b"stay".len();
  kv_ok.set("s".into(), "exp".into(), b"gone".to_vec(), Some(50)).unwrap();
  kv_ok.set("s".into(), "ctr".into(), b"41".to_vec(), None).unwrap();
  kv_ok.advance_clock(Duration::from_millis(100));
  assert_eq!(kv_ok.increment("s".into(), "ctr".into(), 1, Some(0)).unwrap(), 42);
  assert_eq!(kv_ok.get("s", "ctr"), None);
  assert_eq!(kv_ok.total_keys(), 1, "only other:keep must remain in total_keys");
  assert_eq!(kv_ok.total_bytes(), keep_bytes, "only other:keep bytes must remain in total_bytes");
}
#[cfg(feature = "bridges")]
#[test]
fn kv_compare_and_swap_zero_ttl_on_absent_key_swaps_without_conflict() {
  use cordis_package_wasm::wire::services::kv::KvCasResult;
  let kv = KvStore::new();
  let res = kv.compare_and_swap("s".into(), "absent".into(), None, b"ephemeral".to_vec(), Some(0)).unwrap();
  match res {
    KvCasResult::Swapped { version } => assert!(version >= 1, "expected bumped version >= 1, got {version}"),
    KvCasResult::Conflict { current_version } => panic!("expected Swapped for absent key with ttl_ms=0, got Conflict({current_version:?})"),
  }
  assert_eq!(kv.get("s", "absent"), None, "zero-TTL entry must expire immediately");
  assert_eq!((kv.total_keys(), kv.total_bytes()), (0, 0));
}
#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_render_template_owned_permit_contention_and_custom_render_timeout() {
  use cordis_package_wasm::wire::services::ssr::{RenderTemplateRequest, RenderTemplateResponse};
  use cordis_template::{TemplateConfig, TemplateService, TemplateValue as CTemplateValue, template_component_with_config};
  let (ctx, cfg) = (Context::new(), TemplateConfig { max_concurrent_renders: 1, render_permit_timeout: Duration::from_secs(5), ..Default::default() });
  let tpl_fiber = ctx.use_component(template_component_with_config(cfg)).unwrap();
  tpl_fiber.await_active().await.unwrap();
  let (templates, in_flight, max_in_flight) = (ctx.get_service::<TemplateService>().unwrap(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
  let (entered_slot, release_slot) = (Arc::new(Mutex::new(Some(entered_tx))), Arc::new(Mutex::new(Some(release_rx))));
  let (if_c, mif_c, es_c, rs_c) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight), Arc::clone(&entered_slot), Arc::clone(&release_slot));
  templates.register_host_fn("contend", move |_| {
    let cur = if_c.fetch_add(1, Ordering::SeqCst) + 1;
    mif_c.fetch_max(cur, Ordering::SeqCst);
    if let Some(tx) = es_c.lock().unwrap().take() {
      let _ = tx.send(());
      if let Some(rx) = rs_c.lock().unwrap().take() {
        rx.recv_timeout(Duration::from_secs(5)).expect("release contend host fn");
      }
    }
    if_c.fetch_sub(1, Ordering::SeqCst);
    Ok(CTemplateValue::String("ok".into()))
  });
  templates.register_template("contend.cordis", "<div>{contend()}</div>").unwrap();
  let (ssr_svc, caller) = (Arc::new(ssr_rpc_service(SsrBridge::new())), WasmRpcCallerContext::host().with_context(ctx.clone()));
  let req_bytes = encode_postcard(&RenderTemplateRequest { template_id: "contend.cordis".into(), props: Vec::new() }).unwrap();
  let t1 = tokio::spawn({
    let (svc, c, p) = (Arc::clone(&ssr_svc), caller.clone(), req_bytes.clone());
    async move { svc.call_with_context(&c, "render_template", p).await }
  });
  tokio::time::timeout(Duration::from_secs(5), entered_rx).await.expect("first render entered").expect("entered signal");
  let mut t2 = std::pin::pin!(ssr_svc.call_with_context(&caller, "render_template", req_bytes));
  assert!(common::poll_once(&mut t2).await.is_none(), "second render must wait for owned permit");
  assert_eq!(in_flight.load(Ordering::SeqCst), 1, "second render must wait for owned permit");
  let _ = release_tx.send(());
  let (r1_raw, r2_raw) = tokio::time::timeout(Duration::from_secs(5), async {
    let (r1, r2) = tokio::join!(t1, t2);
    (r1.unwrap().unwrap(), r2.unwrap())
  })
  .await
  .expect("both renders complete after permit release");
  let r1: RenderTemplateResponse = decode_postcard(&r1_raw).unwrap();
  let r2: RenderTemplateResponse = decode_postcard(&r2_raw).unwrap();
  assert_eq!((r1.html.as_str(), r2.html.as_str(), max_in_flight.load(Ordering::SeqCst)), ("<div>ok</div>", "<div>ok</div>", 1));
  tpl_fiber.dispose().await.unwrap();
  let ctx2 = Context::new();
  let mut cfg2 = TemplateConfig::default();
  cfg2.render_options.render_timeout = Some(Duration::from_millis(40));
  let tpl_fiber2 = ctx2.use_component(template_component_with_config(cfg2)).unwrap();
  tpl_fiber2.await_active().await.unwrap();
  let templates2 = ctx2.get_service::<TemplateService>().unwrap();
  let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
  let unblock_slot = Arc::new(Mutex::new(Some(unblock_rx)));
  let us_c = Arc::clone(&unblock_slot);
  templates2.register_host_fn("stall", move |_| {
    if let Some(rx) = us_c.lock().unwrap().take() {
      rx.recv_timeout(Duration::from_secs(5)).expect("unblock stalled template render");
    }
    Ok(CTemplateValue::String("late".into()))
  });
  templates2.register_template("stall.cordis", "<p>{stall()}</p>").unwrap();
  let (ssr_svc2, caller2) = (ssr_rpc_service(SsrBridge::new()), WasmRpcCallerContext::host().with_context(ctx2.clone()));
  let stall_req = encode_postcard(&RenderTemplateRequest { template_id: "stall.cordis".into(), props: Vec::new() }).unwrap();
  let err =
    tokio::time::timeout(Duration::from_secs(2), ssr_svc2.call_with_context(&caller2, "render_template", stall_req)).await.expect("custom 40ms render_timeout must fire well within 2s").unwrap_err();
  assert!(
    err.contains("timed out") || err.contains("timeout") || err.contains("cancelled") || err.contains("TEMPLATE_TIMEOUT"),
    "expected timeout/cancel error from custom render_timeout, got: {err}"
  );
  let _ = unblock_tx.send(());
  tpl_fiber2.dispose().await.unwrap();
}
#[cfg(all(feature = "bridges", feature = "bridge-server", feature = "bridge-timer", feature = "bridge-ssr"))]
#[tokio::test(start_paused = true)]
async fn stateful_bridges_encode_failure_leaves_zero_leaked_resources() {
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{WriteStreamOpenRequest, WriteStreamOpenResponse};
  use cordis_package_wasm::wire::services::server::{RegisterRouteRequest, RegisterRouteResponse};
  use cordis_package_wasm::wire::services::ssr::{RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, SlotProviderSource};
  use cordis_package_wasm::wire::services::timer::{
    ActiveTimerCountResponse, ConflictPolicy, NamedTimerKind, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
  };
  let (zero_limits, ok_limits) = (WasmResourceLimits { max_payload_bytes: 0, max_active_timers: 1, ..Default::default() }, WasmResourceLimits { max_active_timers: 1, ..Default::default() });
  let (root, allowed_events) = (Context::new(), Arc::new(HashSet::from(["tick".to_owned()])));
  let assert_payload_limit = |err: String, ctx: &str| {
    assert!(err.contains("exceeds") || err.contains("maximum") || err.contains("payload"), "{ctx}: expected payload limit error, got: {err}");
  };
  let fs = cordis_fs::Fs::new();
  let _m = fs.mount("mem:///", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  fs.mkdir_all(url::Url::parse("mem:///sandbox/sub/").unwrap()).await.unwrap();
  let fs_svc = fs_rpc_service(WasmFsScope::new(fs, url::Url::parse("mem:///sandbox/").unwrap()).unwrap());
  let fs_caller_fail = WasmRpcCallerContext::for_plugin(101, Arc::new(HashSet::new()), &zero_limits).with_fs_root(Some("sub".into()));
  let (fs_caller_ok, fs_req) = (WasmRpcCallerContext::for_plugin(101, Arc::new(HashSet::new()), &ok_limits).with_fs_root(Some("sub".into())), WriteStreamOpenRequest { path: "a.txt".into() });
  assert_payload_limit(rpc_call::<_, WriteStreamOpenResponse>(&fs_svc, &fs_caller_fail, "write_stream_open", &fs_req).await.unwrap_err(), "fs write_stream_open");
  let opened: WriteStreamOpenResponse = rpc_call(&fs_svc, &fs_caller_ok, "write_stream_open", &fs_req).await.expect("quota slot must not be leaked by encode failure");
  assert!(opened.stream_id > 0);
  let (server, reg) = (Server::new_in_memory(&root, ServerConfig::default()).unwrap(), ServerRouteRegistry::new());
  reg.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
  let (srv_svc, srv_caller_fail) = (server_rpc_service(reg.clone()), WasmRpcCallerContext::for_plugin(102, Arc::new(HashSet::new()), &zero_limits).with_context(root.clone()));
  let route_req = RegisterRouteRequest { method: "GET".into(), path: "/encode-fail".into(), event_name: "handle".into() };
  assert_payload_limit(rpc_call::<_, RegisterRouteResponse>(&srv_svc, &srv_caller_fail, "register_route", &route_req).await.unwrap_err(), "server register_route");
  assert_eq!(reg.route_count(), 0, "failed register_route must not leak route entry");
  assert_eq!(server.inject(Request::new("GET", "/encode-fail", Headers::new(), None, BodyLimit::default())).await.status, 404, "failed register_route must not mount route");
  let (timer_svc, t_caller_fail) = (timer_rpc_service(root.clone()), WasmRpcCallerContext::for_plugin(103, Arc::clone(&allowed_events), &zero_limits).with_context(root.clone()));
  let t_caller_ok = WasmRpcCallerContext::for_plugin(103, Arc::clone(&allowed_events), &ok_limits).with_context(root.clone());
  assert_payload_limit(
    rpc_call::<_, ScheduleTimerResponse>(&timer_svc, &t_caller_fail, "schedule", &ScheduleTimerRequest { delay_ms: 100, event_name: "tick".into(), payload: Vec::new(), repeat: false })
      .await
      .unwrap_err(),
    "timer schedule",
  );
  assert_payload_limit(
    rpc_call::<_, ScheduleTimerResponse>(
      &timer_svc,
      &t_caller_fail,
      "schedule_cron",
      &ScheduleCronRequest { expression: "0 * * * * *".into(), utc_offset_secs: 0, event_name: "tick".into(), payload: Vec::new() },
    )
    .await
    .unwrap_err(),
    "timer schedule_cron",
  );
  assert_payload_limit(
    rpc_call::<_, ScheduleTimerResponse>(
      &timer_svc,
      &t_caller_fail,
      "schedule_named",
      &ScheduleNamedTimerRequest { name: "job".into(), kind: NamedTimerKind::Timeout { delay_ms: 100 }, event_name: "tick".into(), payload: Vec::new(), policy: ConflictPolicy::Reject },
    )
    .await
    .unwrap_err(),
    "timer schedule_named",
  );
  let active: ActiveTimerCountResponse = rpc_call(&timer_svc, &t_caller_ok, "active_count", &()).await.unwrap();
  assert_eq!(active.count, 0, "failed timer schedules must leave 0 active timers");
  let ok_timer: ScheduleTimerResponse = rpc_call(&timer_svc, &t_caller_ok, "schedule", &ScheduleTimerRequest { delay_ms: 100, event_name: "tick".into(), payload: Vec::new(), repeat: false })
    .await
    .expect("max_active_timers=1 quota must not be leaked by encode failures");
  assert!(ok_timer.timer_id > 0);
  let ssr = SsrBridge::new();
  let (ssr_svc, ssr_caller_fail) = (ssr_rpc_service(ssr.clone()), WasmRpcCallerContext::for_plugin(104, Arc::new(HashSet::new()), &zero_limits).with_context(root.clone()));
  assert_payload_limit(
    rpc_call::<_, RegisterHeadHookResponse>(&ssr_svc, &ssr_caller_fail, "register_head_hook", &RegisterHeadHookRequest { event_name: "head_hook".into(), priority: 0 }).await.unwrap_err(),
    "ssr register_head_hook",
  );
  assert_payload_limit(
    rpc_call::<_, RegisterSlotProviderResponse>(
      &ssr_svc,
      &ssr_caller_fail,
      "register_slot_provider",
      &RegisterSlotProviderRequest { slot_name: "hero".into(), source: SlotProviderSource::Text("hi".into()), priority: 0 },
    )
    .await
    .unwrap_err(),
    "ssr register_slot_provider",
  );
  assert_eq!((ssr.head_hook_count(), ssr.slot_provider_count()), (0, 0), "failed SSR registrations must not leak hooks or slot providers");
  root.fiber().dispose().await.unwrap();
}
#[cfg(all(feature = "bridge-http", feature = "bridge-server"))]
#[tokio::test]
async fn rpc_http_and_server_bridges_enforce_method_status_forbidden_and_bounded_headers() {
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_package_wasm::wire::codec::encode_bounded;
  use cordis_package_wasm::wire::services::http::{HttpRequest, MAX_HTTP_HEADER_VALUE_BYTES, MAX_HTTP_HEADERS};
  let root = Context::new();
  let (http, limits) = (Arc::new(cordis_http::Http::register(&root, cordis_http::HttpConfig::default()).expect("register http")), WasmResourceLimits::default());
  let caller = WasmRpcCallerContext::for_plugin(201, Arc::new(HashSet::new()), &limits);
  let http_svc = Arc::new(http_client_rpc_service_with_policy(http, WasmHttpPolicy::default().with_allow_loopback(true).with_block_private_ips(false)));
  let invoke_http = |req: HttpRequest| {
    let (svc, c) = (Arc::clone(&http_svc), caller.clone());
    async move {
      let bytes = encode_bounded(&req, 2 * 1024 * 1024).unwrap();
      svc.call_with_context(&c, "request", bytes).await
    }
  };
  for bad_method in ["CONNECT", "TRACE", "connect", "trace"] {
    let err = invoke_http(HttpRequest::new(bad_method, "http://127.0.0.1:9/")).await.unwrap_err();
    assert!(err.contains("forbidden"), "expected forbidden method error for {bad_method}, got: {err}");
  }
  let cl_err = invoke_http(HttpRequest::post("http://127.0.0.1:9/").body(b"hi".to_vec()).header("Content-Length", "999")).await.unwrap_err();
  assert!(cl_err.contains("forbidden"), "expected forbidden content-length error, got: {cl_err}");
  let mut too_many = HttpRequest::get("http://127.0.0.1:9/");
  for i in 0..=MAX_HTTP_HEADERS {
    too_many.headers.append(format!("x-h-{i}"), "v");
  }
  let many_err = invoke_http(too_many).await.unwrap_err();
  assert!(many_err.contains("limit"), "expected max headers error, got: {many_err}");
  let big_val = HttpRequest::get("http://127.0.0.1:9/").header("x-big", "a".repeat(MAX_HTTP_HEADER_VALUE_BYTES + 1));
  let big_err = invoke_http(big_val).await.unwrap_err();
  assert!(big_err.contains("limit") || big_err.contains("invalid"), "expected max header value error, got: {big_err}");
  root.fiber().dispose().await.unwrap();
}
#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_env_and_variables_bridges_reject_overflowing_and_overlong_varints() {
  use cordis_package_wasm::bridges::{VariablesStore, env_rpc_service_with_keys, kv_rpc_service, variables_rpc_service};
  let limits = WasmResourceLimits::default();
  let (caller, kv) = (WasmRpcCallerContext::for_plugin(303, Arc::new(HashSet::new()), &limits), KvStore::new());
  kv.set("s".into(), "key".into(), b"secret".to_vec(), None).unwrap();
  let kv_svc = kv_rpc_service(kv);
  let allow_env: HashSet<String> = ["key".to_owned(), "a".to_owned()].into_iter().collect();
  let (env_svc, vars) = (env_rpc_service_with_keys(allow_env, |k| Some(format!("val-{k}"))), VariablesStore::new());
  vars.set("key", "secret");
  vars.set("a", "secret-a");
  let (vars_svc, overlong_single) = (variables_rpc_service(vars), vec![0x83, 0x00, b'k', b'e', b'y']);
  let (overflow_10th_single, overlong_kv_first) = (vec![0x83, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, b'k', b'e', b'y'], vec![0x81, 0x00, b's', 0x03, b'k', b'e', b'y']);
  let (overlong_kv_second, overflow_kv_first) = (vec![0x01, b's', 0x83, 0x00, b'k', b'e', b'y'], vec![0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, b's', 0x03, b'k', b'e', b'y']);
  let overflow_kv_second = vec![0x01, b's', 0x83, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, b'k', b'e', b'y'];
  for (label, payload) in [("overlong_single", &overlong_single), ("overflow_10th_single", &overflow_10th_single)] {
    let env_err = env_svc.call_with_context(&caller, "get", payload.clone()).await.unwrap_err();
    assert!(env_err.contains("postcard codec error"), "env.get must reject {label} with codec error, got: {env_err}");
    let var_err = vars_svc.call_with_context(&caller, "get", payload.clone()).await.unwrap_err();
    assert!(var_err.contains("postcard codec error"), "variables.get must reject {label} with codec error, got: {var_err}");
    let kv_list_err = kv_svc.call_with_context(&caller, "list_keys", payload.clone()).await.unwrap_err();
    assert!(kv_list_err.contains("postcard codec error"), "kv.list_keys must reject {label} with codec error, got: {kv_list_err}");
  }
  for method in ["get", "exists", "delete", "get_versioned", "list_keys_prefix"] {
    for (label, payload) in
      [("overlong_kv_first", &overlong_kv_first), ("overlong_kv_second", &overlong_kv_second), ("overflow_kv_first", &overflow_kv_first), ("overflow_kv_second", &overflow_kv_second)]
    {
      let err = kv_svc.call_with_context(&caller, method, payload.clone()).await.unwrap_err();
      assert!(err.contains("postcard codec error"), "kv.{method} must reject {label} with codec error, got: {err}");
    }
  }
}
#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(start_paused = true)]
async fn ssr_render_template_respects_disabled_render_timeout_without_5s_fallback() {
  use cordis_package_wasm::wire::services::ssr::{RenderTemplateRequest, RenderTemplateResponse};
  use cordis_template::{TemplateConfig, TemplateService, TemplateValue as CTemplateValue, template_component_with_config};
  let ctx = Context::new();
  let mut cfg = TemplateConfig::default();
  // Explicitly disable render_timeout (equivalent to render_timeout_ms: 0)
  cfg.render_options.render_timeout = None;
  let tpl_fiber = ctx.use_component(template_component_with_config(cfg)).unwrap();
  tpl_fiber.await_active().await.unwrap();
  let templates = ctx.get_service::<TemplateService>().unwrap();
  assert!(templates.render_timeout().is_none(), "precondition: TemplateService::render_timeout() must be None");
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
  let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
  let unblock_slot = Arc::new(Mutex::new(Some(unblock_rx)));
  let (es_c, us_c) = (Arc::clone(&entered_slot), Arc::clone(&unblock_slot));
  templates.register_host_fn("hang_forever", move |_| {
    if let Some(tx) = es_c.lock().unwrap().take() {
      let _ = tx.send(());
    }
    if let Some(rx) = us_c.lock().unwrap().take() {
      let _ = rx.recv_timeout(Duration::from_secs(10));
    }
    Ok(CTemplateValue::String("completed".into()))
  });
  templates.register_template("hang.cordis", "<p>{hang_forever()}</p>").unwrap();
  let (ssr_svc, caller) = (ssr_rpc_service(SsrBridge::new()), WasmRpcCallerContext::host().with_context(ctx.clone()));
  let req = encode_postcard(&RenderTemplateRequest { template_id: "hang.cordis".into(), props: Vec::new() }).unwrap();
  let wall_start = std::time::Instant::now();
  let mut render_fut = std::pin::pin!(ssr_svc.call_with_context(&caller, "render_template", req));
  tokio::select! {
    res = &mut render_fut => panic!("render completed before entering blocking host fn: {res:?}"),
    entered = entered_rx => entered.expect("blocking host fn entered"),
  }
  tokio::time::advance(Duration::from_secs(10)).await;
  tokio::task::yield_now().await;
  assert!(wall_start.elapsed() < Duration::from_secs(2), "paused clock must not sleep on wall clock");
  let _ = unblock_tx.send(());
  let raw = render_fut.await.expect("render must complete when render_timeout is disabled (None), without a 5s fallback");
  let resp: RenderTemplateResponse = decode_postcard(&raw).unwrap();
  assert_eq!(resp.html, "<p>completed</p>");
  tpl_fiber.dispose().await.unwrap();
}
#[cfg(feature = "bridge-server")]
#[tokio::test]
async fn server_bridge_reserved_prefix_shadow_bypass_regression() {
  use cordis_package_wasm::bridges::{ServerRouteRegistry, server_rpc_service};
  use cordis_package_wasm::wire::services::server::{RegisterRouteRequest, RegisterRouteResponse};
  let ctx = Context::new();
  let registry = ServerRouteRegistry::new().with_reserved_route_prefixes(["/hmr", "/admin/internal"]);
  let svc = server_rpc_service(registry);
  let caller = WasmRpcCallerContext::for_plugin(77, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_context(ctx.clone());

  for bad_path in ["/{*rest}", "/{*}", "/{seg}", "/h:rest", "/H:rest", "/admin/{*rest}", "/h{rest}"] {
    let err = svc
      .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: bad_path.into(), event_name: "ev".into() }).unwrap())
      .await
      .expect_err(&format!("route {bad_path:?} must be rejected as shadowing a reserved prefix"));
    assert!(err.contains("access denied") && err.contains("reserved"), "expected reserved prefix denial for {bad_path:?}, got: {err}");
  }
  for invalid_opt in ["/:seg?", "/:opt?/hmr", "/{seg?}", "/{opt?}/admin/internal", "/:a?/:b?/:c?/:d?/:e?/safe"] {
    let err = svc
      .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: invalid_opt.into(), event_name: "ev".into() }).unwrap())
      .await
      .expect_err(&format!("route {invalid_opt:?} must be rejected"));
    assert!(err.contains("access denied"), "expected access denied for {invalid_opt:?}, got: {err}");
  }

  for ok_path in ["/api/{id}", "/api/{*rest}", "/hmr-status", "/admin/public"] {
    let raw = svc
      .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: ok_path.into(), event_name: "ev".into() }).unwrap())
      .await
      .unwrap_or_else(|e| panic!("legitimate route {ok_path:?} must be allowed, got: {e}"));
    let resp: RegisterRouteResponse = decode_postcard(&raw).unwrap();
    assert!(resp.route_id > 0);
  }
}
#[cfg(feature = "bridge-http")]
#[tokio::test]
async fn http_bridge_quota_releases_owner_entries_across_reloads() {
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_package_wasm::wire::services::http::{HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamOpenRequest, HttpStreamOpenResponse};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server_task = tokio::spawn(async move {
    for _ in 0..42 {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      });
    }
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap());
  let svc = http_client_rpc_service_with_policy(http, WasmHttpPolicy::default().with_allow_loopback(true));
  let url = format!("http://{addr}/ping");
  let allow_origin = format!("http://{addr}");
  let matcher = Arc::new(cordis_package_wasm::OutboundHostMatcher::compile([allow_origin.as_str()]).unwrap());
  let limits = WasmResourceLimits { max_open_http_streams: 1, ..Default::default() };

  for owner_id in 100u64..120u64 {
    let caller = WasmRpcCallerContext::for_plugin(owner_id, Arc::new(HashSet::new()), &limits).with_allowed_outbound_hosts(Arc::clone(&matcher));
    let raw = svc
      .call_with_context(&caller, "request", encode_postcard(&HttpRequest { method: "GET".into(), url: url.clone(), headers: Default::default(), body: Vec::new(), timeout_ms: Some(2_000) }).unwrap())
      .await
      .expect("buffered request must succeed");
    let resp: HttpResponse = decode_postcard(&raw).unwrap();
    assert_eq!((resp.status, resp.body.as_slice()), (200, b"ok".as_slice()));

    let open_raw = svc
      .call_with_context(
        &caller,
        "stream_open",
        encode_postcard(&HttpStreamOpenRequest { method: "GET".into(), url: url.clone(), headers: Default::default(), body: Vec::new(), timeout_ms: Some(2_000) }).unwrap(),
      )
      .await
      .expect("stream_open must succeed after buffered quota released");
    let open_resp: HttpStreamOpenResponse = decode_postcard(&open_raw).unwrap();
    // While stream is open, a second concurrent buffered request for the same owner must hit max_open_http_streams = 1.
    let quota_err = svc
      .call_with_context(&caller, "request", encode_postcard(&HttpRequest { method: "GET".into(), url: url.clone(), headers: Default::default(), body: Vec::new(), timeout_ms: Some(2_000) }).unwrap())
      .await
      .expect_err("second concurrent HTTP op must hit open HTTP stream limit");
    assert!(quota_err.contains("open HTTP stream limit exceeded"), "unexpected quota error: {quota_err}");
    svc.call_with_context(&caller, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: open_resp.stream_id }).unwrap()).await.expect("stream_close");
  }
  server_task.abort();
}

#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_bridge_has_slot_provider_tracks_per_slot_registration() {
  use cordis_package_wasm::bridges::ssr::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::ssr::{RegisterSlotProviderRequest, RegisterSlotProviderResponse, SlotProviderSource, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse};
  let bridge = SsrBridge::new();
  assert!(!bridge.has_slot_provider("header"));
  assert!(!bridge.has_slot_provider("footer"));

  let svc = ssr_rpc_service(bridge.clone());
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits);
  let raw = svc
    .call_with_context(
      &caller,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "header".into(), priority: 0, source: SlotProviderSource::Text("<nav/>".into()) }).unwrap(),
    )
    .await
    .expect("register_slot_provider must succeed");
  let resp: RegisterSlotProviderResponse = decode_postcard(&raw).unwrap();
  assert!(bridge.has_slot_provider("header"));
  assert!(!bridge.has_slot_provider("footer"));

  let unreg_raw = svc
    .call_with_context(&caller, "unregister_slot_provider", encode_postcard(&UnregisterSlotProviderRequest { slot_id: resp.slot_id }).unwrap())
    .await
    .expect("unregister_slot_provider must succeed");
  let unreg: UnregisterSlotProviderResponse = decode_postcard(&unreg_raw).unwrap();
  assert!(unreg.removed);
  assert!(!bridge.has_slot_provider("header"));
}

#[cfg(feature = "bridge-server")]
#[tokio::test]
async fn server_bridge_rejects_unicode_whitespace_control_chars_and_canonicalizes_routes() {
  use cordis_package_wasm::bridges::{ServerRouteRegistry, server_rpc_service};
  use cordis_package_wasm::wire::services::server::{RegisterRouteRequest, RegisterRouteResponse};

  let ctx = Context::new();
  let registry = ServerRouteRegistry::new().with_reserved_route_prefixes(["/hmr", "/admin/internal"]);
  let svc = server_rpc_service(registry.clone());
  let caller = WasmRpcCallerContext::for_plugin(88, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_context(ctx.clone());

  // Unicode whitespace (NBSP, em-space, ideographic space) and control chars must be rejected.
  for bad_path in ["\u{00A0}/hmr", "/\u{2003}hmr", "/\u{3000}admin/internal", "/api/\u{00A0}x", "/api/\u{0000}x", "/api/\u{007f}x", "/\t/hmr", "/\r/hmr", "/\n/hmr"] {
    let err = svc
      .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: bad_path.into(), event_name: "ev".into() }).unwrap())
      .await
      .expect_err(&format!("route {bad_path:?} must be rejected"));
    assert!(err.contains("access denied") || err.contains("whitespace") || err.contains("control"), "unexpected error for {bad_path:?}: {err}");
  }

  // Canonicalization prevents double-slash / trailing-slash bypasses and deduplicates identical canonical routes.
  for bypass in ["//hmr", "/hmr/", "//admin//internal/"] {
    let err = svc
      .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: bypass.into(), event_name: "ev".into() }).unwrap())
      .await
      .expect_err(&format!("bypass {bypass:?} must be rejected"));
    assert!(err.contains("reserved"), "expected reserved prefix denial for {bypass:?}, got: {err}");
  }

  // Registering /api//items/ canonicalizes to /api/items when stored and mounted.
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let bridge = WasmHttpBridge::new(server.clone());
  let _ = registry.attach_http_bridge(bridge);
  let r1_raw = svc
    .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/api//items/".into(), event_name: "ev".into() }).unwrap())
    .await
    .expect("canonicalizable route must succeed");
  let r1: RegisterRouteResponse = decode_postcard(&r1_raw).unwrap();
  assert!(r1.route_id > 0);
  assert_eq!(registry.route_count(), 1);
}
#[cfg(feature = "bridge-server")]
#[tokio::test]
async fn server_bridge_adversarial_route_patterns_bounded_and_high_count_registration() {
  use cordis_package_wasm::bridges::{ServerRouteRegistry, server_rpc_service};
  use cordis_package_wasm::wire::services::server::{RegisterRouteRequest, RegisterRouteResponse};

  let ctx = Context::new();
  let registry = ServerRouteRegistry::new().with_reserved_route_prefixes(["/hmr", "/admin/internal", "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
  let svc = server_rpc_service(registry.clone());
  let limits = WasmResourceLimits { max_routes_per_plugin: 200, ..Default::default() };
  let caller = WasmRpcCallerContext::for_plugin(88, Arc::new(HashSet::new()), &limits).with_context(ctx.clone());

  // 1. Adversarial inline-dynamic wildcard bomb (would cause exponential backtracking / stack overflow recursively).
  let mut wildcard_bomb = String::from("/");
  for i in 0..40 {
    wildcard_bomb.push_str(&format!("a{{p{i}}}"));
  }
  wildcard_bomb.push('b');
  let err = svc
    .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: wildcard_bomb, event_name: "ev".into() }).unwrap())
    .await
    .expect_err("adversarial wildcard bomb must be rejected without hang or stack overflow");
  assert!(err.contains("access denied") && err.contains("reserved"), "unexpected wildcard bomb error: {err}");

  // 2. Excessively long route path (> 4096 bytes) rejected cleanly.
  let long_path = format!("/api/{}", "x".repeat(4200));
  let long_err = svc
    .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: long_path, event_name: "ev".into() }).unwrap())
    .await
    .expect_err("oversized route path must be rejected");
  assert!(long_err.contains("exceeds maximum allowed"), "unexpected oversized path error: {long_err}");

  // 3. Excessively deep route path (> 128 segments) rejected cleanly.
  let deep_path: String = (0..140).map(|i| format!("/s{i}")).collect();
  let deep_err = svc
    .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: deep_path, event_name: "ev".into() }).unwrap())
    .await
    .expect_err("excessively deep route path must be rejected");
  assert!(deep_err.contains("segment count"), "unexpected deep path error: {deep_err}");

  // 4. High-count legitimate static route registration succeeds cleanly.
  for i in 0..150usize {
    let path = format!("/api/v1/resource-{i}/items");
    let raw = svc
      .call_with_context(&caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path, event_name: format!("ev_{i}") }).unwrap())
      .await
      .unwrap_or_else(|e| panic!("route {i} failed: {e}"));
    let resp: RegisterRouteResponse = decode_postcard(&raw).unwrap();
    assert!(resp.route_id > 0);
  }
  assert_eq!(registry.route_count(), 150);
}

#[cfg(feature = "bridges")]
#[test]
fn kv_store_btreeset_index_ordering_prefix_cursor_ttl_batch_and_snapshot() {
  use cordis_package_wasm::wire::services::kv::KvSetEntry;

  let kv = KvStore::new();
  for (k, v) in [("user:03", "c"), ("app:01", "a"), ("user:01", "u1"), ("user:02", "u2"), ("app:02", "a2")] {
    kv.set("s".into(), k.into(), v.as_bytes().to_vec(), None).unwrap();
  }
  kv.set("s".into(), "user:02".into(), b"u2-updated".to_vec(), None).unwrap();
  assert!(kv.delete("s", "app:01"));
  assert_eq!(kv.list_keys("s", None), vec!["app:02", "user:01", "user:02", "user:03"]);
  assert_eq!(kv.list_keys("s", Some("user:")), vec!["user:01", "user:02", "user:03"]);

  let p1 = kv.list_keys_page("s", Some("user:"), None, Some(2), 4096).unwrap();
  assert_eq!(p1.keys, vec!["user:01", "user:02"]);
  assert_eq!(p1.next_cursor.as_deref(), Some("user:02"));
  let p2 = kv.list_keys_page("s", Some("user:"), p1.next_cursor.as_deref(), Some(2), 4096).unwrap();
  assert_eq!(p2.keys, vec!["user:03"]);
  assert_eq!(p2.next_cursor, None);

  kv.set_many(
    "s".into(),
    vec![
      KvSetEntry { key: "user:04".into(), value: b"u4".to_vec(), ttl_ms: Some(50) },
      KvSetEntry { key: "user:01".into(), value: b"gone".to_vec(), ttl_ms: Some(0) },
      KvSetEntry { key: "user:00".into(), value: b"u0".to_vec(), ttl_ms: None },
    ],
    None,
  )
  .unwrap();
  assert_eq!(kv.list_keys("s", Some("user:")), vec!["user:00", "user:02", "user:03", "user:04"]);
  kv.advance_clock(Duration::from_millis(100));
  assert_eq!(kv.list_keys("s", Some("user:")), vec!["user:00", "user:02", "user:03"]);
  assert_eq!(kv.delete_many("s", &["user:02".into(), "missing".into()]).unwrap(), 1);
  assert_eq!(kv.list_keys("s", None), vec!["app:02", "user:00", "user:03"]);

  let snap = kv.export_snapshot().unwrap();
  let restored = KvStore::new();
  assert_eq!(restored.import_snapshot(&snap).unwrap(), 3);
  assert_eq!(restored.list_keys("s", None), vec!["app:02", "user:00", "user:03"]);
  assert_eq!(restored.get("s", "user:00").as_deref(), Some(b"u0".as_slice()));
}

#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test]
async fn ssr_independent_slot_quota_structured_html_validation_and_wasm_helper_lifecycle() {
  use cordis_package_wasm::bridges::ssr::{MAX_SLOT_HTML_DEPTH, SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::manifest::WasmManifestLimits;
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{
    FragmentBody, HtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RegisterTemplateHelperRequest,
    RegisterTemplateHelperResponse, RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, TemplateValue,
  };
  use cordis_template::TemplateService;

  // 1. Manifest validation rejects zero for max_slot_providers_per_plugin and max_template_helpers_per_plugin.
  let slot_zero = WasmManifestLimits { max_slot_providers_per_plugin: Some(0), ..Default::default() }.validate().unwrap_err().to_string();
  assert!(slot_zero.contains("max_slot_providers_per_plugin"), "unexpected error: {slot_zero}");
  let helper_zero = WasmManifestLimits { max_template_helpers_per_plugin: Some(0), ..Default::default() }.validate().unwrap_err().to_string();
  assert!(helper_zero.contains("max_template_helpers_per_plugin"), "unexpected error: {helper_zero}");

  // 2. Independent max_slot_providers_per_plugin vs max_head_hooks_per_plugin enforcement.
  let bridge = SsrBridge::new();
  let svc = ssr_rpc_service(bridge.clone());
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 1, max_slot_providers_per_plugin: 3, ..Default::default() };
  let caller = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits);
  let _: RegisterHeadHookResponse = rpc_call(&svc, &caller, "register_head_hook", &RegisterHeadHookRequest { event_name: "h1".into(), priority: 0 }).await.unwrap();
  let head_err = rpc_call::<_, RegisterHeadHookResponse>(&svc, &caller, "register_head_hook", &RegisterHeadHookRequest { event_name: "h2".into(), priority: 1 }).await.unwrap_err();
  assert!(head_err.contains("head hook limit exceeded (max 1)"), "unexpected head err: {head_err}");
  for i in 0..3 {
    let _: RegisterSlotProviderResponse =
      rpc_call(&svc, &caller, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: format!("s{i}"), source: SlotProviderSource::Text(format!("v{i}")), priority: i }).await.unwrap();
  }
  let slot_err = rpc_call::<_, RegisterSlotProviderResponse>(
    &svc,
    &caller,
    "register_slot_provider",
    &RegisterSlotProviderRequest { slot_name: "s3".into(), source: SlotProviderSource::Text("v3".into()), priority: 3 },
  )
  .await
  .unwrap_err();
  assert!(slot_err.contains("slot provider limit exceeded (max 3)"), "unexpected slot err: {slot_err}");

  // 3. Real WASM slot provider returning validated structured HtmlNode (sanitizing <script>, onclick, javascript:) and rejecting over-deep trees.
  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template("acme/helper.cordis", "<p>{badge(name)}</p>").unwrap();
  let _tp = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let ctx = ctx.intercept::<TemplateService>(cordis_template::TemplateInterceptMeta { namespace: Some("acme".into()) });
  let bridge2 = SsrBridge::new();
  let rpc2 = ssr_rpc_service(bridge2.clone());
  let _sp = ctx.provide_named(SERVICE_SSR, Arc::new(rpc2.clone())).unwrap();
  let loader = WasmPluginLoader::new(WasmResourceLimits { max_template_helpers_per_plugin: 1, ..WasmResourceLimits::from_profile(WasmResourceProfile::Standard) })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);

  let safe_and_unsafe = FragmentBody::Nodes(vec![
    HtmlNode::element("section")
      .attr("class", "card")
      .attr("onclick", "alert(1)")
      .child(HtmlNode::element("a").attr("href", "https://example.test").child("ok"))
      .child(HtmlNode::element("a").attr("href", "javascript:alert(1)").child("bad"))
      .child(HtmlNode::element("script").child("alert(2)")),
  ]);
  let reg_slot = encode_postcard(&RegisterSlotProviderRequest { slot_name: "card".into(), source: SlotProviderSource::Event("render_card".into()), priority: 0 }).unwrap();
  let slot_wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_slot_provider", &reg_slot, Some(&encode_postcard(&safe_and_unsafe).unwrap()));
  let compiled_slot = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "slot-html.wasm".into(), bytes: slot_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_slot = loader.into_component(compiled_slot, ComponentOptions { inject: Inject::from_names([SERVICE_SSR]), ..Default::default() }).unwrap();
  let fiber_slot = ctx.use_component_with(comp_slot, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_slot.settle().await, FiberSnapshot::Active);
  let rendered_slot = bridge2.render_slot("card", &[]).await.unwrap();
  assert!(rendered_slot.contains(r#"<section class="card">"#), "missing safe section: {rendered_slot}");
  assert!(rendered_slot.contains(r#"<a href="https://example.test">ok</a>"#), "missing safe link: {rendered_slot}");
  assert!(rendered_slot.contains(r#"<a href="about:blank">bad</a>"#), "javascript: URL not neutralized: {rendered_slot}");
  assert!(!rendered_slot.contains("onclick") && !rendered_slot.contains("<script"), "unsafe attr/tag leaked: {rendered_slot}");
  fiber_slot.dispose().await.unwrap();

  let mut deep = HtmlNode::text("leaf");
  for _ in 0..(MAX_SLOT_HTML_DEPTH + 2) {
    deep = HtmlNode::element("div").child(deep);
  }
  let reg_deep = encode_postcard(&RegisterSlotProviderRequest { slot_name: "deep".into(), source: SlotProviderSource::Event("render_deep".into()), priority: 0 }).unwrap();
  let deep_wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_slot_provider", &reg_deep, Some(&encode_postcard(&FragmentBody::Nodes(vec![deep])).unwrap()));
  let compiled_deep = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "slot-deep.wasm".into(), bytes: deep_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_deep = loader.into_component(compiled_deep, ComponentOptions { inject: Inject::from_names([SERVICE_SSR]), ..Default::default() }).unwrap();
  let fiber_deep = ctx.use_component_with(comp_deep, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_deep.settle().await, FiberSnapshot::Active);
  assert_eq!(bridge2.render_slot("deep", &[]).await, None, "over-deep HtmlNode tree must be rejected");
  fiber_deep.dispose().await.unwrap();

  // 4. Real WASM plugin with std:template + namespace registers a namespace-scoped postcard helper, template invokes it, and plugin unload removes it.
  let reg_helper = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "badge".into(), event_name: "on_badge".into() }).unwrap();
  let helper_reply = encode_postcard(&TemplateValue::String("[WASM_BADGE]".into())).unwrap();
  let helper_wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg_helper, Some(&helper_reply));
  let compiled_helper = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "tpl-helper.wasm".into(), bytes: helper_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_helper = loader.into_component(compiled_helper, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
  let fiber_helper = ctx.use_component_with(comp_helper, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_helper.settle().await, FiberSnapshot::Active);
  assert_eq!(bridge2.template_helper_count(), 1);
  assert!(!tpl_svc.has_host_fn("badge"), "non-host plugin must not squat global helper name");
  assert!(tpl_svc.has_scoped_host_fn("acme", "badge"), "non-host plugin helper must be namespace-scoped");

  let host_caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  let props = encode_postcard(&HashMap::from([("name".to_owned(), TemplateValue::String("ada".into()))])).unwrap();
  let resp: RenderTemplateResponse = rpc_call(&rpc2, &host_caller, "render_template", &RenderTemplateRequest { template_id: "helper.cordis".into(), props }).await.unwrap();
  assert_eq!(resp.html, "<p>[WASM_BADGE]</p>");

  let helper_limits = WasmResourceLimits { max_template_helpers_per_plugin: 1, ..Default::default() };
  let plugin_caller = WasmRpcCallerContext::for_plugin(99, Arc::new(HashSet::new()), &helper_limits).with_context(ctx.clone());
  let cap_err =
    rpc_call::<_, RegisterTemplateHelperResponse>(&rpc2, &plugin_caller, "register_template_helper", &RegisterTemplateHelperRequest { helper_name: "badge".into(), event_name: "ev2".into() })
      .await
      .unwrap_err();
  assert!(cap_err.contains("capability denied") && cap_err.contains(cordis_template::TEMPLATE_SERVICE_NAME), "unexpected cap err: {cap_err}");

  fiber_helper.dispose().await.unwrap();
  assert_eq!(bridge2.template_helper_count(), 0);
  assert!(!tpl_svc.has_scoped_host_fn("acme", "badge"));
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_template_helper_capability_scoping_async_handoff_reentrancy_and_slot_framing() {
  use cordis_package_wasm::bridges::ssr::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{
    FragmentBody, HtmlNode, RegisterSlotProviderRequest, RegisterTemplateHelperRequest, RegisterTemplateHelperResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest,
    RenderTemplateResponse, SlotProviderSource, TemplateValue, UnregisterTemplateHelperRequest, UnregisterTemplateHelperResponse,
  };
  use cordis_template::TemplateService;

  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template("tenant_a/page.cordis", "<p>{greet(name)}</p>").unwrap();
  tpl_svc.register_template("tenant_a/loop.cordis", "<p>{self_loop()}</p>").unwrap();
  let _tp = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let ctx = ctx.intercept::<TemplateService>(cordis_template::TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge.clone());
  let _sp = ctx.provide_named(SERVICE_SSR, Arc::new(rpc.clone())).unwrap();

  // 1. Plugin with only std:ssr (no std:template) is denied register & unregister template helper.
  let ssr_only_limits = WasmResourceLimits::default();
  let ssr_only_caller = WasmRpcCallerContext::for_plugin(7, Arc::new(HashSet::from([SERVICE_SSR.to_owned()])), &ssr_only_limits).with_context(ctx.clone());
  let reg_denied =
    rpc_call::<_, RegisterTemplateHelperResponse>(&rpc, &ssr_only_caller, "register_template_helper", &RegisterTemplateHelperRequest { helper_name: "evil".into(), event_name: "ev".into() })
      .await
      .unwrap_err();
  assert!(reg_denied.contains("std:template") && reg_denied.contains("capability denied"), "unexpected reg_denied: {reg_denied}");
  let unreg_denied = rpc_call::<_, UnregisterTemplateHelperResponse>(&rpc, &ssr_only_caller, "unregister_template_helper", &UnregisterTemplateHelperRequest { helper_id: 1 }).await.unwrap_err();
  assert!(unreg_denied.contains("std:template") && unreg_denied.contains("capability denied"), "unexpected unreg_denied: {unreg_denied}");
  assert!(!tpl_svc.has_host_fn("evil") && !tpl_svc.has_scoped_host_fn("tenant_a", "evil"));

  // 2. Plugin with std:template succeeds, is namespace-scoped, and invoking helper from async Tokio worker succeeds without panicking.
  let loader = WasmPluginLoader::new(WasmResourceLimits::from_profile(WasmResourceProfile::Standard))
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);
  let reg_greet = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "greet".into(), event_name: "on_greet".into() }).unwrap();
  let greet_reply = encode_postcard(&TemplateValue::String("HELLO_ASYNC".into())).unwrap();
  let greet_wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg_greet, Some(&greet_reply));
  let compiled_greet = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "greet.wasm".into(), bytes: greet_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_greet = loader.into_component(compiled_greet, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
  let fiber_greet = ctx.use_component_with(comp_greet, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_greet.settle().await, FiberSnapshot::Active);
  assert!(tpl_svc.has_scoped_host_fn("tenant_a", "greet"));
  assert!(!tpl_svc.has_host_fn("greet"));

  // Render via render_template RPC (which runs on spawn_blocking with BlockingRenderGuard) succeeds on multi-thread runtime.
  let host_caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  let rpc_props = encode_postcard(&HashMap::from([("name".to_owned(), TemplateValue::String("world".into()))])).unwrap();
  let rpc_rendered: RenderTemplateResponse =
    rpc_call(&rpc, &host_caller, "render_template", &RenderTemplateRequest { template_id: "page.cordis".into(), props: rpc_props }).await.expect("render_template RPC with WASM helper must succeed");
  assert_eq!(rpc_rendered.html, "<p>HELLO_ASYNC</p>");

  // Direct sync scoped TemplateService render on an async Tokio worker without BlockingRenderGuard must fail fast without panicking.
  let scoped_tpl = ctx.get_service::<TemplateService>().unwrap();
  let props = HashMap::from([("name".to_owned(), TemplateValue::String("world".into()))]);
  let sync_err = TemplateService::call_with_cancel(&scoped_tpl, cordis_template::TemplateRequest { path: "page.cordis".into(), props }, None)
    .expect_err("direct sync render on Tokio async worker without BlockingRenderGuard must fail fast");
  assert!(sync_err.to_string().contains("Tokio async worker"), "expected Tokio async worker error, got: {sync_err}");
  fiber_greet.dispose().await.unwrap();
  assert!(!tpl_svc.has_scoped_host_fn("tenant_a", "greet"));

  // 3. Self-reentrant render_template -> plugin's own helper fails immediately (well below 5s timeout).
  let reg_loop = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "self_loop".into(), event_name: "on_loop".into() }).unwrap();
  let render_req = encode_postcard(&RenderTemplateRequest { template_id: "loop.cordis".into(), props: Vec::new() }).unwrap();
  let loop_wasm = {
    let defs = format!(
      r#"(data (i32.const 1024) "{svc}") (data (i32.const 1040) "register_template_helper") (data (i32.const 1080) "render_template") (data (i32.const 2048) "{reg}") (data (i32.const 3072) "{ren}")"#,
      svc = escape_wat_bytes(SERVICE_SSR.as_bytes()),
      reg = escape_wat_bytes(&reg_loop),
      ren = escape_wat_bytes(&render_req),
    );
    let apply = format!(
      "(call $host_call (i32.const 1024) (i32.const {svc_len}) (i32.const 1040) (i32.const 24) (i32.const 2048) (i32.const {reg_len}) (i32.const 512)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)",
      svc_len = SERVICE_SSR.len(),
      reg_len = reg_loop.len(),
    );
    let on_call = format!(
      "(call $host_call (i32.const 1024) (i32.const {svc_len}) (i32.const 1080) (i32.const 15) (i32.const 3072) (i32.const {ren_len}) (i32.const 512)) (i32.const 512)",
      svc_len = SERVICE_SSR.len(),
      ren_len = render_req.len(),
    );
    compile_plugin("self_reentrant_loop", PluginSpec { pages: 2, bump_start: 8192, host_call: true, defs: &defs, apply: &apply, on_call: &on_call, ..Default::default() })
  };
  let obs = WasmPluginObserver::new();
  let compiled_loop = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "loop.wasm".into(), bytes: loop_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_loop = loader
    .into_component(compiled_loop, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), observer: Some(obs.clone()), ..Default::default() })
    .unwrap();
  let fiber_loop = ctx.use_component_with(comp_loop, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_loop.settle().await, FiberSnapshot::Active);
  let loop_handle = obs.latest_handle().expect("loop handle");
  let t0 = std::time::Instant::now();
  let reentrant_err = loop_handle.call_service_bytes("s", "trigger", &[]).await.expect_err("self-reentrant template helper call must fail");
  let elapsed = t0.elapsed();
  assert!(reentrant_err.is_reentrant(), "expected WasmHostError::ReentrantCall from self-reentrant template helper, got: {reentrant_err:?}");
  assert!(elapsed < Duration::from_secs(2), "self-reentrant call must fail immediately, not deadlock for 5s timeout (took {elapsed:?}, err: {reentrant_err})");
  fiber_loop.dispose().await.unwrap();

  // 4. render_slot_raw / render_slot / render_fragment: strings "\x01X" and "\0" render verbatim, and FragmentEvent handles Error explicitly.
  for (slot_name, ev_name, raw_str) in [("ctrl_err", "ev_ctrl_err", "\x01X"), ("nul_str", "ev_nul_str", "\0")] {
    let reg = encode_postcard(&RegisterSlotProviderRequest { slot_name: slot_name.into(), source: SlotProviderSource::Event(ev_name.into()), priority: 0 }).unwrap();
    let wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_slot_provider", &reg, Some(&encode_postcard(&raw_str).unwrap()));
    let compiled = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: format!("{slot_name}.wasm"), bytes: wasm }, CompileOptions::default()).await.unwrap().unwrap();
    let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from_names([SERVICE_SSR]), ..Default::default() }).unwrap();
    let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(bridge.render_slot(slot_name, &[]).await.as_deref(), Some(raw_str), "string slot provider {slot_name:?} must render verbatim without FragmentBody collision");
    fiber.dispose().await.unwrap();
  }

  let reg_frag_err = encode_postcard(&RegisterSlotProviderRequest { slot_name: "err_slot".into(), source: SlotProviderSource::FragmentEvent("ev_err".into()), priority: 0 }).unwrap();
  let frag_err_wasm =
    common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_slot_provider", &reg_frag_err, Some(&encode_postcard(&FragmentBody::Error("slot-boom".into())).unwrap()));
  let compiled_fe = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "frag-err.wasm".into(), bytes: frag_err_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_fe = loader.into_component(compiled_fe, ComponentOptions { inject: Inject::from_names([SERVICE_SSR]), ..Default::default() }).unwrap();
  let fiber_fe = ctx.use_component_with(comp_fe, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_fe.settle().await, FiberSnapshot::Active);
  assert_eq!(bridge.render_slot("err_slot", &[]).await, None, "FragmentBody::Error must not render as HTML");
  let frag_resp: RenderFragmentResponse =
    rpc_call(&rpc, &WasmRpcCallerContext::host(), "render_fragment", &RenderFragmentRequest { fragment: "err_slot".into(), path: "/p".into(), props: Vec::new() }).await.unwrap();
  assert_eq!(frag_resp.body, FragmentBody::Error("slot-boom".into()), "FragmentBody::Error must be propagated explicitly by render_fragment");
  fiber_fe.dispose().await.unwrap();

  let reg_frag_nodes = encode_postcard(&RegisterSlotProviderRequest { slot_name: "nodes_slot".into(), source: SlotProviderSource::FragmentEvent("ev_nodes".into()), priority: 0 }).unwrap();
  let frag_nodes_wasm = common::build_service_calling_plugin_wasm_with_payload(
    SERVICE_SSR,
    "register_slot_provider",
    &reg_frag_nodes,
    Some(&encode_postcard(&FragmentBody::Nodes(vec![HtmlNode::element("span").child("ok")])).unwrap()),
  );
  let compiled_fn = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "frag-nodes.wasm".into(), bytes: frag_nodes_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_fn = loader.into_component(compiled_fn, ComponentOptions { inject: Inject::from_names([SERVICE_SSR]), ..Default::default() }).unwrap();
  let fiber_fn = ctx.use_component_with(comp_fn, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_fn.settle().await, FiberSnapshot::Active);
  assert_eq!(bridge.render_slot("nodes_slot", &[]).await.as_deref(), Some("<span>ok</span>"));
  fiber_fn.dispose().await.unwrap();

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "bridges")]
#[tokio::test(start_paused = true)]
async fn fs_write_stream_preserves_backend_io_error_and_releases_quota() {
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse};

  let fs = cordis_fs::Fs::new();
  let _m = fs.mount("mem:///", Arc::new(cordis_fs::MemoryFs::with_max_file_bytes(4))).unwrap();
  fs.mkdir_all(url::Url::parse("mem:///sandbox/sub/dir_target/").unwrap()).await.unwrap();
  let fs_svc = fs_rpc_service(WasmFsScope::new(fs, url::Url::parse("mem:///sandbox/").unwrap()).unwrap());
  let limits = WasmResourceLimits { max_open_http_streams: 1, ..Default::default() };
  let caller = WasmRpcCallerContext::for_plugin(201, Arc::new(HashSet::new()), &limits).with_fs_root(Some("sub".into()));

  // Case A: backend writer fails mid-stream (exceeding max_file_bytes=4) so write_stream_chunk itself
  // hits SharedSendOutcome::Closed and surfaces the real backend error without falling back to write_stream_finish.
  let opened: WriteStreamOpenResponse = rpc_call(&fs_svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "too_big.txt".into() }).await.unwrap();
  let mut chunk_err = None;
  for _ in 0..8 {
    match rpc_call::<_, WriteStreamChunkResponse>(&fs_svc, &caller, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: opened.stream_id, chunk: b"hello".to_vec() }).await {
      Ok(_) => tokio::task::yield_now().await,
      Err(err) => {
        chunk_err = Some(err);
        break;
      }
    }
  }
  let err = chunk_err.expect("write_stream_chunk must propagate backend I/O error without falling back to write_stream_finish");
  assert!(err.contains("exceeds") || err.to_ascii_lowercase().contains("limit") || err.contains("size"), "must surface backend size-limit error, got: {err}");
  assert!(!err.contains("not found"), "must surface real backend error, not 'not found': {err}");
  assert!(!err.contains("writer closed unexpectedly"), "must surface real backend error, not generic closed message: {err}");

  // Case B: quota slot (max 1) must be released after chunk failure; writing to a directory surfaces IsADirectory on finish.
  let opened2: WriteStreamOpenResponse = rpc_call(&fs_svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "dir_target".into() }).await.expect("quota slot must be released");
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  let finish_err = rpc_call::<_, ()>(&fs_svc, &caller, "write_stream_finish", &WriteStreamFinishRequest { stream_id: opened2.stream_id }).await.unwrap_err();
  assert!(finish_err.contains("IsADirectory") || finish_err.to_ascii_lowercase().contains("is a directory"), "finish must surface IsADirectory backend error, got: {finish_err}");
  assert!(!finish_err.contains("not found"), "finish must surface real backend error, not 'not found': {finish_err}");

  // Verify a normal write stream succeeds immediately (quota slot released again).
  let ok_open: WriteStreamOpenResponse =
    rpc_call(&fs_svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "ok.txt".into() }).await.expect("quota slot must be released after finish error");
  let chunk_res: WriteStreamChunkResponse = rpc_call(&fs_svc, &caller, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: ok_open.stream_id, chunk: b"data".to_vec() }).await.unwrap();
  assert_eq!(chunk_res.written, 4);
  rpc_call::<_, ()>(&fs_svc, &caller, "write_stream_finish", &WriteStreamFinishRequest { stream_id: ok_open.stream_id }).await.unwrap();
}

#[cfg(feature = "bridges")]
#[tokio::test(start_paused = true)]
async fn fs_write_stream_preserves_timeout_error_and_releases_quota_on_finish_or_dispose() {
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse};

  let fs = cordis_fs::Fs::new();
  let _m = fs.mount("mem:///", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  fs.mkdir_all(url::Url::parse("mem:///sandbox/sub/").unwrap()).await.unwrap();
  let fs_svc = fs_rpc_service(WasmFsScope::new(fs, url::Url::parse("mem:///sandbox/").unwrap()).unwrap());
  let limits = WasmResourceLimits { max_open_http_streams: 1, ..Default::default() };

  // Case A: stream times out before finish -> write_stream_finish surfaces timeout error (not "not found") and frees quota.
  let caller = WasmRpcCallerContext::for_plugin(202, Arc::new(HashSet::new()), &limits).with_fs_root(Some("sub".into()));
  let opened: WriteStreamOpenResponse = rpc_call(&fs_svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "timeout1.txt".into() }).await.unwrap();
  tokio::time::advance(Duration::from_millis(31_000)).await;
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  let err = rpc_call::<_, ()>(&fs_svc, &caller, "write_stream_finish", &WriteStreamFinishRequest { stream_id: opened.stream_id }).await.unwrap_err();
  assert!(err.contains("timed out"), "expected timeout error, got: {err}");
  assert!(!err.contains("not found"), "must not mask timeout error with 'not found': {err}");

  // Case B: stream times out and caller calls write_stream_chunk -> surfaces timeout error and frees quota.
  let opened2: WriteStreamOpenResponse =
    rpc_call(&fs_svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "timeout2.txt".into() }).await.expect("quota must be freed after timeout finish");
  tokio::time::advance(Duration::from_millis(31_000)).await;
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  let chunk_err =
    rpc_call::<_, WriteStreamChunkResponse>(&fs_svc, &caller, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: opened2.stream_id, chunk: b"late".to_vec() }).await.unwrap_err();
  assert!(chunk_err.contains("timed out"), "expected timeout error on late chunk, got: {chunk_err}");

  // Case C: stream times out and caller never calls chunk/finish/abort -> plugin fiber disposal frees quota.
  let root = Context::new();
  let child = root.extend();
  let fiber_caller = WasmRpcCallerContext::for_plugin(202, Arc::new(HashSet::new()), &limits).with_fs_root(Some("sub".into())).with_context(child.clone());
  let _opened3: WriteStreamOpenResponse =
    rpc_call(&fs_svc, &fiber_caller, "write_stream_open", &WriteStreamOpenRequest { path: "timeout3.txt".into() }).await.expect("quota must be freed after timeout chunk");
  tokio::time::advance(Duration::from_millis(31_000)).await;
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  child.fiber().dispose().await.unwrap();
  let opened4: WriteStreamOpenResponse =
    rpc_call(&fs_svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "after_dispose.txt".into() }).await.expect("fiber disposal must free timed-out stream quota");
  rpc_call::<_, ()>(&fs_svc, &caller, "write_stream_finish", &WriteStreamFinishRequest { stream_id: opened4.stream_id }).await.unwrap();
  root.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(flavor = "current_thread")]
async fn ssr_template_helper_current_thread_blocking_context_and_stack_isolation() {
  use cordis_package_wasm::bridges::ssr::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{RegisterTemplateHelperRequest, RenderTemplateRequest, RenderTemplateResponse};
  use cordis_template::{TemplateService, TemplateValue};

  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template("tenant_a/page.cordis", "<p>{greet()}</p>").unwrap();
  tpl_svc.register_template("tenant_a/slow.cordis", "<p>{host_wait()}</p>").unwrap();
  tpl_svc.register_template("tenant_a/loop.cordis", "<p>{self_loop()}</p>").unwrap();
  let entered = Arc::new(std::sync::Barrier::new(2));
  let release = Arc::new(std::sync::Barrier::new(2));
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  tpl_svc.register_host_fn("host_wait", move |_| {
    e_cl.wait();
    r_cl.wait();
    Ok(TemplateValue::String("SLOW_DONE".into()))
  });
  let _tp = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let ctx = ctx.intercept::<TemplateService>(cordis_template::TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let bridge = SsrBridge::new();
  let rpc = Arc::new(ssr_rpc_service(bridge));
  let _sp = ctx.provide_named(SERVICE_SSR, Arc::clone(&rpc)).unwrap();

  let loader = WasmPluginLoader::new(WasmResourceLimits::from_profile(WasmResourceProfile::Standard))
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);

  // Register a normal WASM template helper plugin.
  let reg_greet = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "greet".into(), event_name: "on_greet".into() }).unwrap();
  let greet_reply = encode_postcard(&TemplateValue::String("HELLO_CT".into())).unwrap();
  let greet_wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg_greet, Some(&greet_reply));
  let compiled_greet = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "greet.wasm".into(), bytes: greet_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_greet = loader.into_component(compiled_greet, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
  let fiber_greet = ctx.use_component_with(comp_greet, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_greet.settle().await, FiberSnapshot::Active);

  // 1. render_template RPC and non-Tokio OS thread render with zero active RPC renders must succeed on current_thread runtime.
  let scoped_tpl = ctx.get_service::<TemplateService>().unwrap();
  let host_caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  let rpc_res: RenderTemplateResponse = rpc_call(&rpc, &host_caller, "render_template", &RenderTemplateRequest { template_id: "page.cordis".into(), props: Vec::new() })
    .await
    .expect("render_template RPC on current_thread runtime must succeed");
  assert_eq!(rpc_res.html, "<p>HELLO_CT</p>");
  let scoped_bg = scoped_tpl.clone();
  let (tx, rx) = tokio::sync::oneshot::channel();
  std::thread::spawn(move || {
    let res = TemplateService::call_with_cancel(&scoped_bg, cordis_template::TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }, None);
    let _ = tx.send(res);
  });
  let bg_res = rx.await.unwrap().expect("non-Tokio OS thread render must succeed");
  assert_eq!(bg_res.html, "<p>HELLO_CT</p>");

  // 2. While a render_template RPC is actively running on a blocking thread, a direct synchronous
  //    scoped TemplateService render on the current_thread runtime thread must return a clean error without panicking.
  let rpc_slow = Arc::clone(&rpc);
  let slow_task =
    tokio::spawn(
      async move { rpc_call::<_, RenderTemplateResponse>(&rpc_slow, &host_caller, "render_template", &RenderTemplateRequest { template_id: "slow.cordis".into(), props: Vec::new() }).await },
    );
  // Yield until slow_task spawns its blocking thread and hits the `entered` barrier.
  let entered_wait = tokio::task::spawn_blocking({
    let entered = Arc::clone(&entered);
    move || entered.wait()
  });
  entered_wait.await.unwrap();

  let sync_err = TemplateService::call_with_cancel(&scoped_tpl, cordis_template::TemplateRequest { path: "page.cordis".into(), props: HashMap::new() }, None)
    .expect_err("sync render on current_thread runtime thread must return clean error, not panic");
  assert!(sync_err.to_string().contains("Tokio async worker"), "expected Tokio async worker error, got: {sync_err}");

  let release_wait = tokio::task::spawn_blocking({
    let release = Arc::clone(&release);
    move || release.wait()
  });
  release_wait.await.unwrap();
  let slow_resp = slow_task.await.unwrap().expect("slow RPC render must complete");
  assert_eq!(slow_resp.html, "<p>SLOW_DONE</p>");

  // 3. Concurrent plugin renders keep isolated ActivePluginStack self-reentrancy detection.
  let reg_loop = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "self_loop".into(), event_name: "on_loop".into() }).unwrap();
  let render_req = encode_postcard(&RenderTemplateRequest { template_id: "loop.cordis".into(), props: Vec::new() }).unwrap();
  let loop_wasm = {
    let defs = format!(
      r#"(data (i32.const 1024) "{svc}") (data (i32.const 1040) "register_template_helper") (data (i32.const 1080) "render_template") (data (i32.const 2048) "{reg}") (data (i32.const 3072) "{ren}")"#,
      svc = escape_wat_bytes(SERVICE_SSR.as_bytes()),
      reg = escape_wat_bytes(&reg_loop),
      ren = escape_wat_bytes(&render_req),
    );
    let apply = format!(
      "(call $host_call (i32.const 1024) (i32.const {svc_len}) (i32.const 1040) (i32.const 24) (i32.const 2048) (i32.const {reg_len}) (i32.const 512)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)",
      svc_len = SERVICE_SSR.len(),
      reg_len = reg_loop.len(),
    );
    let on_call = format!(
      "(call $host_call (i32.const 1024) (i32.const {svc_len}) (i32.const 1080) (i32.const 15) (i32.const 3072) (i32.const {ren_len}) (i32.const 512)) (i32.const 512)",
      svc_len = SERVICE_SSR.len(),
      ren_len = render_req.len(),
    );
    compile_plugin("ct_self_reentrant_loop", PluginSpec { pages: 2, bump_start: 8192, host_call: true, defs: &defs, apply: &apply, on_call: &on_call, ..Default::default() })
  };
  let obs = WasmPluginObserver::new();
  let compiled_loop = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "ct-loop.wasm".into(), bytes: loop_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_loop = loader
    .into_component(compiled_loop, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), observer: Some(obs.clone()), ..Default::default() })
    .unwrap();
  let fiber_loop = ctx.use_component_with(comp_loop, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_loop.settle().await, FiberSnapshot::Active);
  let loop_handle = obs.latest_handle().expect("loop handle");

  let host_caller2 = WasmRpcCallerContext::host().with_context(ctx.clone());
  let page_req = RenderTemplateRequest { template_id: "page.cordis".into(), props: Vec::new() };
  let (ok_render, reentrant_res) = tokio::join!(rpc_call::<_, RenderTemplateResponse>(&rpc, &host_caller2, "render_template", &page_req), loop_handle.call_service_bytes("s", "trigger", &[]));
  assert_eq!(ok_render.expect("concurrent non-reentrant render must succeed").html, "<p>HELLO_CT</p>");
  let reentrant_err = reentrant_res.expect_err("self-reentrant plugin render must fail even alongside concurrent renders");
  assert!(reentrant_err.is_reentrant(), "expected WasmHostError::ReentrantCall, got: {reentrant_err:?}");

  fiber_loop.dispose().await.unwrap();
  fiber_greet.dispose().await.unwrap();
}

#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_template_helper_namespace_isolation_and_identifier_validation() {
  use cordis_package_wasm::bridges::ssr::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{RegisterTemplateHelperRequest, RegisterTemplateHelperResponse, RenderTemplateRequest, RenderTemplateResponse, TemplateValue};
  use cordis_template::{TemplateInterceptMeta, TemplateService};

  let root_ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge.clone());
  let _tp = root_ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let _sp = root_ctx.provide_named(SERVICE_SSR, Arc::new(rpc.clone())).unwrap();

  let loader = WasmPluginLoader::new(WasmResourceLimits { max_template_helpers_per_plugin: 1, ..WasmResourceLimits::from_profile(WasmResourceProfile::Standard) })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);

  // 1. Plugins in `foo-bar`, `foo_bar`, `foo/bar`, `foo.bar`, `_foo_bar_`, and `42` each register `fmt` without collision.
  let namespaces = ["foo-bar", "foo_bar", "foo/bar", "foo.bar", "_foo_bar_", "42", "a", "a/b", "a-b", "b"];
  let mut fibers = Vec::new();
  for (idx, ns) in namespaces.iter().enumerate() {
    tpl_svc.register_template(format!("{ns}/page.cordis"), "<p>{fmt()}</p>").unwrap();
    let ns_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some((*ns).into()) });
    let ev_name = if idx % 2 == 0 { "ev:helper" } else { "ev-helper" };
    let reg = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "fmt".into(), event_name: ev_name.into() }).unwrap();
    let reply = encode_postcard(&TemplateValue::String(format!("WASM:{ns}"))).unwrap();
    let wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg, Some(&reply));
    let compiled = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: format!("ns-{idx}.wasm"), bytes: wasm }, CompileOptions::default()).await.unwrap().unwrap();
    let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
    let fiber = ns_ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert!(tpl_svc.has_scoped_host_fn(ns, "fmt"), "namespace {ns} must have scoped helper fmt");
    assert!(!tpl_svc.has_host_fn("fmt"), "non-host plugin must not register global fmt");
    fibers.push((ns, fiber));
  }

  // 2. Plugin in namespace `a` registering `b__fmt` does not block or intercept `fmt` in `a/b` or `a-b`.
  let a_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("a".into()) });
  let reg_squat = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "b__fmt".into(), event_name: "ev:squat".into() }).unwrap();
  let squat_reply = encode_postcard(&TemplateValue::String("SQUAT".into())).unwrap();
  let squat_wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg_squat, Some(&squat_reply));
  let compiled_squat = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "squat.wasm".into(), bytes: squat_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_squat = loader.into_component(compiled_squat, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
  let fiber_squat = a_ctx.use_component_with(comp_squat, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_squat.settle().await, FiberSnapshot::Active);
  assert!(tpl_svc.has_scoped_host_fn("a", "b__fmt"));

  // Plugin in namespace `b` registers `only_b`; template in namespace `a` cannot invoke it.
  let b_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("b".into()) });
  let reg_only_b = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "only_b".into(), event_name: "ev:only_b".into() }).unwrap();
  let only_b_wasm =
    common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg_only_b, Some(&encode_postcard(&TemplateValue::String("B_ONLY".into())).unwrap()));
  let compiled_ob = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "only_b.wasm".into(), bytes: only_b_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_ob = loader.into_component(compiled_ob, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
  let fiber_ob = b_ctx.use_component_with(comp_ob, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_ob.settle().await, FiberSnapshot::Active);
  tpl_svc.register_template("a/cross.cordis", "<p>{only_b()}</p>").unwrap();

  // Render in every namespace and verify exact isolation.
  for ns in namespaces {
    let ns_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some((*ns).into()) });
    let caller = WasmRpcCallerContext::host().with_context(ns_ctx);
    let resp: RenderTemplateResponse = rpc_call(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "page.cordis".into(), props: Vec::new() }).await.unwrap();
    assert_eq!(resp.html, format!("<p>WASM:{ns}</p>"));
  }
  let a_caller = WasmRpcCallerContext::host().with_context(a_ctx.clone());
  let cross_err = rpc_call::<_, RenderTemplateResponse>(&rpc, &a_caller, "render_template", &RenderTemplateRequest { template_id: "cross.cordis".into(), props: Vec::new() }).await.unwrap_err();
  assert!(cross_err.contains("template eval error") || cross_err.contains("unknown host function"), "unexpected cross-namespace error: {cross_err}");

  // 3. Invalid helper names (`-`, `:`, leading digits, reserved keywords, empty, over-long) are rejected without consuming quota.
  let helper_limits = WasmResourceLimits { max_template_helpers_per_plugin: 1, ..Default::default() };
  let val_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("val_ns".into()) });
  let plugin_caller =
    WasmRpcCallerContext::for_plugin(777, Arc::new(HashSet::from([SERVICE_SSR.to_owned(), cordis_template::TEMPLATE_SERVICE_NAME.to_owned()])), &helper_limits).with_context(val_ctx.clone());
  let long_name = "a".repeat(129);
  for bad in ["bad-name", "bad:name", "42fmt", "true", "false", "null", "props", "", long_name.as_str()] {
    let err = rpc_call::<_, RegisterTemplateHelperResponse>(&rpc, &plugin_caller, "register_template_helper", &RegisterTemplateHelperRequest { helper_name: bad.into(), event_name: "ev:ok".into() })
      .await
      .unwrap_err();
    assert!(err.contains("invalid template helper name"), "expected invalid helper name error for {bad:?}, got: {err}");
  }
  // Still zero helpers consumed by validation failures; a real plugin with `ev:helper` succeeds with limit=1.
  let reg_val = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "_valid_1".into(), event_name: "ev:helper-1".into() }).unwrap();
  let val_wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg_val, Some(&encode_postcard(&TemplateValue::String("VAL_OK".into())).unwrap()));
  let compiled_val = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "val.wasm".into(), bytes: val_wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp_val = loader.into_component(compiled_val, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
  let fiber_val = val_ctx.use_component_with(comp_val, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_val.settle().await, FiberSnapshot::Active);
  assert!(tpl_svc.has_scoped_host_fn("val_ns", "_valid_1"));

  // 4. Unloading plugins removes all scoped helpers and drops empty namespace maps.
  fiber_val.dispose().await.unwrap();
  fiber_ob.dispose().await.unwrap();
  fiber_squat.dispose().await.unwrap();
  for (ns, fiber) in fibers {
    fiber.dispose().await.unwrap();
    assert!(!tpl_svc.has_scoped_host_fn(ns, "fmt"), "namespace {ns} helper must be removed on unload");
  }
  assert!(!tpl_svc.has_scoped_host_fn("val_ns", "_valid_1"));
  assert!(!tpl_svc.has_scoped_host_fn("a", "b__fmt"));
  assert!(!tpl_svc.has_scoped_host_fn("b", "only_b"));
  assert_eq!(bridge.template_helper_count(), 0);
  root_ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "bridge-server", feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_template_helper_executes_on_live_ntex_http_route_without_deadlock() {
  use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{RegisterTemplateHelperRequest, TemplateValue};
  use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginConfig, WasmPluginLoader, WasmResourceLimits, WasmResourceProfile, WasmTrustPolicy};
  use cordis_server::{Server, ServerConfig};
  use cordis_template::{TemplateInterceptMeta, TemplateService, mount_template_route};
  use std::collections::HashMap;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let root_ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge.clone());
  let _tp = root_ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let _sp = root_ctx.provide_named(SERVICE_SSR, Arc::new(rpc)).unwrap();

  let server = Server::start(&root_ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..Default::default() }).await.expect("start live ntex server");
  let port = server.port();

  let loader = WasmPluginLoader::new(WasmResourceLimits::from_profile(WasmResourceProfile::Standard))
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);

  let ns_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("live".into()) });
  let reg = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "wasm_banner".into(), event_name: "ev:banner".into() }).unwrap();
  let reply = encode_postcard(&TemplateValue::String("LIVE_NTEX_WASM_OK".into())).unwrap();
  let wasm = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg, Some(&reply));
  let compiled = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "ntex-helper.wasm".into(), bytes: wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() }).unwrap();
  let fiber = ns_ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  tpl_svc.register_template("live/live_ntex.cordis", "<section>{wasm_banner()}</section>").unwrap();
  let _route = mount_template_route(&ns_ctx, "/live-wasm-helper", "live_ntex.cordis", |_| HashMap::new()).expect("mount template route");

  // Issue 4 concurrent live HTTP requests over TCP to exercise ntex current-thread workers without starving Tokio workers.
  let mut req_tasks = Vec::new();
  for _ in 0..4 {
    req_tasks.push(tokio::spawn(async move {
      let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect live ntex server");
      stream.write_all(b"GET /live-wasm-helper HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await.unwrap();
      let mut resp = Vec::new();
      stream.read_to_end(&mut resp).await.unwrap();
      String::from_utf8(resp).unwrap()
    }));
  }
  for task in req_tasks {
    let raw_resp = tokio::time::timeout(Duration::from_secs(5), task).await.expect("live ntex HTTP route must not hang").unwrap();
    assert!(raw_resp.starts_with("HTTP/1.1 200 OK"), "expected 200 OK from live ntex route, got: {raw_resp}");
    assert!(raw_resp.contains("<section>LIVE_NTEX_WASM_OK</section>"), "expected WASM helper output in ntex HTTP body, got: {raw_resp}");
  }

  fiber.dispose().await.unwrap();
  root_ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_bridge_template_helpers_do_not_collide_across_template_service_instances() {
  use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{RegisterTemplateHelperRequest, RenderTemplateRequest, RenderTemplateResponse, TemplateValue};
  use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginConfig, WasmPluginLoader, WasmResourceLimits, WasmResourceProfile, WasmTrustPolicy};
  use cordis_template::{TemplateInterceptMeta, TemplateService};

  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge.clone());
  let loader = WasmPluginLoader::new(WasmResourceLimits::from_profile(WasmResourceProfile::Standard))
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);

  // Two distinct TemplateService instances sharing a single SsrBridge.
  let ctx_a = Context::new();
  let tpl_a = Arc::new(TemplateService::new());
  let _pa = ctx_a.provide(Arc::clone(&tpl_a)).unwrap();
  let _sa = ctx_a.provide_named(SERVICE_SSR, Arc::new(rpc.clone())).unwrap();
  tpl_a.register_template("shared_ns/view.cordis", "<p>{badge()}</p>").unwrap();

  let ctx_b = Context::new();
  let tpl_b = Arc::new(TemplateService::new());
  let _pb = ctx_b.provide(Arc::clone(&tpl_b)).unwrap();
  let _sb = ctx_b.provide_named(SERVICE_SSR, Arc::new(rpc.clone())).unwrap();
  tpl_b.register_template("shared_ns/view.cordis", "<p>{badge()}</p>").unwrap();

  let reg = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "badge".into(), event_name: "ev:badge".into() }).unwrap();
  let wasm_a = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg, Some(&encode_postcard(&TemplateValue::String("FROM_A".into())).unwrap()));
  let wasm_b = common::build_service_calling_plugin_wasm_with_payload(SERVICE_SSR, "register_template_helper", &reg, Some(&encode_postcard(&TemplateValue::String("FROM_B".into())).unwrap()));

  let comp_a = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "tpl-a.wasm".into(), bytes: wasm_a }, CompileOptions::default()).await.unwrap().unwrap(),
      ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() },
    )
    .unwrap();
  let comp_b = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "tpl-b.wasm".into(), bytes: wasm_b }, CompileOptions::default()).await.unwrap().unwrap(),
      ComponentOptions { inject: Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]), ..Default::default() },
    )
    .unwrap();

  let ns_a = ctx_a.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("shared_ns".into()) });
  let ns_b = ctx_b.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("shared_ns".into()) });
  let fiber_a = ns_a.use_component_with(comp_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let fiber_b = ns_b.use_component_with(comp_b, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  assert!(tpl_a.has_scoped_host_fn("shared_ns", "badge"), "tpl_a must have scoped helper");
  assert!(tpl_b.has_scoped_host_fn("shared_ns", "badge"), "tpl_b must have scoped helper without colliding with tpl_a");
  assert_eq!(bridge.template_helper_count(), 2, "both TemplateService registrations must coexist in SsrBridge");

  let resp_a: RenderTemplateResponse =
    rpc_call(&rpc, &WasmRpcCallerContext::host().with_context(ns_a.clone()), "render_template", &RenderTemplateRequest { template_id: "view.cordis".into(), props: Vec::new() }).await.unwrap();
  let resp_b: RenderTemplateResponse =
    rpc_call(&rpc, &WasmRpcCallerContext::host().with_context(ns_b.clone()), "render_template", &RenderTemplateRequest { template_id: "view.cordis".into(), props: Vec::new() }).await.unwrap();
  assert_eq!(resp_a.html, "<p>FROM_A</p>");
  assert_eq!(resp_b.html, "<p>FROM_B</p>");

  // Disposing fiber_a must remove only tpl_a's helper while leaving tpl_b's helper functional.
  fiber_a.dispose().await.unwrap();
  assert!(!tpl_a.has_scoped_host_fn("shared_ns", "badge"));
  assert!(tpl_b.has_scoped_host_fn("shared_ns", "badge"));
  assert_eq!(bridge.template_helper_count(), 1);

  let resp_b_after: RenderTemplateResponse =
    rpc_call(&rpc, &WasmRpcCallerContext::host().with_context(ns_b.clone()), "render_template", &RenderTemplateRequest { template_id: "view.cordis".into(), props: Vec::new() }).await.unwrap();
  assert_eq!(resp_b_after.html, "<p>FROM_B</p>");

  fiber_b.dispose().await.unwrap();
  assert_eq!(bridge.template_helper_count(), 0);
  ctx_a.fiber().dispose().await.unwrap();
  ctx_b.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test]
async fn ssr_render_template_propagates_csp_nonce_per_request_and_disabled() {
  use cordis_package_wasm::WasmRpcCallerContext;
  use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::ssr::{RenderTemplateRequest, RenderTemplateResponse};
  use cordis_ssr::{NoncePolicy, RenderOptions};
  use cordis_template::{TemplateConfig, TemplateService};

  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge);

  // 1. NoncePolicy::PerRequest (default): each render_template call produces a distinct CSP nonce matching HTML.
  let ctx_per_req = Context::new();
  let tpl_per_req = Arc::new(TemplateService::new());
  let _p1 = ctx_per_req.provide(Arc::clone(&tpl_per_req)).unwrap();
  tpl_per_req.register_template("nonce_page.cordis", "<script>window.__ok=1;</script><p>hi</p>").unwrap();

  let r1: RenderTemplateResponse =
    rpc_call(&rpc, &WasmRpcCallerContext::host().with_context(ctx_per_req.clone()), "render_template", &RenderTemplateRequest { template_id: "nonce_page.cordis".into(), props: Vec::new() })
      .await
      .unwrap();
  let r2: RenderTemplateResponse =
    rpc_call(&rpc, &WasmRpcCallerContext::host().with_context(ctx_per_req.clone()), "render_template", &RenderTemplateRequest { template_id: "nonce_page.cordis".into(), props: Vec::new() })
      .await
      .unwrap();
  let n1 = r1.nonce.as_deref().expect("PerRequest policy must return Some(nonce)");
  let n2 = r2.nonce.as_deref().expect("PerRequest policy must return Some(nonce) on second render");
  assert_ne!(n1, n2, "consecutive renders must generate distinct per-request CSP nonces");
  assert!(r1.html.contains(&format!("nonce=\"{n1}\"")), "rendered HTML must embed matching nonce {n1}, got: {}", r1.html);
  assert!(r2.html.contains(&format!("nonce=\"{n2}\"")), "rendered HTML must embed matching nonce {n2}, got: {}", r2.html);
  ctx_per_req.fiber().dispose().await.unwrap();

  // 2. NoncePolicy::Disabled: render_template returns nonce: None.
  let ctx_disabled = Context::new();
  let tpl_disabled = Arc::new(TemplateService::with_config(TemplateConfig { render_options: RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled), ..Default::default() }));
  let _p2 = ctx_disabled.provide(Arc::clone(&tpl_disabled)).unwrap();
  tpl_disabled.register_template("plain.cordis", "<p>no nonce</p>").unwrap();

  let r_disabled: RenderTemplateResponse =
    rpc_call(&rpc, &WasmRpcCallerContext::host().with_context(ctx_disabled.clone()), "render_template", &RenderTemplateRequest { template_id: "plain.cordis".into(), props: Vec::new() })
      .await
      .unwrap();
  assert_eq!(r_disabled.nonce, None, "Disabled nonce policy must return nonce: None");
  assert_eq!(r_disabled.html, "<p>no nonce</p>");
  ctx_disabled.fiber().dispose().await.unwrap();
}
