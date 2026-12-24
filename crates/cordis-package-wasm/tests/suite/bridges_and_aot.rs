use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, PluginSpec, TempDir, build_plugin, compile_plugin, escape_wat_bytes};
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_integrity::MlDsa65Keypair;
use cordis_package_wasm::wire::services::ssr::TemplateValue;
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, TrustStore, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
  WasmRpcService, WasmSource, WasmTrustPolicy, encode_wasm_envelope, sign_wasm_artifact,
};
use std::collections::HashMap;
use std::sync::Arc;

fn build_rpc_caller_plugin_wasm(service: &str, method: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}") (data (i32.const 192) "{}")"#, escape_wat_bytes(service.as_bytes()), escape_wat_bytes(method.as_bytes()));
  let on_call = format!(
    "(call $host_call (i32.const 64) (i32.const {}) (i32.const 192) (i32.const {}) (local.get $payload_ptr) (local.get $payload_len) (i32.const 512)) (i32.const 512)",
    service.len(),
    method.len()
  );
  compile_plugin("rpc caller", PluginSpec { host_call: true, defs: &defs, on_call: &on_call, ..Default::default() })
}

// ---------------------------------------------------------------------------
// 1. Trust & capability ceiling policies
// ---------------------------------------------------------------------------

#[tokio::test]
async fn detached_and_sidecar_signed_manifests_preserve_trust_gated_passthrough_capabilities() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let key_id = trust.insert(kp.public_key().clone()).unwrap();

  let svc_name = "trusted_backend";
  let wasm = build_rpc_caller_plugin_wasm(svc_name, "ping");
  let manifest = WasmPluginManifest::new("signed-plugin").with_inject([svc_name]).with_allowed_events(["evt:ok"]);

  // Detached envelope binds both the WASM bytes and the policy-bearing manifest.
  let bound_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some(manifest.name.clone()), Some(&manifest)).unwrap();
  assert!(bound_env.body.manifest_digest.is_some());

  let loader =
    WasmPluginLoader::with_defaults().unwrap().with_trust_store(trust).with_trust_policy(WasmTrustPolicy::Strict).with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough {
      // Untrusted fallback denies everything; trusted plugins must bypass this via verified signature!
      fallback: WasmCapabilitySet::default(),
    });

  // Case A: In-memory detached signature (`CompileOptions::with_envelope`).
  let compiled_detached = loader
    .compile(WasmSource::Bytes { name: manifest.name.clone(), bytes: wasm.clone() }, CompileOptions { envelope: Some(bound_env.clone()), manifest: Some(manifest.clone()), skip_if_digest: None })
    .await
    .expect("detached-signed manifest compile must succeed")
    .expect("compile returns Some");
  assert_eq!(compiled_detached.signer_key_id(), Some(key_id));

  let ctx = Context::new();
  let _disp = ctx.provide_named(svc_name, Arc::new(WasmRpcService::new(svc_name, |_m, _p| Box::pin(async { Ok(b"pong".to_vec()) })))).unwrap();
  let observer = WasmPluginObserver::new();
  let comp_detached = loader
    .into_component(compiled_detached, ComponentOptions { inject: Inject::from_names([svc_name]), manifest: Some(manifest.clone()), observer: Some(observer.clone()) })
    .expect("into_component must preserve verified detached signature under Strict + TrustGatedPassthrough");

  let fiber = ctx.components().use_component_with(comp_detached, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");
  let out = handle.call_service("self", "run", Vec::new()).await.expect("trusted detached plugin must be allowed to call injected service");
  assert_eq!(out, b"pong");
  fiber.dispose().await.unwrap();

  // Case B: Sidecar `.wasm.sig` file binding the policy-bearing manifest.
  let dir = TempDir::new("sidecar-trust-gated");
  let wasm_path = dir.join("signed-plugin.wasm");
  let sig_path = dir.join("signed-plugin.wasm.sig");
  std::fs::write(&wasm_path, &wasm).unwrap();
  std::fs::write(&sig_path, encode_wasm_envelope(&bound_env).unwrap()).unwrap();

  let compiled_sidecar = loader
    .compile(WasmSource::File(wasm_path), CompileOptions { envelope: None, manifest: Some(manifest.clone()), skip_if_digest: None })
    .await
    .expect("sidecar-signed manifest compile must succeed")
    .expect("compile returns Some");
  assert_eq!(compiled_sidecar.signer_key_id(), Some(key_id));

  let observer_b = WasmPluginObserver::new();
  let comp_sidecar = loader
    .into_component(compiled_sidecar, ComponentOptions { inject: Inject::from_names([svc_name]), manifest: Some(manifest.clone()), observer: Some(observer_b.clone()) })
    .expect("into_component must preserve verified sidecar signature under Strict + TrustGatedPassthrough");

  let fiber_b = ctx.components().use_component_with(comp_sidecar, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);
  let handle_b = observer_b.latest_handle().expect("handle_b");
  let out_b = handle_b.call_service("self", "run", Vec::new()).await.expect("trusted sidecar plugin must be allowed to call injected service");
  assert_eq!(out_b, b"pong");
  fiber_b.dispose().await.unwrap();
}

fn build_event_emitter_plugin_wasm(topic: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 64) "{}")"#, escape_wat_bytes(topic.as_bytes()));
  let on_call = format!(
    r#"(call $host_emit (i32.const 64) (i32.const {len}) (i32.const 0) (i32.const 0) (i32.const 512))
      (if (i32.eq (i32.load8_u (i32.const 512)) (i32.const 0)) (then
        (i32.store (i32.const 600) (i32.const 0))
        (i32.store (i32.const 604) (i32.const 0))
        (i32.store (i32.const 608) (i32.const 0))
        (return (i32.const 600))
      ))
      (i32.const 512)"#,
    len = topic.len(),
  );
  compile_plugin("event emitter", PluginSpec { host_emit: true, defs: &defs, on_call: &on_call, ..Default::default() })
}

#[tokio::test]
async fn manifestless_plugin_receives_per_plugin_capability_ceiling_at_runtime() {
  let topic = "evt:per_plugin_ok";
  let wasm = build_event_emitter_plugin_wasm(topic);

  let mut ceilings = HashMap::new();
  ceilings.insert("allowed-plugin".to_owned(), WasmCapabilitySet::default().with_allowed_events([topic]));

  let loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::PerPlugin { default: WasmCapabilitySet::default(), ceilings: Arc::new(ceilings) });

  let ctx = Context::new();

  // Named plugin configured in `ceilings` gets its configured capability set even without a manifest.
  let compiled_allowed = loader.compile(WasmSource::Bytes { name: "allowed-plugin".into(), bytes: wasm.clone() }, CompileOptions::default()).await.unwrap().unwrap();
  let obs_a = WasmPluginObserver::new();
  let comp_a = loader.into_component(compiled_allowed, ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(obs_a.clone()) }).unwrap();
  let fiber_a = ctx.components().use_component_with(comp_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  let res_a = obs_a.latest_handle().unwrap().call_service("self", "emit", Vec::new()).await.expect("per-plugin ceiling must grant allowed_events to manifest-less plugin");
  assert!(res_a.is_empty());
  fiber_a.dispose().await.unwrap();

  // Unlisted plugin falls back to `default` (deny-all) and is denied at runtime.
  let compiled_other = loader.compile(WasmSource::Bytes { name: "other-plugin".into(), bytes: wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let obs_b = WasmPluginObserver::new();
  let comp_b = loader.into_component(compiled_other, ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(obs_b.clone()) }).unwrap();
  let fiber_b = ctx.components().use_component_with(comp_b, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);
  let err_b = obs_b.latest_handle().unwrap().call_service("self", "emit", Vec::new()).await.expect_err("unlisted manifest-less plugin must fall back to default deny-all ceiling");
  assert!(err_b.to_string().contains("not permitted") || err_b.to_string().contains("denied"), "unexpected error: {err_b}");
  fiber_b.dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// 2. Wire TemplateValue serde_json serialization
// ---------------------------------------------------------------------------

#[test]
fn template_value_to_json_string_uses_valid_json_escaping() {
  let val = TemplateValue::Map(std::collections::BTreeMap::from([
    ("escaped".to_owned(), TemplateValue::String("a\"b\\c\n\r\t\x08\x0c\x01".to_owned())),
    ("int".to_owned(), TemplateValue::Int(-42)),
    ("float".to_owned(), TemplateValue::Float(1.5)),
    ("nan".to_owned(), TemplateValue::Float(f64::NAN)),
    ("flag".to_owned(), TemplateValue::Bool(true)),
    ("arr".to_owned(), TemplateValue::List(vec![TemplateValue::Null, TemplateValue::Int(7)])),
  ]));
  let json = val.to_json_string();
  let parsed: serde_json::Value = serde_json::from_str(&json).expect("to_json_string must emit valid JSON");
  assert_eq!(parsed["escaped"], serde_json::Value::String("a\"b\\c\n\r\t\x08\x0c\x01".to_owned()));
  assert_eq!(parsed["int"], serde_json::json!(-42));
  assert_eq!(parsed["float"], serde_json::json!(1.5));
  assert_eq!(parsed["nan"], serde_json::Value::Null);
  assert_eq!(parsed["flag"], serde_json::json!(true));
  assert_eq!(parsed["arr"], serde_json::json!([null, 7]));
}

// ---------------------------------------------------------------------------
// 4. Bridge tests: KV zero-copy reads, server route validation & streaming affinity,
//    and outbound HTTP streaming download byte-cap enforcement
// ---------------------------------------------------------------------------

#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_store_get_shared_avoids_value_clone_and_rpc_roundtrips() {
  use cordis_package_wasm::bridges::{KvStore, kv_rpc_service};
  use cordis_package_wasm::wire::services::kv::{KvGetRequest, KvGetResponse, KvSetRequest};
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard, encode_postcard};

  let store = KvStore::new();
  store.set("cache".into(), "k1".into(), b"large-shared-value".to_vec(), None).unwrap();

  let a = store.get_shared("cache", "k1").expect("first shared read");
  let b = store.get_shared("cache", "k1").expect("second shared read");
  assert!(Arc::ptr_eq(&a, &b), "get_shared must return the same Arc allocation without cloning bytes");
  assert_eq!(&*a, b"large-shared-value");

  let svc = kv_rpc_service(store);
  let caller = WasmRpcCallerContext::host();
  let set_req = encode_postcard(&KvSetRequest { store: "cache".into(), key: "k2".into(), value: b"rpc-val".to_vec() }).unwrap();
  svc.call_with_context(&caller, "set", set_req).await.expect("kv set");

  let get_req = encode_postcard(&KvGetRequest { store: "cache".into(), key: "k2".into() }).unwrap();
  let raw = svc.call_with_context(&caller, "get", get_req).await.expect("kv get");
  let resp: KvGetResponse = decode_postcard(&raw).expect("decode borrowed KvGetResponse");
  assert_eq!(resp.value.as_deref(), Some(b"rpc-val".as_slice()));
}

#[cfg(feature = "bridge-server")]
#[tokio::test]
async fn server_route_validation_blocks_reserved_prefix_bypass_attempts() {
  use cordis_package_wasm::bridges::{ServerRouteRegistry, server_rpc_service};
  use cordis_package_wasm::wire::services::server::{RegisterRouteRequest, RegisterRouteResponse};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};
  use std::collections::HashSet;

  let registry = ServerRouteRegistry::new().with_reserved_route_prefixes(["/hmr", "/admin/internal"]);
  let svc = server_rpc_service(registry);
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default());

  let register = |path: &str| {
    let req = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: path.into(), event_name: "handler".into() }).unwrap();
    let svc = &svc;
    let caller = &caller;
    async move { svc.call_with_context(caller, "register_route", req).await }
  };

  let bypass_paths = [
    "/hmr", "/hmr/", "/hmr/events", "//hmr", "///hmr/ws", "/HMR/events", " /hmr", "/hmr ", "/hmr\t/ws", "/./hmr", "/foo/../hmr", "/%2e/hmr", "/%2E%2E/hmr", "/%2fhmr", "/%5chmr", "/*", "/*rest",
    "/:any", "/:any/events", "/admin/internal", "/admin/:section", "/admin/*rest",
  ];
  for bad in bypass_paths {
    assert!(register(bad).await.is_err(), "expected reserved-prefix bypass path {bad:?} to be rejected");
  }

  let safe_paths = ["/", "/api/hello", "/api/:id", "/api/*rest", "/hmr-status", "/admin/public"];
  for ok in safe_paths {
    let raw = register(ok).await.unwrap_or_else(|e| panic!("expected safe route {ok:?} to succeed, got {e}"));
    let resp: RegisterRouteResponse = decode_postcard(&raw).expect("decode RegisterRouteResponse");
    assert!(resp.route_id > 0);
  }
}

#[cfg(feature = "bridge-server")]
#[tokio::test]
async fn pooled_streaming_route_preserves_instance_affinity_across_concurrent_requests() {
  use cordis_package_wasm::bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SERVER;
  use cordis_package_wasm::wire::services::server::{HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse, RegisterRouteRequest};
  use cordis_package_wasm::{WasmResourceLimits, encode_postcard};
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
  use futures_util::StreamExt;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;
  use tokio::sync::Notify;

  // Pre-encode exact postcard responses for stream_id 1 and stream_id 2.
  let open_resp_1 = encode_postcard(&HttpStreamRouteResponse { status: 200, status_text: "OK".into(), headers: vec![], stream_id: 1, initial_chunk: b"init1-".to_vec(), eof: false }).unwrap();
  let open_resp_2 = encode_postcard(&HttpStreamRouteResponse { status: 200, status_text: "OK".into(), headers: vec![], stream_id: 2, initial_chunk: b"init2-".to_vec(), eof: false }).unwrap();
  let chunk_resp_1 = encode_postcard(&HttpStreamChunkResponse { chunk: b"mid1-".to_vec(), eof: false }).unwrap();
  let chunk_resp_2 = encode_postcard(&HttpStreamChunkResponse { chunk: b"mid2-".to_vec(), eof: false }).unwrap();
  let eof_resp_1 = encode_postcard(&HttpStreamChunkResponse { chunk: b"end1".to_vec(), eof: true }).unwrap();
  let eof_resp_2 = encode_postcard(&HttpStreamChunkResponse { chunk: b"end2".to_vec(), eof: true }).unwrap();
  let close_resp = encode_postcard(&HttpStreamRouteCloseResponse { closed: true }).unwrap();
  let reg_req = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/stream".into(), event_name: "open_stream".into() }).unwrap();

  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 8192))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
    (global $active_stream (mut i32) (i32.const 0))
    (global $stage (mut i32) (i32.const 0))

    (data (i32.const 64) "server")
    (data (i32.const 80) "register_streaming_route")
    (data (i32.const 128) "stream_gate")
    (data (i32.const 160) "open")
    (data (i32.const 176) "close")
    (data (i32.const 200) "wrong instance affinity")

    (data (i32.const 1024) "{reg_req_b}")
    (data (i32.const 1280) "{open1_b}")
    (data (i32.const 1536) "{open2_b}")
    (data (i32.const 1792) "{chunk1_b}")
    (data (i32.const 2048) "{chunk2_b}")
    (data (i32.const 2304) "{eof1_b}")
    (data (i32.const 2560) "{eof2_b}")
    (data (i32.const 2816) "{close_b}")

    (func (export "apply") (param i32 i32) (result i32)
      ;; Register the streaming route on startup (deduplicated across pooled instances).
      (call $host_call (i32.const 64) (i32.const 6) (i32.const 80) (i32.const 24) (i32.const 1024) (i32.const {reg_req_len}) (i32.const 320))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param $svc_ptr i32) (param $svc_len i32) (param $meth_ptr i32) (param $meth_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (local $m0 i32)
      (local $id i32)
      (local $ret_ptr i32)
      (local $ret_len i32)
      (local.set $m0 (i32.load8_u (local.get $meth_ptr)))

      ;; 'o' (111) = "open_stream"
      (if (i32.eq (local.get $m0) (i32.const 111)) (then
        (call $host_call (i32.const 128) (i32.const 11) (i32.const 160) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 384))
        ;; Result Ok(list<u8>) at 384: [tag=0 @ 384, ptr @ 388, len @ 392]
        (local.set $id (i32.load8_u (i32.load (i32.const 388))))
        (global.set $active_stream (local.get $id))
        (global.set $stage (i32.const 0))
        (if (i32.eq (local.get $id) (i32.const 1)) (then
          (local.set $ret_ptr (i32.const 1280))
          (local.set $ret_len (i32.const {open1_len}))
        ) (else
          (local.set $ret_ptr (i32.const 1536))
          (local.set $ret_len (i32.const {open2_len}))
        ))
        (i32.store (i32.const 512) (i32.const 0))
        (i32.store (i32.const 516) (local.get $ret_ptr))
        (i32.store (i32.const 520) (local.get $ret_len))
        (return (i32.const 512))
      ))

      ;; Both "__cordis_stream_chunk" (len 21) and "__cordis_stream_close" (len 21) carry stream_id as first byte.
      (local.set $id (i32.load8_u (local.get $payload_ptr)))
      (if (i32.ne (local.get $id) (global.get $active_stream)) (then
        (i32.store (i32.const 512) (i32.const 1))
        (i32.store (i32.const 516) (i32.const 200))
        (i32.store (i32.const 520) (i32.const 23))
        (return (i32.const 512))
      ))

      ;; Byte 8 is 'h' (104) for "stream_chunk" vs 'l' (108) for "stream_close".
      (if (i32.eq (i32.load8_u (i32.add (local.get $meth_ptr) (i32.const 8))) (i32.const 104)) (then
        (if (i32.eq (global.get $stage) (i32.const 0)) (then
          (global.set $stage (i32.const 1))
          (if (i32.eq (local.get $id) (i32.const 1)) (then
            (local.set $ret_ptr (i32.const 1792))
            (local.set $ret_len (i32.const {chunk1_len}))
          ) (else
            (local.set $ret_ptr (i32.const 2048))
            (local.set $ret_len (i32.const {chunk2_len}))
          ))
        ) (else
          (if (i32.eq (local.get $id) (i32.const 1)) (then
            (local.set $ret_ptr (i32.const 2304))
            (local.set $ret_len (i32.const {eof1_len}))
          ) (else
            (local.set $ret_ptr (i32.const 2560))
            (local.set $ret_len (i32.const {eof2_len}))
          ))
        ))
        (i32.store (i32.const 512) (i32.const 0))
        (i32.store (i32.const 516) (local.get $ret_ptr))
        (i32.store (i32.const 520) (local.get $ret_len))
        (return (i32.const 512))
      ))

      ;; "__cordis_stream_close"
      (i32.store8 (i32.const 448) (local.get $id))
      (call $host_call (i32.const 128) (i32.const 11) (i32.const 176) (i32.const 5) (i32.const 448) (i32.const 1) (i32.const 384))
      (i32.store (i32.const 512) (i32.const 0))
      (i32.store (i32.const 516) (i32.const 2816))
      (i32.store (i32.const 520) (i32.const {close_len}))
      (i32.const 512)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
    (export "memory" (memory $memory))
    (export "host_call" (func $core_host_call))
  ))))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#,
    reg_req_b = escape_wat_bytes(&reg_req),
    reg_req_len = reg_req.len(),
    open1_b = escape_wat_bytes(&open_resp_1),
    open1_len = open_resp_1.len(),
    open2_b = escape_wat_bytes(&open_resp_2),
    open2_len = open_resp_2.len(),
    chunk1_b = escape_wat_bytes(&chunk_resp_1),
    chunk1_len = chunk_resp_1.len(),
    chunk2_b = escape_wat_bytes(&chunk_resp_2),
    chunk2_len = chunk_resp_2.len(),
    eof1_b = escape_wat_bytes(&eof_resp_1),
    eof1_len = eof_resp_1.len(),
    eof2_b = escape_wat_bytes(&eof_resp_2),
    eof2_len = eof_resp_2.len(),
    close_b = escape_wat_bytes(&close_resp),
    close_len = close_resp.len(),
  );
  let wasm = wat::parse_str(&wat).expect("parse streaming affinity wat");

  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let registry = ServerRouteRegistry::new();
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach bridge");
  let _srv_disp = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry))).unwrap();

  let open_counter = Arc::new(AtomicUsize::new(0));
  let both_open = Arc::new(Notify::new());
  let release_open = Arc::new(Notify::new());
  let closed_ids = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
  let close_notify = Arc::new(Notify::new());

  let oc = Arc::clone(&open_counter);
  let bo = Arc::clone(&both_open);
  let ro = Arc::clone(&release_open);
  let ci = Arc::clone(&closed_ids);
  let cn = Arc::clone(&close_notify);
  let _gate_disp = ctx
    .provide_named(
      "stream_gate",
      Arc::new(WasmRpcService::new("stream_gate", move |method, payload| {
        let oc = Arc::clone(&oc);
        let bo = Arc::clone(&bo);
        let ro = Arc::clone(&ro);
        let ci = Arc::clone(&ci);
        let cn = Arc::clone(&cn);
        let method = method.to_owned();
        let payload = payload.to_vec();
        Box::pin(async move {
          if method == "open" {
            let n = oc.fetch_add(1, Ordering::AcqRel) + 1;
            if n <= 2 {
              let wait = ro.notified();
              tokio::pin!(wait);
              wait.as_mut().enable();
              bo.notify_waiters();
              wait.await;
              Ok(vec![n as u8])
            } else {
              Ok(vec![1u8])
            }
          } else if method == "close" {
            if let Some(&id) = payload.first() {
              ci.lock().unwrap().push(id);
              cn.notify_waiters();
            }
            Ok(Vec::new())
          } else {
            Err(format!("unknown method {method}"))
          }
        })
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, min_idle_instances: 2, max_call_duration: Some(Duration::from_secs(5)), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits)
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::Allowlist(WasmCapabilitySet::default().with_allowed_inject([SERVICE_SERVER, "stream_gate"])));
  let compiled = loader.compile(WasmSource::Bytes { name: "stream-pool".into(), bytes: wasm }, CompileOptions::default()).await.unwrap().unwrap();
  let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from_names([SERVICE_SERVER, "stream_gate"]), manifest: None, observer: None }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // Fire two concurrent HTTP requests so both pooled instances open distinct stream IDs simultaneously.
  let s1 = server.clone();
  let s2 = server.clone();
  let req1 = tokio::spawn(async move { s1.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await });
  let req2 = tokio::spawn(async move { s2.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await });

  crate::common::wait_until(&both_open, Duration::from_secs(2), "both pooled instances must open concurrently", || open_counter.load(Ordering::Acquire) == 2).await;
  release_open.notify_waiters();

  let res1 = req1.await.unwrap();
  let res2 = req2.await.unwrap();
  assert_eq!(res1.status, 200);
  assert_eq!(res2.status, 200);

  let mut stream1 = match res1.body {
    FinalizedBody::Stream { stream, .. } => stream.into_inner().unwrap(),
    other => panic!("expected streaming body 1, got {:?}", std::mem::discriminant(&other)),
  };
  let mut stream2 = match res2.body {
    FinalizedBody::Stream { stream, .. } => stream.into_inner().unwrap(),
    other => panic!("expected streaming body 2, got {:?}", std::mem::discriminant(&other)),
  };

  // Interleave reads across both streams; each stream_chunk MUST hit the exact instance that opened it.
  let mut buf1 = Vec::new();
  let mut buf2 = Vec::new();
  loop {
    let a = stream1.next().await;
    let b = stream2.next().await;
    if let Some(chunk) = a {
      buf1.extend_from_slice(&chunk.expect("stream1 chunk must succeed with matching affinity"));
    }
    if let Some(chunk) = b {
      buf2.extend_from_slice(&chunk.expect("stream2 chunk must succeed with matching affinity"));
    }
    if buf1.ends_with(b"end1") && buf2.ends_with(b"end2") || (buf1.ends_with(b"end2") && buf2.ends_with(b"end1")) {
      break;
    }
  }
  let mut collected = [String::from_utf8(buf1).unwrap(), String::from_utf8(buf2).unwrap()];
  collected.sort();
  assert_eq!(collected, ["init1-mid1-end1", "init2-mid2-end2"]);

  // Early drop must dispatch `__cordis_stream_close` to the SAME instance that opened the stream.
  let res3 = server.inject(Request::new("GET", "/stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(res3.status, 200);
  let mut stream3 = match res3.body {
    FinalizedBody::Stream { stream, .. } => stream.into_inner().unwrap(),
    _ => panic!("expected streaming body 3"),
  };
  let first = stream3.next().await.expect("initial chunk").expect("ok");
  assert_eq!(&first[..], b"init1-");
  drop(stream3);
  crate::common::wait_until(&close_notify, Duration::from_secs(2), "stream_close must be delivered to owning instance on drop", || !closed_ids.lock().unwrap().is_empty()).await;
  assert_eq!(*closed_ids.lock().unwrap(), vec![1u8]);

  fiber.dispose().await.unwrap();
}

#[cfg(feature = "bridge-http")]
#[tokio::test]
async fn outbound_http_stream_read_enforces_cumulative_download_byte_cap() {
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_limits};
  use cordis_package_wasm::wire::services::http::{HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse};
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard, encode_postcard};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local test server");
  let addr = listener.local_addr().unwrap();

  let server_task = tokio::spawn(async move {
    for _ in 0..2 {
      let Ok((mut socket, _)) = listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let mut req_buf = [0u8; 1024];
        let n = socket.read(&mut req_buf).await.unwrap_or(0);
        let req_str = String::from_utf8_lossy(&req_buf[..n]);
        let body = if req_str.starts_with("GET /small ") { vec![b's'; 700] } else { vec![b'L'; 3000] };
        let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let _ = socket.write_all(header.as_bytes()).await;
        let _ = socket.write_all(&body).await;
        let _ = socket.shutdown().await;
      });
    }
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register http"));
  let policy = WasmHttpPolicy::default().with_allow_loopback(true).with_block_private_ips(false);
  let svc = http_client_rpc_service_with_limits(http, policy, 1024, 1500);
  let caller = WasmRpcCallerContext::host();

  // 1. Small download (700 bytes <= 1500 cap) succeeds across multiple stream_read calls.
  let open_small = encode_postcard(&HttpStreamOpenRequest { url: format!("http://{addr}/small"), method: "GET".into(), headers: vec![], body: Vec::new(), timeout_ms: Some(5_000) }).unwrap();
  let open_raw = svc.call_with_context(&caller, "stream_open", open_small).await.expect("open small stream");
  let opened: HttpStreamOpenResponse = decode_postcard(&open_raw).unwrap();
  assert_eq!(opened.status, 200);

  let mut received = Vec::new();
  loop {
    let read_req = encode_postcard(&HttpStreamReadRequest { stream_id: opened.stream_id, max_bytes: Some(256) }).unwrap();
    let chunk_raw = svc.call_with_context(&caller, "stream_read", read_req).await.expect("read small chunk");
    let chunk: HttpStreamReadResponse = decode_postcard(&chunk_raw).expect("decode borrowed HttpStreamReadResponse");
    received.extend_from_slice(&chunk.chunk);
    if chunk.eof {
      break;
    }
  }
  assert_eq!(received.len(), 700);
  assert!(received.iter().all(|&b| b == b's'));

  // 2. Large download (3000 bytes > 1500 cap) fails once cumulative bytes_read exceeds cap and closes stream.
  let open_large = encode_postcard(&HttpStreamOpenRequest { url: format!("http://{addr}/large"), method: "GET".into(), headers: vec![], body: Vec::new(), timeout_ms: Some(5_000) }).unwrap();
  let open_raw = svc.call_with_context(&caller, "stream_open", open_large).await.expect("open large stream");
  let opened_large: HttpStreamOpenResponse = decode_postcard(&open_raw).unwrap();

  let mut cap_err = None;
  for _ in 0..16 {
    let read_req = encode_postcard(&HttpStreamReadRequest { stream_id: opened_large.stream_id, max_bytes: Some(512) }).unwrap();
    match svc.call_with_context(&caller, "stream_read", read_req).await {
      Ok(raw) => {
        let chunk: HttpStreamReadResponse = decode_postcard(&raw).unwrap();
        if chunk.eof {
          break;
        }
      }
      Err(e) => {
        cap_err = Some(e);
        break;
      }
    }
  }
  let err_msg = cap_err.expect("cumulative download cap must reject stream exceeding 1500 bytes");
  assert!(err_msg.contains("exceeds maximum cumulative download size"), "unexpected cap error: {err_msg}");

  // Stream must be closed/removed after cap violation.
  let read_after = encode_postcard(&HttpStreamReadRequest { stream_id: opened_large.stream_id, max_bytes: Some(64) }).unwrap();
  let after_err = svc.call_with_context(&caller, "stream_read", read_after).await.expect_err("stream must be closed after cap error");
  assert!(after_err.contains("not found or already closed"), "unexpected post-close error: {after_err}");

  server_task.abort();
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_list_keys_page_pagination_edge_cases_and_capabilities() {
  use cordis_package_wasm::bridges::{KvStore, kv_rpc_service};
  use cordis_package_wasm::wire::services::kv::{KvListKeysPageRequest, KvListKeysPageResponse};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};
  use std::collections::HashSet;
  use std::time::Duration;

  let store = KvStore::new();
  // Missing store & limit == Some(0) return empty page with next_cursor: None.
  let missing = store.list_keys_page("absent", None, None, Some(10), 1024).unwrap();
  assert_eq!(missing, KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
  let zero_lim = store.list_keys_page("s", None, None, Some(0), 1024).unwrap();
  assert_eq!(zero_lim, KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });

  // max_bytes < 2 must fail closed even on empty or missing stores (empty page encodes to 2 bytes).
  assert!(store.list_keys_page("absent", None, None, None, 0).unwrap_err().contains("exceeds maximum allowed"));
  assert!(store.list_keys_page("absent", None, None, None, 1).unwrap_err().contains("exceeds maximum allowed"));
  assert!(store.list_keys_page("empty", None, None, Some(0), 1).unwrap_err().contains("exceeds maximum allowed"));

  // Empty-string key "" must not repeat when cursor is Some(""), and prefix: Some("") matches all keys.
  store.set("empty".into(), String::new(), b"empty-val".to_vec(), None).unwrap();
  store.set("empty".into(), "a".into(), b"a-val".to_vec(), None).unwrap();
  store.set("empty".into(), "b".into(), b"b-val".to_vec(), None).unwrap();
  let all_with_empty_prefix = store.list_keys_page("empty", Some(""), None, Some(10), 1024).unwrap();
  assert_eq!(all_with_empty_prefix, KvListKeysPageResponse { keys: vec![String::new(), "a".into(), "b".into()], next_cursor: None });
  let p1 = store.list_keys_page("empty", None, None, Some(1), 1024).unwrap();
  assert_eq!(p1, KvListKeysPageResponse { keys: vec![String::new()], next_cursor: Some(String::new()) });
  let p2 = store.list_keys_page("empty", None, p1.next_cursor.as_deref(), Some(2), 1024).unwrap();
  assert_eq!(p2, KvListKeysPageResponse { keys: vec!["a".into(), "b".into()], next_cursor: None });

  // Multi-page traversal constrained by max_payload_bytes (40 keys, tight 64-byte payload cap).
  let mut expected = Vec::new();
  for i in 0..40u32 {
    let k = format!("item:{i:02}");
    store.set("paged".into(), k.clone(), b"v".to_vec(), None).unwrap();
    expected.push(k);
  }
  store.set("paged".into(), "other:00".into(), b"o".to_vec(), None).unwrap();
  store.set("paged".into(), "item:99".into(), b"exp".to_vec(), Some(100)).unwrap();
  store.advance_clock(Duration::from_millis(200));

  let mut collected = Vec::new();
  let mut cursor: Option<String> = None;
  let mut pages = 0usize;
  let max_bytes = 64usize;
  loop {
    let page = store.list_keys_page("paged", Some("item:"), cursor.as_deref(), None, max_bytes).unwrap();
    let encoded = encode_postcard(&page).unwrap();
    assert!(encoded.len() <= max_bytes, "page exceeded max_bytes: {} > {max_bytes}", encoded.len());
    assert!(!page.keys.is_empty());
    collected.extend(page.keys);
    pages += 1;
    cursor = page.next_cursor;
    if cursor.is_none() {
      break;
    }
    assert!(pages < 64, "pagination must terminate");
  }
  assert!(pages > 1, "expected multi-page traversal past max_payload_bytes");
  assert_eq!(collected, expected, "expired trailing key item:99 and non-matching other:00 must be excluded");

  // Prefix + cursor before/equal/past prefix and exact limit boundary.
  let before = store.list_keys_page("paged", Some("item:"), Some("a"), Some(2), 1024).unwrap();
  assert_eq!(before.keys, vec!["item:00", "item:01"]);
  assert_eq!(before.next_cursor.as_deref(), Some("item:01"));
  let exact_end = store.list_keys_page("paged", Some("item:"), Some("item:37"), Some(2), 1024).unwrap();
  assert_eq!(exact_end.keys, vec!["item:38", "item:39"]);
  assert_eq!(exact_end.next_cursor, None);
  let past = store.list_keys_page("paged", Some("item:"), Some("z"), Some(5), 1024).unwrap();
  assert_eq!(past, KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });

  // Oversized single key returns an error instead of an empty page.
  store.set("big".into(), "k".repeat(40), b"v".to_vec(), None).unwrap();
  assert!(store.list_keys_page("big", None, None, None, 20).is_err());
  // Single key that fits alone (40+1+1+1 = 43 bytes) fails if a second key forces next_cursor (+41 bytes).
  store.set("big".into(), "z".into(), b"v".to_vec(), None).unwrap();
  assert!(store.list_keys_page("big", None, None, Some(1), 50).is_err());

  // RPC dispatch enforces check_kv_store and max_payload_bytes.
  let svc = kv_rpc_service(store);
  let denied = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default());
  let req = encode_postcard(&KvListKeysPageRequest { store: "paged".into(), prefix: Some("item:".into()), cursor: None, limit: Some(3) }).unwrap();
  assert!(svc.call_with_context(&denied, "list_keys_page", req.clone()).await.is_err());

  let host = WasmRpcCallerContext::host();
  let raw = svc.call_with_context(&host, "list_keys_page", req).await.expect("list_keys_page rpc");
  let resp: KvListKeysPageResponse = decode_postcard(&raw).unwrap();
  assert_eq!(resp.keys, vec!["item:00", "item:01", "item:02"]);
  assert_eq!(resp.next_cursor.as_deref(), Some("item:02"));
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_versioned_cas_semantics_and_concurrent_contention() {
  use cordis_package_wasm::bridges::{KvStore, kv_rpc_service};
  use cordis_package_wasm::wire::services::kv::{KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvGetVersionedRequest, KvGetVersionedResponse};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};
  use std::collections::HashSet;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  let store = KvStore::new();
  assert!(store.get_versioned("cas", "k").is_none());

  // Create-if-absent (expected_version: None) succeeds on missing key, conflicts on live key.
  let created = store.compare_and_swap("cas".into(), "k".into(), None, b"v1".to_vec(), Some(500)).unwrap();
  let v1 = match created {
    KvCasResult::Swapped { version } => version,
    other => panic!("expected Swapped, got {other:?}"),
  };
  assert_eq!(store.compare_and_swap("cas".into(), "k".into(), None, b"dup".to_vec(), None).unwrap(), KvCasResult::Conflict { current_version: Some(v1) });
  let entry = store.get_versioned("cas", "k").expect("live entry");
  assert_eq!((entry.value.as_slice(), entry.version), (b"v1".as_slice(), v1));

  // Matching version updates; stale version conflicts without mutating value.
  let v2 = match store.compare_and_swap("cas".into(), "k".into(), Some(v1), b"v2".to_vec(), Some(500)).unwrap() {
    KvCasResult::Swapped { version } => version,
    other => panic!("expected Swapped, got {other:?}"),
  };
  assert!(v2 > v1);
  assert_eq!(store.compare_and_swap("cas".into(), "k".into(), Some(v1), b"stale".to_vec(), None).unwrap(), KvCasResult::Conflict { current_version: Some(v2) });
  assert_eq!(store.get("cas", "k").as_deref(), Some(b"v2".as_slice()));

  // Expired entry is treated as absent for both get_versioned and compare_and_swap.
  store.advance_clock(Duration::from_millis(1_000));
  assert!(store.get_versioned("cas", "k").is_none());
  assert_eq!(store.compare_and_swap("cas".into(), "k".into(), Some(v2), b"too-late".to_vec(), None).unwrap(), KvCasResult::Conflict { current_version: None });
  let v3 = match store.compare_and_swap("cas".into(), "k".into(), None, b"reborn".to_vec(), None).unwrap() {
    KvCasResult::Swapped { version } => version,
    other => panic!("expected Swapped on expired key, got {other:?}"),
  };
  assert_eq!(store.get("cas", "k").as_deref(), Some(b"reborn".as_slice()));

  // Concurrent CAS contention: 16 tasks racing on the same version allow at most one winner per round.
  let mut cur_ver = v3;
  for round in 0..8usize {
    let winners = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for worker in 0..16usize {
      let s = store.clone();
      let w = Arc::clone(&winners);
      handles.push(tokio::spawn(async move {
        let res = s.compare_and_swap("cas".into(), "k".into(), Some(cur_ver), format!("r{round}-w{worker}").into_bytes(), None).unwrap();
        if let KvCasResult::Swapped { version } = res {
          w.fetch_add(1, Ordering::AcqRel);
          Some(version)
        } else {
          None
        }
      }));
    }
    let mut next_ver = None;
    for h in handles {
      if let Some(v) = h.await.unwrap() {
        next_ver = Some(v);
      }
    }
    assert_eq!(winners.load(Ordering::Acquire), 1, "exactly one CAS writer must win per version");
    cur_ver = next_ver.expect("winner version");
  }

  // CAS with ttl_ms == Some(0) deletes the entry when version matches.
  let deleted = store.compare_and_swap("cas".into(), "k".into(), Some(cur_ver), Vec::new(), Some(0)).unwrap();
  assert!(matches!(deleted, KvCasResult::Swapped { .. }));
  assert!(store.get_versioned("cas", "k").is_none());

  // RPC dispatch enforces check_kv_store, max_payload_bytes, and validate_kv_ttl_ms.
  let svc = kv_rpc_service(store);
  let denied = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default());
  let get_req = encode_postcard(&KvGetVersionedRequest { store: "cas".into(), key: "rpc".into() }).unwrap();
  assert!(svc.call_with_context(&denied, "get_versioned", get_req.clone()).await.is_err());

  let host = WasmRpcCallerContext::host();
  let cas_req = encode_postcard(&KvCompareAndSwapRequest { store: "cas".into(), key: "rpc".into(), expected_version: None, value: b"ok".to_vec(), ttl_ms: None }).unwrap();
  let cas_raw = svc.call_with_context(&host, "compare_and_swap", cas_req).await.unwrap();
  let cas_resp: KvCompareAndSwapResponse = decode_postcard(&cas_raw).unwrap();
  assert!(matches!(cas_resp.result, KvCasResult::Swapped { .. }));

  let got_raw = svc.call_with_context(&host, "get_versioned", get_req).await.unwrap();
  let got_resp: KvGetVersionedResponse = decode_postcard(&got_raw).unwrap();
  assert_eq!(got_resp.entry.as_ref().map(|e| e.value.as_slice()), Some(b"ok".as_slice()));

  let bad_ttl = encode_postcard(&KvCompareAndSwapRequest { store: "cas".into(), key: "rpc".into(), expected_version: None, value: b"x".to_vec(), ttl_ms: Some(u64::MAX) }).unwrap();
  assert!(svc.call_with_context(&host, "compare_and_swap", bad_ttl).await.is_err());

  // Denied caller on compare_and_swap is rejected.
  let cas_denied_req = encode_postcard(&KvCompareAndSwapRequest { store: "cas".into(), key: "rpc".into(), expected_version: None, value: b"denied".to_vec(), ttl_ms: None }).unwrap();
  assert!(svc.call_with_context(&denied, "compare_and_swap", cas_denied_req).await.is_err());

  // max_payload_bytes overflow on compare_and_swap is rejected.
  let tiny_limits = WasmResourceLimits { max_payload_bytes: 24, ..Default::default() };
  let allowed_tiny = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::from(["cas".to_owned()])), &tiny_limits);
  let oversized_cas = encode_postcard(&KvCompareAndSwapRequest { store: "cas".into(), key: "k".into(), expected_version: None, value: vec![b'z'; 64], ttl_ms: None }).unwrap();
  let cap_err = svc.call_with_context(&allowed_tiny, "compare_and_swap", oversized_cas).await.unwrap_err();
  assert!(cap_err.contains("exceeds") || cap_err.contains("limit"), "expected payload limit error, got {cap_err}");

  // RPC compare_and_swap with ttl_ms == Some(0) on missing store & conflicting version returns Conflict without creating phantom buckets.
  let ghost_zero_ttl = encode_postcard(&KvCompareAndSwapRequest { store: "ghost-rpc".into(), key: "k".into(), expected_version: None, value: Vec::new(), ttl_ms: Some(0) }).unwrap();
  let ghost_resp: KvCompareAndSwapResponse = decode_postcard(&svc.call_with_context(&host, "compare_and_swap", ghost_zero_ttl).await.unwrap()).unwrap();
  assert_eq!(ghost_resp.result, KvCasResult::Conflict { current_version: None });
  let conflict_zero_ttl = encode_postcard(&KvCompareAndSwapRequest { store: "cas".into(), key: "rpc".into(), expected_version: Some(999_999), value: Vec::new(), ttl_ms: Some(0) }).unwrap();
  let conflict_resp: KvCompareAndSwapResponse = decode_postcard(&svc.call_with_context(&host, "compare_and_swap", conflict_zero_ttl).await.unwrap()).unwrap();
  assert!(matches!(conflict_resp.result, KvCasResult::Conflict { current_version: Some(_) }));
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn kv_batch_get_set_delete_atomicity_and_quotas() {
  use cordis_package_wasm::bridges::{KvStore, kv_rpc_service};
  use cordis_package_wasm::wire::services::kv::{KvDeleteManyRequest, KvDeleteManyResponse, KvGetManyRequest, KvGetManyResponse, KvSetEntry, KvSetManyRequest};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};
  use std::collections::HashSet;
  use std::time::Duration;

  let store = KvStore::new().with_max_keys_per_store(3).with_max_total_keys(4).with_max_bytes_per_store(32).with_max_total_bytes(48).with_max_batch_items(4);

  // Batch set with duplicate keys (last-write-wins) and TTL.
  store
    .set_many(
      "b".into(),
      vec![
        KvSetEntry { key: "k1".into(), value: b"old".to_vec(), ttl_ms: None },
        KvSetEntry { key: "k2".into(), value: b"exp".to_vec(), ttl_ms: Some(100) },
        KvSetEntry { key: "k1".into(), value: b"new".to_vec(), ttl_ms: None },
      ],
      Some(1024),
    )
    .unwrap();
  assert_eq!(store.total_keys(), 2);
  let bytes_before = store.total_bytes();
  let store_bytes_before = store.store_bytes("b");
  assert_eq!(bytes_before, ("k1".len() + 3) + ("k2".len() + 3));
  assert_eq!(store_bytes_before, bytes_before);

  // Per-store key quota failure rolls back completely without mutating storage or global counters.
  let err = store
    .set_many("b".into(), vec![KvSetEntry { key: "k3".into(), value: b"v3".to_vec(), ttl_ms: None }, KvSetEntry { key: "k4".into(), value: b"v4".to_vec(), ttl_ms: None }], Some(1024))
    .unwrap_err();
  assert!(err.contains("key limit exceeded"), "unexpected err: {err}");
  assert_eq!(store.total_keys(), 2);
  assert_eq!(store.total_bytes(), bytes_before);
  assert_eq!(store.store_bytes("b"), store_bytes_before);
  assert!(store.get("b", "k3").is_none());

  // Global byte quota failure rolls back completely without leaking total_keys or total_bytes.
  store.set("other".into(), "o1".into(), vec![b'x'; 20], None).unwrap(); // 22 bytes in `other`, 10 in `b` = 32/48
  let total_keys_before = store.total_keys();
  let total_bytes_before = store.total_bytes();
  let err = store.set_many("b".into(), vec![KvSetEntry { key: "k3".into(), value: vec![b'y'; 20], ttl_ms: None }], Some(1024)).unwrap_err();
  assert!(err.contains("global byte limit exceeded"), "unexpected err: {err}");
  assert_eq!(store.total_keys(), total_keys_before);
  assert_eq!(store.total_bytes(), total_bytes_before);
  assert!(store.get("b", "k3").is_none());

  // Mid-batch atomicity: an invalid entry (oversized value or overflowing TTL) rejects the entire batch with zero partial writes.
  let keys_before_mid = store.total_keys();
  let bytes_before_mid = store.total_bytes();
  let store_bytes_before_mid = store.store_bytes("b");
  let oversized_mid_err =
    store.set_many("b".into(), vec![KvSetEntry { key: "m1".into(), value: b"ok".to_vec(), ttl_ms: None }, KvSetEntry { key: "m2".into(), value: vec![b'z'; 16], ttl_ms: None }], Some(8)).unwrap_err();
  assert!(oversized_mid_err.contains("exceeds maximum"), "unexpected err: {oversized_mid_err}");
  assert!(store.get("b", "m1").is_none(), "valid prefix entry must not be written on mid-batch value overflow");
  assert_eq!((store.total_keys(), store.total_bytes(), store.store_bytes("b")), (keys_before_mid, bytes_before_mid, store_bytes_before_mid));

  let bad_ttl_mid_err = store
    .set_many("b".into(), vec![KvSetEntry { key: "m1".into(), value: b"ok".to_vec(), ttl_ms: None }, KvSetEntry { key: "m2".into(), value: b"v".to_vec(), ttl_ms: Some(u64::MAX) }], Some(1024))
    .unwrap_err();
  assert!(bad_ttl_mid_err.contains("exceeds maximum"), "unexpected err: {bad_ttl_mid_err}");
  assert!(store.get("b", "m1").is_none(), "valid prefix entry must not be written on mid-batch TTL overflow");
  assert_eq!((store.total_keys(), store.total_bytes(), store.store_bytes("b")), (keys_before_mid, bytes_before_mid, store_bytes_before_mid));

  // set_many with ttl_ms == Some(0) deletes existing keys and updates byte/key accounting accurately.
  store.set_many("b".into(), vec![KvSetEntry { key: "k1".into(), value: Vec::new(), ttl_ms: Some(0) }, KvSetEntry { key: "k3".into(), value: b"hi".to_vec(), ttl_ms: None }], Some(1024)).unwrap();
  assert!(store.get("b", "k1").is_none());
  assert_eq!(store.get("b", "k3").as_deref(), Some(b"hi".as_slice()));
  assert_eq!(store.store_bytes("b"), ("k2".len() + 3) + ("k3".len() + 2));
  // Restore k1 and remove k3 to keep subsequent assertions aligned.
  store.set_many("b".into(), vec![KvSetEntry { key: "k3".into(), value: Vec::new(), ttl_ms: Some(0) }, KvSetEntry { key: "k1".into(), value: b"new".to_vec(), ttl_ms: None }], Some(1024)).unwrap();
  assert_eq!(store.store_bytes("b"), ("k1".len() + 3) + ("k2".len() + 3));

  // Global-quota retry after purge_all_expired: expired entries in another store are reclaimed so set_many succeeds.
  let retry_store = KvStore::new().with_max_keys_per_store(4).with_max_total_keys(2).with_max_bytes_per_store(64).with_max_total_bytes(32);
  retry_store.set("stale".into(), "s1".into(), vec![b'a'; 12], Some(50)).unwrap();
  retry_store.set("stale".into(), "s2".into(), vec![b'b'; 12], Some(50)).unwrap();
  retry_store.advance_clock(Duration::from_millis(100));
  retry_store
    .set_many("fresh".into(), vec![KvSetEntry { key: "f1".into(), value: vec![b'c'; 10], ttl_ms: None }, KvSetEntry { key: "f2".into(), value: vec![b'd'; 10], ttl_ms: None }], Some(1024))
    .expect("set_many must retry after purging expired entries in other stores");
  assert_eq!(retry_store.total_keys(), 2);
  assert_eq!(retry_store.store_bytes("stale"), 0);
  assert_eq!(retry_store.store_bytes("fresh"), 24);

  // Batch item cap enforced on set_many, get_many, delete_many.
  let five_keys: Vec<String> = (0..5).map(|i| format!("k{i}")).collect();
  assert!(store.get_many("b", &five_keys).unwrap_err().contains("batch size"));
  assert!(store.delete_many("b", &five_keys).unwrap_err().contains("batch size"));
  let five_entries: Vec<KvSetEntry> = five_keys.iter().map(|k| KvSetEntry { key: k.clone(), value: b"v".to_vec(), ttl_ms: None }).collect();
  assert!(store.set_many("b".into(), five_entries, Some(1024)).unwrap_err().contains("batch size"));

  // Expire k2, then verify get_many preserves request order, handles missing/expired/duplicates, and enforces max_bytes.
  store.advance_clock(Duration::from_millis(200));
  let keys = vec!["k2".into(), "k1".into(), "missing".into(), "k1".into()];
  let got = store.get_many("b", &keys).unwrap();
  assert_eq!(got, vec![None, Some(b"new".to_vec()), None, Some(b"new".to_vec())]);
  assert!(store.get_many_bounded("b", &keys, 6).unwrap_err().contains("exceeds maximum allowed"));

  // delete_many counts each live key once and updates global counters.
  let deleted = store.delete_many("b", &keys).unwrap();
  assert_eq!(deleted, 1);
  assert_eq!(store.total_keys(), 1); // only other/o1 remains
  assert_eq!(store.store_bytes("b"), 0);

  // RPC dispatch enforces check_kv_store and round-trips get_many / set_many / delete_many.
  let svc = kv_rpc_service(store);
  let denied = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default());
  let set_req = encode_postcard(&KvSetManyRequest { store: "b".into(), entries: vec![KvSetEntry { key: "r1".into(), value: b"ab".to_vec(), ttl_ms: None }] }).unwrap();
  assert!(svc.call_with_context(&denied, "set_many", set_req.clone()).await.is_err());

  let host = WasmRpcCallerContext::host();
  svc.call_with_context(&host, "set_many", set_req).await.unwrap();
  let get_req = encode_postcard(&KvGetManyRequest { store: "b".into(), keys: vec!["r1".into(), "nope".into()] }).unwrap();
  assert!(svc.call_with_context(&denied, "get_many", get_req.clone()).await.is_err());
  let get_resp: KvGetManyResponse = decode_postcard(&svc.call_with_context(&host, "get_many", get_req).await.unwrap()).unwrap();
  assert_eq!(get_resp.values, vec![Some(b"ab".to_vec()), None]);
  let del_req = encode_postcard(&KvDeleteManyRequest { store: "b".into(), keys: vec!["r1".into(), "r1".into()] }).unwrap();
  assert!(svc.call_with_context(&denied, "delete_many", del_req.clone()).await.is_err());
  let del_resp: KvDeleteManyResponse = decode_postcard(&svc.call_with_context(&host, "delete_many", del_req).await.unwrap()).unwrap();
  assert_eq!(del_resp.deleted, 1);
}

#[test]
fn ssr_wire_head_elements_all_seven_variants_and_deep_html_node_drop() {
  use cordis_package_wasm::abi::{decode_postcard, encode_postcard};
  use cordis_package_wasm::wire::services::ssr::{HeadElement, HtmlNode};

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
    total_budget = total_budget.saturating_add(el.byte_len());
    let encoded = encode_postcard(&el).expect("encode HeadElement");
    assert_eq!(encoded[0], discriminant, "discriminant mismatch for {el:?}");
    let decoded: HeadElement = decode_postcard(&encoded).expect("decode HeadElement");
    assert_eq!(decoded, el);
  }
  assert_eq!(total_budget, 17 + 18 + 14 + 14 + 5 + 9 + 24);

  // Verify deep HtmlNode iterative Drop does not overflow the stack.
  let mut tree = HtmlNode::text("deep-leaf");
  for _ in 0..50_000 {
    tree = HtmlNode::element("span").child(tree);
  }
  drop(tree);
}

#[test]
fn kv_ttl_overflow_rejected_across_all_write_methods() {
  use cordis_package_wasm::bridges::KvStore;
  use cordis_package_wasm::wire::services::kv::KvSetEntry;

  const MAX_TTL_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;
  let store = KvStore::new();
  for bad_ttl in [MAX_TTL_MS + 1, u64::MAX] {
    assert!(store.set("s".into(), "k".into(), b"v".to_vec(), Some(bad_ttl)).unwrap_err().contains("exceeds maximum"), "set must reject ttl_ms={bad_ttl}");
    assert!(store.increment("s".into(), "cnt".into(), 1, Some(bad_ttl)).unwrap_err().contains("exceeds maximum"), "increment must reject ttl_ms={bad_ttl}");
    assert!(store.compare_and_swap("s".into(), "k".into(), None, b"v".to_vec(), Some(bad_ttl)).unwrap_err().contains("exceeds maximum"), "cas must reject ttl_ms={bad_ttl}");
    assert!(
      store.set_many("s".into(), vec![KvSetEntry { key: "k".into(), value: b"v".to_vec(), ttl_ms: Some(bad_ttl) }], None).unwrap_err().contains("exceeds maximum"),
      "set_many must reject ttl_ms={bad_ttl}"
    );
  }
  assert_eq!(store.total_keys(), 0);
}

#[test]
fn kv_cas_zero_ttl_missing_store_or_key_does_not_create_phantom_bucket_or_bump_version() {
  use cordis_package_wasm::bridges::KvStore;
  use cordis_package_wasm::wire::services::kv::KvCasResult;

  let store = KvStore::new();
  // Missing store + ttl_ms == Some(0) with expected_version == None must conflict without creating a bucket.
  let res = store.compare_and_swap("ghost".into(), "k".into(), None, b"v".to_vec(), Some(0)).unwrap();
  assert_eq!(res, KvCasResult::Conflict { current_version: None });
  assert_eq!(store.total_keys(), 0);
  assert_eq!(store.store_bytes("ghost"), 0);

  // Missing key in an existing store + ttl_ms == Some(0) must conflict without bumping next_version.
  store.set("real".into(), "existing".into(), b"ok".to_vec(), None).unwrap();
  let res2 = store.compare_and_swap("real".into(), "missing".into(), None, b"v".to_vec(), Some(0)).unwrap();
  assert_eq!(res2, KvCasResult::Conflict { current_version: None });
  // Version mismatch + ttl_ms == Some(0) on an existing key must conflict and leave the existing key intact.
  let res3 = store.compare_and_swap("real".into(), "existing".into(), Some(999), b"v".to_vec(), Some(0)).unwrap();
  assert_eq!(res3, KvCasResult::Conflict { current_version: Some(1) });
  assert_eq!(store.get("real", "existing"), Some(b"ok".to_vec()));

  // Next real insert into "ghost" starts cleanly at version 1.
  let inserted = store.compare_and_swap("ghost".into(), "k".into(), None, b"live".to_vec(), None).unwrap();
  assert_eq!(inserted, KvCasResult::Swapped { version: 1 });
}

#[test]
fn kv_list_keys_page_purges_expired_keys_from_store() {
  use cordis_package_wasm::bridges::KvStore;

  let store = KvStore::new();
  for i in 0..64 {
    store.set("cache".into(), format!("k:{i:02}"), b"val".to_vec(), Some(1_000)).unwrap();
  }
  assert_eq!(store.total_keys(), 64);

  store.advance_clock(std::time::Duration::from_millis(2_000));
  let page = store.list_keys_page("cache", Some("k:"), None, Some(10), 64 * 1024).unwrap();
  assert!(page.keys.is_empty());
  assert!(page.next_cursor.is_none());
  assert_eq!(store.total_keys(), 0, "list_keys_page must purge expired keys");
  assert_eq!(store.store_bytes("cache"), 0);
}

#[tokio::test]
async fn ssr_bridge_lazy_snapshot_bulk_register_and_remove() {
  use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::ssr::{RegisterSlotProviderRequest, RegisterSlotProviderResponse, SlotProviderSource, UnregisterSlotProviderRequest};
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard, encode_postcard};

  let bridge = SsrBridge::new();
  let svc = ssr_rpc_service(bridge.clone());
  let caller = WasmRpcCallerContext::host();

  let mut ids = Vec::new();
  for i in 0..60i32 {
    let req = encode_postcard(&RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text(format!("item-{i}")), priority: i }).unwrap();
    let resp_bytes = svc.call_with_context(&caller, "register_slot_provider", req).await.unwrap();
    let resp: RegisterSlotProviderResponse = decode_postcard(&resp_bytes).unwrap();
    ids.push(resp.slot_id);
  }
  assert_eq!(bridge.slot_provider_count(), 60);

  let rendered_all = bridge.render_slot("footer", b"").await;
  assert_eq!(rendered_all.as_deref(), Some("item-0"));

  // Unregister even-indexed providers; lazy snapshot must rebuild on next read and promote item-1.
  for id in ids.iter().step_by(2) {
    let req = encode_postcard(&UnregisterSlotProviderRequest { slot_id: *id }).unwrap();
    svc.call_with_context(&caller, "unregister_slot_provider", req).await.unwrap();
  }
  assert_eq!(bridge.slot_provider_count(), 30);
  assert_eq!(bridge.render_slot("footer", b"").await.as_deref(), Some("item-1"));

  // Unregister remaining odd providers; slot must become empty.
  for id in ids.iter().skip(1).step_by(2) {
    let req = encode_postcard(&UnregisterSlotProviderRequest { slot_id: *id }).unwrap();
    svc.call_with_context(&caller, "unregister_slot_provider", req).await.unwrap();
  }
  assert_eq!(bridge.slot_provider_count(), 0);
  assert_eq!(bridge.render_slot("footer", b"").await, None);
}

#[tokio::test]
async fn http_stream_finish_racing_with_stream_close_does_not_leak_download_handle() {
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_package_wasm::wire::services::http::{
    HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamReadRequest, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest,
  };
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard, encode_postcard};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::Notify;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local test server");
  let addr = listener.local_addr().expect("local addr");
  let request_received = Arc::new(Notify::new());
  let release_response = Arc::new(Notify::new());
  let req_notify = Arc::clone(&request_received);
  let rel_notify = Arc::clone(&release_response);

  let server_task = tokio::spawn(async move {
    let (mut socket, _) = listener.accept().await.expect("accept");
    let mut buf = vec![0u8; 4096];
    let _ = socket.read(&mut buf).await;
    req_notify.notify_one();
    rel_notify.notified().await;
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone";
    let _ = socket.write_all(resp).await;
    let _ = socket.shutdown().await;
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register http"));
  let policy = WasmHttpPolicy::default().with_allow_loopback(true).with_block_private_ips(false);
  let svc = http_client_rpc_service_with_policy(http, policy);
  let host = WasmRpcCallerContext::host();

  let open_req = encode_postcard(&HttpStreamRequestOpenRequest {
    method: "POST".into(),
    url: format!("http://{addr}/upload"),
    headers: vec![("content-type".into(), "application/octet-stream".into())],
    timeout_ms: Some(5_000),
  })
  .unwrap();
  let open_resp: HttpStreamRequestOpenResponse = decode_postcard(&svc.call_with_context(&host, "stream_request_open", open_req).await.unwrap()).unwrap();
  let stream_id = open_resp.stream_id;

  let write_req = encode_postcard(&HttpStreamWriteRequest { stream_id, chunk: b"payload".to_vec() }).unwrap();
  svc.call_with_context(&host, "stream_write", write_req).await.unwrap();

  let svc_finish = svc.clone();
  let host_finish = host.clone();
  let finish_task = tokio::spawn(async move {
    let req = encode_postcard(&HttpStreamFinishRequest { stream_id }).unwrap();
    svc_finish.call_with_context(&host_finish, "stream_finish", req).await
  });

  // Wait until the server has received the upload request, then close the stream before the response arrives.
  request_received.notified().await;
  let close_req = encode_postcard(&HttpStreamCloseRequest { stream_id }).unwrap();
  let close_resp: HttpStreamCloseResponse = decode_postcard(&svc.call_with_context(&host, "stream_close", close_req).await.unwrap()).unwrap();
  assert!(close_resp.closed, "concurrent stream_close should remove the stream");

  // Unblock the server response; stream_finish must observe the close and return Err without leaking a download handle.
  release_response.notify_one();
  let finish_res = finish_task.await.expect("finish task join");
  assert!(finish_res.is_err(), "stream_finish must fail when stream_close raced concurrently, got: {finish_res:?}");

  // Subsequent stream_read must also fail, confirming no download handle was resurrected in the registry.
  let read_req = encode_postcard(&HttpStreamReadRequest { stream_id, max_bytes: Some(64) }).unwrap();
  assert!(svc.call_with_context(&host, "stream_read", read_req).await.is_err());

  let _ = server_task.await;
}

#[tokio::test]
async fn kv_rpc_service_with_backend_matches_kv_store_across_all_14_methods() {
  use cordis_package_wasm::bridges::{KvBackend, KvStore, kv_rpc_service, kv_rpc_service_with_backend};
  use cordis_package_wasm::wire::services::kv::{
    KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteRequest, KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetManyRequest,
    KvGetManyResponse, KvGetRequest, KvGetResponse, KvGetVersionedRequest, KvGetVersionedResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPageRequest, KvListKeysPageResponse,
    KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest,
  };
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard, encode_postcard};

  let sync_svc = kv_rpc_service(KvStore::new());
  let async_backend: Arc<dyn KvBackend> = Arc::new(KvStore::new());
  let async_svc = kv_rpc_service_with_backend(async_backend);
  let caller = WasmRpcCallerContext::host();

  for svc in [&sync_svc, &async_svc] {
    // 1. set
    svc.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "s".into(), key: "a".into(), value: b"v1".to_vec() }).unwrap()).await.unwrap();
    // 2. set_with_ttl
    svc.call_with_context(&caller, "set_with_ttl", encode_postcard(&KvSetWithTtlRequest { store: "s".into(), key: "p:b".into(), value: b"v2".to_vec(), ttl_ms: 60_000 }).unwrap()).await.unwrap();
    // 3. get
    let got: KvGetResponse = decode_postcard(&svc.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "s".into(), key: "a".into() }).unwrap()).await.unwrap()).unwrap();
    assert_eq!(got.value.as_deref(), Some(b"v1".as_slice()));
    // 4. exists
    let ex: KvExistsResponse = decode_postcard(&svc.call_with_context(&caller, "exists", encode_postcard(&KvExistsRequest { store: "s".into(), key: "p:b".into() }).unwrap()).await.unwrap()).unwrap();
    assert!(ex.exists);
    // 5. list_keys
    let lk: KvListKeysResponse = decode_postcard(&svc.call_with_context(&caller, "list_keys", encode_postcard(&KvListKeysRequest { store: "s".into() }).unwrap()).await.unwrap()).unwrap();
    assert_eq!(lk.keys, vec!["a".to_owned(), "p:b".to_owned()]);
    // 6. list_keys_prefix
    let lkp: KvListKeysResponse =
      decode_postcard(&svc.call_with_context(&caller, "list_keys_prefix", encode_postcard(&KvListKeysPrefixRequest { store: "s".into(), prefix: "p:".into() }).unwrap()).await.unwrap()).unwrap();
    assert_eq!(lkp.keys, vec!["p:b".to_owned()]);
    // 7. list_keys_page
    let page: KvListKeysPageResponse = decode_postcard(
      &svc.call_with_context(&caller, "list_keys_page", encode_postcard(&KvListKeysPageRequest { store: "s".into(), prefix: None, cursor: None, limit: Some(1) }).unwrap()).await.unwrap(),
    )
    .unwrap();
    assert_eq!(page.keys, vec!["a".to_owned()]);
    assert_eq!(page.next_cursor.as_deref(), Some("a"));
    // 8. increment
    let inc: KvIncrementResponse = decode_postcard(
      &svc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "s".into(), key: "cnt".into(), delta: 7, ttl_ms: Some(60_000) }).unwrap()).await.unwrap(),
    )
    .unwrap();
    assert_eq!(inc.value, 7);
    // 9. get_versioned
    let ver: KvGetVersionedResponse =
      decode_postcard(&svc.call_with_context(&caller, "get_versioned", encode_postcard(&KvGetVersionedRequest { store: "s".into(), key: "a".into() }).unwrap()).await.unwrap()).unwrap();
    let entry = ver.entry.expect("versioned entry must exist");
    assert_eq!(entry.value, b"v1");
    assert!(entry.version >= 1);
    // 10. compare_and_swap
    let cas_ok: KvCompareAndSwapResponse = decode_postcard(
      &svc
        .call_with_context(
          &caller,
          "compare_and_swap",
          encode_postcard(&KvCompareAndSwapRequest { store: "s".into(), key: "a".into(), expected_version: Some(entry.version), value: b"v1-cas".to_vec(), ttl_ms: None }).unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(cas_ok.result, KvCasResult::Swapped { version } if version > entry.version));
    // 11. set_many
    let sm_bytes = svc
      .call_with_context(
        &caller,
        "set_many",
        encode_postcard(&KvSetManyRequest {
          store: "s".into(),
          entries: vec![KvSetEntry { key: "m1".into(), value: b"1".to_vec(), ttl_ms: None }, KvSetEntry { key: "m2".into(), value: b"2".to_vec(), ttl_ms: None }],
        })
        .unwrap(),
      )
      .await
      .unwrap();
    assert!(sm_bytes.is_empty());
    // 12. get_many
    let gm: KvGetManyResponse = decode_postcard(
      &svc.call_with_context(&caller, "get_many", encode_postcard(&KvGetManyRequest { store: "s".into(), keys: vec!["m1".into(), "m2".into(), "missing".into()] }).unwrap()).await.unwrap(),
    )
    .unwrap();
    assert_eq!(gm.values.len(), 3);
    assert_eq!(gm.values[0].as_deref(), Some(b"1".as_slice()));
    assert_eq!(gm.values[1].as_deref(), Some(b"2".as_slice()));
    assert!(gm.values[2].is_none());
    // 13. delete_many
    let dm: KvDeleteManyResponse =
      decode_postcard(&svc.call_with_context(&caller, "delete_many", encode_postcard(&KvDeleteManyRequest { store: "s".into(), keys: vec!["m1".into(), "missing".into()] }).unwrap()).await.unwrap())
        .unwrap();
    assert_eq!(dm.deleted, 1);
    // 14. delete
    let del: KvDeleteResponse = decode_postcard(&svc.call_with_context(&caller, "delete", encode_postcard(&KvDeleteRequest { store: "s".into(), key: "a".into() }).unwrap()).await.unwrap()).unwrap();
    assert!(del.deleted);
  }
}

#[tokio::test]
async fn file_kv_backend_persists_cas_monotonicity_ttl_compacts_and_rejects_traversal() {
  use cordis_package_wasm::bridges::{FileKvBackend, KvBackend};
  use cordis_package_wasm::wire::services::kv::{KvCasResult, KvSetEntry};

  let dir = std::env::temp_dir().join(format!("cordis-file-kv-test-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();

  let v_after_cas;
  {
    let backend = FileKvBackend::open(&dir).expect("open FileKvBackend");

    // Path traversal / invalid store names must be rejected.
    for bad_store in ["", "../escape", "a/b", "a\\b", "bad\0name", "..", "."] {
      assert!(backend.set(bad_store.into(), "k".into(), b"v".to_vec(), None).await.is_err(), "store name `{bad_store}` must be rejected");
    }

    // Write normal key, long-TTL key, and CAS key.
    backend.set("state".into(), "persist".into(), b"hello".to_vec(), None).await.unwrap();
    backend.set("state".into(), "long_ttl".into(), b"survives".to_vec(), Some(60_000)).await.unwrap();
    let cas1 = backend.compare_and_swap("state".into(), "ver".into(), None, b"v1".to_vec(), None).await.unwrap();
    let v1 = match cas1 {
      KvCasResult::Swapped { version } => version,
      other => panic!("expected Swapped, got {other:?}"),
    };
    let cas2 = backend.compare_and_swap("state".into(), "ver".into(), Some(v1), b"v2".to_vec(), None).await.unwrap();
    v_after_cas = match cas2 {
      KvCasResult::Swapped { version } => version,
      other => panic!("expected Swapped, got {other:?}"),
    };
    assert!(v_after_cas > v1);

    // Overwrite a key many times so the log grows, then compact and verify log shrinks.
    for i in 0..32u32 {
      backend.set("state".into(), "churn".into(), format!("val-{i}").into_bytes(), None).await.unwrap();
    }
    let log_path = dir.join("state.kvlog");
    let size_before = std::fs::metadata(&log_path).unwrap().len();
    backend.compact("state").expect("compact state log");
    let size_after = std::fs::metadata(&log_path).unwrap().len();
    assert!(size_after < size_before, "compaction should shrink log ({size_after} < {size_before})");

    // Also test set_many + delete so version floor is exercised across delete.
    backend.set_many("state".into(), vec![KvSetEntry { key: "tmp".into(), value: b"x".to_vec(), ttl_ms: None }], None).await.unwrap();
    assert!(backend.delete("state".into(), "tmp".into()).await.unwrap());
  }

  // Deterministically append an already-expired Set record (`expires_at_unix_ms = Some(1)`)
  // to verify replay drops expired TTL entries without any wall-clock sleep.
  {
    use std::io::Write;
    #[derive(serde::Serialize)]
    enum ReplaySetRecord<'a> {
      Set { key: &'a str, value: &'a [u8], expires_at_unix_ms: Option<u64>, version: u64 },
    }
    let rec = cordis_package_wasm::encode_postcard(&ReplaySetRecord::Set { key: "short_ttl", value: b"expires", expires_at_unix_ms: Some(1), version: 1 }).unwrap();
    let mut f = std::fs::OpenOptions::new().append(true).open(dir.join("state.kvlog")).unwrap();
    f.write_all(&(rec.len() as u32).to_le_bytes()).unwrap();
    f.write_all(&rec).unwrap();
  }

  // Re-open from disk and verify persistence, TTL expiry, and CAS version monotonicity.
  {
    let reopened = FileKvBackend::open(&dir).expect("reopen FileKvBackend");
    assert_eq!(reopened.get("state".into(), "persist".into()).await.unwrap().as_deref(), Some(b"hello".as_slice()));
    assert_eq!(reopened.get("state".into(), "long_ttl".into()).await.unwrap().as_deref(), Some(b"survives".as_slice()));
    assert_eq!(reopened.get("state".into(), "short_ttl".into()).await.unwrap(), None, "expired TTL key must not resurrect on reload");
    assert_eq!(reopened.get("state".into(), "churn".into()).await.unwrap().as_deref(), Some(b"val-31".as_slice()));
    assert_eq!(reopened.get("state".into(), "tmp".into()).await.unwrap(), None);

    let ver_entry = reopened.get_versioned("state".into(), "ver".into()).await.unwrap().expect("ver key must survive reload");
    assert_eq!(ver_entry.value, b"v2");
    assert_eq!(ver_entry.version, v_after_cas);

    // Next CAS after reload must strictly exceed prior version floor.
    let cas3 = reopened.compare_and_swap("state".into(), "ver".into(), Some(v_after_cas), b"v3".to_vec(), None).await.unwrap();
    match cas3 {
      KvCasResult::Swapped { version } => assert!(version > v_after_cas, "CAS version must remain strictly monotonic across restart"),
      other => panic!("expected Swapped after reload, got {other:?}"),
    }
  }

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn kv_router_dispatches_per_store_and_enforces_caller_capabilities() {
  use cordis_package_wasm::bridges::{FileKvBackend, KvRouter, KvStore, kv_rpc_service_with_backend};
  use cordis_package_wasm::wire::services::kv::{KvGetRequest, KvGetResponse, KvSetRequest};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};
  use std::collections::HashSet;

  let dir = std::env::temp_dir().join(format!("cordis-kv-router-test-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();

  let cache_store = KvStore::new();
  let file_backend = Arc::new(FileKvBackend::open(&dir).expect("open FileKvBackend"));
  let default_store = KvStore::new();

  let router = KvRouter::new().with_store("cache", Arc::new(cache_store.clone())).with_store("state", file_backend.clone()).with_default(Arc::new(default_store.clone()));

  let svc = kv_rpc_service_with_backend(Arc::new(router));
  let limits = WasmResourceLimits::default();
  let allowed_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(Arc::new(HashSet::from(["cache".into(), "state".into(), "fallback".into()])));
  let denied_caller = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(Arc::new(HashSet::from(["cache".into()])));

  // Writes to "cache" hit cache_store only.
  svc.call_with_context(&allowed_caller, "set", encode_postcard(&KvSetRequest { store: "cache".into(), key: "k".into(), value: b"in-mem".to_vec() }).unwrap()).await.unwrap();
  assert_eq!(cache_store.get("cache", "k").as_deref(), Some(b"in-mem".as_slice()));
  assert_eq!(default_store.get("cache", "k"), None);

  // Writes to "state" hit FileKvBackend only.
  svc.call_with_context(&allowed_caller, "set", encode_postcard(&KvSetRequest { store: "state".into(), key: "k".into(), value: b"on-disk".to_vec() }).unwrap()).await.unwrap();
  assert_eq!(file_backend.store().get("state", "k").as_deref(), Some(b"on-disk".as_slice()));
  assert_eq!(cache_store.get("state", "k"), None);

  // Writes to "fallback" hit default_store.
  svc.call_with_context(&allowed_caller, "set", encode_postcard(&KvSetRequest { store: "fallback".into(), key: "k".into(), value: b"def".to_vec() }).unwrap()).await.unwrap();
  let got: KvGetResponse =
    decode_postcard(&svc.call_with_context(&allowed_caller, "get", encode_postcard(&KvGetRequest { store: "fallback".into(), key: "k".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(got.value.as_deref(), Some(b"def".as_slice()));
  assert_eq!(default_store.get("fallback", "k").as_deref(), Some(b"def".as_slice()));

  // Unauthorized store access is rejected by caller.check_kv_store before hitting any backend.
  let err = svc.call_with_context(&denied_caller, "get", encode_postcard(&KvGetRequest { store: "state".into(), key: "k".into() }).unwrap()).await.unwrap_err();
  assert!(err.contains("state"), "expected unauthorized store error mentioning 'state', got: {err}");

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn manifestless_into_component_under_strict_trust_rejects_unsigned_compiled_plugin() {
  let wasm = build_plugin(1);
  let allow_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled = allow_loader.compile(WasmSource::bytes("unsigned-plugin", wasm), CompileOptions::default()).await.expect("AllowUnsigned compile").expect("compiled plugin");
  assert_eq!(compiled.signer_key_id(), None);

  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::Strict);
  assert_eq!(strict_loader.ledger_len(), 0);
  let err = strict_loader
    .into_component(compiled, ComponentOptions { inject: Inject::default(), manifest: None, observer: None })
    .err()
    .expect("Strict loader must reject unsigned plugin in manifestless into_component");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }), "expected UnsignedPluginRejected, got {err:?}");
  assert_eq!(strict_loader.ledger_len(), 1, "expected wasm.rejected ledger entry");
}

#[tokio::test]
async fn raised_max_payload_bytes_is_honored_by_kv_host_bridge() {
  use cordis_package_wasm::bridges::kv::{KvStore, kv_rpc_service};
  use cordis_package_wasm::wire::codec::{decode_bounded, encode_bounded};
  use cordis_package_wasm::wire::services::kv::{KvGetRequest, KvGetResponse, KvSetRequest};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext};
  use std::collections::HashSet;

  let max_payload_bytes = 2 * 1024 * 1024;
  let big_value = vec![0xABu8; 1_500_000];
  let store = KvStore::new().with_max_total_bytes(8 * 1024 * 1024);
  let svc = kv_rpc_service(store);
  let limits = WasmResourceLimits { max_payload_bytes, ..WasmResourceLimits::default() };
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(Arc::new(HashSet::from(["big".into()])));

  let set_req = encode_bounded(&KvSetRequest { store: "big".into(), key: "blob".into(), value: big_value.clone() }, max_payload_bytes).unwrap();
  svc.call_with_context(&caller, "set", set_req).await.expect("kv set > 1 MiB must succeed when max_payload_bytes is 2 MiB");

  let get_req = encode_bounded(&KvGetRequest { store: "big".into(), key: "blob".into() }, max_payload_bytes).unwrap();
  let get_raw = svc.call_with_context(&caller, "get", get_req).await.expect("kv get > 1 MiB must succeed when max_payload_bytes is 2 MiB");
  let resp: KvGetResponse = decode_bounded(&get_raw, max_payload_bytes).unwrap();
  assert_eq!(resp.value.as_deref(), Some(big_value.as_slice()));
}

#[tokio::test]
async fn multi_instance_affinity_reentrancy_rejects_without_deadlock() {
  use cordis_package_wasm::{WasmInstanceAffinity, WasmPluginHandleSlot, WasmResourceLimits};
  use std::sync::Mutex;

  let svc_name = "reenter_pinned";
  let wasm = build_rpc_caller_plugin_wasm(svc_name, "loop");
  let limits = WasmResourceLimits { max_instances: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits)
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::Allowlist(WasmCapabilitySet::default().with_allowed_inject([svc_name])));
  let compiled = loader.compile(WasmSource::bytes("reenter-plugin", wasm), CompileOptions::default()).await.unwrap().unwrap();

  let ctx = Context::new();
  let handle_slot = WasmPluginHandleSlot::new();
  let slot_for_svc = handle_slot.clone();
  let target_affinity: Arc<Mutex<Option<WasmInstanceAffinity>>> = Arc::new(Mutex::new(None));
  let affinity_for_svc = Arc::clone(&target_affinity);
  let _disp = ctx
    .provide_named(
      svc_name,
      Arc::new(WasmRpcService::new(svc_name, move |_m, p| {
        let slot = slot_for_svc.clone();
        let aff = *affinity_for_svc.lock().unwrap();
        Box::pin(async move {
          let Some(affinity) = aff else {
            return Ok(p);
          };
          let handle = slot.get().ok_or_else(|| "missing handle".to_owned())?;
          let res: Result<Vec<u8>, _> = handle.call_service_typed_on_instance(affinity, "self", "run", &b"nested".to_vec()).await;
          match res {
            Ok(bytes) => Ok(bytes),
            Err(err) => Err(err.to_string()),
          }
        })
      })),
    )
    .unwrap();

  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from_names([svc_name]), manifest: None, observer: Some(obs.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();
  handle_slot.set(handle.clone());

  // Probe once to obtain the concrete WasmInstanceAffinity for instance #1.
  let (echoed, affinity): (Vec<u8>, WasmInstanceAffinity) = handle.call_service_typed_with_affinity("self", "run", &b"probe".to_vec()).await.expect("initial probe must succeed");
  assert_eq!(echoed, b"probe");
  *target_affinity.lock().unwrap() = Some(affinity);

  // Calling instance #1 which re-enters targeting instance #1 must fail immediately rather than deadlock.
  let res = tokio::time::timeout(std::time::Duration::from_secs(5), handle.call_service_typed_on_instance::<Vec<u8>, Vec<u8>>(affinity, "self", "run", &b"outer".to_vec()))
    .await
    .expect("same-instance affinity re-entrancy must not deadlock");
  let err = res.expect_err("same-instance affinity re-entrancy must be rejected");
  assert!(err.to_string().contains("re-entrant"), "expected re-entrant error, got: {err}");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn kv_cas_missing_store_does_not_allocate_bucket_and_overflow_ttl_rejected_with_clock_offset() {
  use cordis_package_wasm::bridges::kv::{FileKvBackend, KvBackend, KvStore};
  use cordis_package_wasm::wire::services::kv::{KvCasResult, KvSetEntry};
  use std::time::Duration;

  let store = KvStore::new();
  let res = store.compare_and_swap("ghost-store".into(), "k".into(), Some(1), b"v".to_vec(), Some(10_000)).unwrap();
  assert_eq!(res, KvCasResult::Conflict { current_version: None });
  assert_eq!(store.total_keys(), 0);
  assert_eq!(store.store_bytes("ghost-store"), 0);

  // Advance clock by a large offset so u64::MAX - 500 overflows when combined with clock_offset_ms.
  store.advance_clock(Duration::from_millis(1_000));
  let overflowing_ttl = u64::MAX - 500;
  assert!(store.set("s".into(), "k".into(), b"v".to_vec(), Some(overflowing_ttl)).is_err());
  assert!(store.increment("s".into(), "c".into(), 1, Some(overflowing_ttl)).is_err());
  assert!(store.compare_and_swap("s".into(), "k".into(), None, b"v".to_vec(), Some(overflowing_ttl)).is_err());
  assert!(store.set_many("s".into(), vec![KvSetEntry { key: "k".into(), value: b"v".to_vec(), ttl_ms: Some(overflowing_ttl) }], None).is_err());

  // FileKvBackend also rejects overflowing wall-clock TTLs atomically.
  let dir = TempDir::new("kv-ttl-overflow");
  let file_backend = FileKvBackend::open(dir.path()).expect("open FileKvBackend");
  assert!(file_backend.set("s".into(), "k".into(), b"v".to_vec(), Some(u64::MAX)).await.is_err());
  assert!(file_backend.increment("s".into(), "c".into(), 1, Some(u64::MAX)).await.is_err());
  assert!(file_backend.compare_and_swap("s".into(), "k".into(), None, b"v".to_vec(), Some(u64::MAX)).await.is_err());
  assert!(file_backend.set_many("s".into(), vec![KvSetEntry { key: "k".into(), value: b"v".to_vec(), ttl_ms: Some(u64::MAX) }], None).await.is_err());
  assert_eq!(file_backend.store().get("s", "k"), None, "overflowing TTL must not leave partial in-memory state");
}

#[tokio::test]
async fn zero_arg_host_bridges_reject_trailing_bytes() {
  use cordis_package_wasm::bridges::{VariablesStore, env_rpc_service_with_keys, variables_rpc_service};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext};
  use std::collections::HashSet;

  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits);

  let env_svc = env_rpc_service_with_keys(HashSet::new(), |_| None);
  assert!(env_svc.call_with_context(&caller, "list_keys", Vec::new()).await.is_ok());
  let err = env_svc.call_with_context(&caller, "list_keys", vec![0x01]).await.unwrap_err();
  assert!(err.contains("trailing"), "env.list_keys must reject trailing bytes, got: {err}");

  let var_svc = variables_rpc_service(VariablesStore::new());
  assert!(var_svc.call_with_context(&caller, "list_keys", Vec::new()).await.is_ok());
  let err = var_svc.call_with_context(&caller, "list_keys", vec![0x01]).await.unwrap_err();
  assert!(err.contains("trailing"), "variables.list_keys must reject trailing bytes, got: {err}");
}

#[cfg(feature = "bridge-timer")]
#[tokio::test]
async fn timer_bridge_rejects_trailing_bytes_and_oversized_named_timer_name() {
  use cordis_package_wasm::bridges::timer::timer_rpc_service;
  use cordis_package_wasm::wire::services::timer::{ConflictPolicy, NamedTimerKind, ScheduleNamedTimerRequest};
  use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext, encode_postcard};
  use std::collections::HashSet;

  let ctx = Context::new();
  let svc = timer_rpc_service(ctx);
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::from(["tick".into()])), &limits);

  assert!(svc.call_with_context(&caller, "list_named", Vec::new()).await.is_ok());
  let err = svc.call_with_context(&caller, "list_named", vec![0x01]).await.unwrap_err();
  assert!(err.contains("trailing"), "timer.list_named must reject trailing bytes, got: {err}");

  let oversized = ScheduleNamedTimerRequest { name: "a".repeat(257), kind: NamedTimerKind::Timeout { delay_ms: 100 }, event_name: "tick".into(), payload: Vec::new(), policy: ConflictPolicy::Replace };
  let err = svc.call_with_context(&caller, "schedule_named", encode_postcard(&oversized).unwrap()).await.unwrap_err();
  assert!(err.contains("exceeds maximum allowed"), "oversized timer name must be rejected, got: {err}");
}
