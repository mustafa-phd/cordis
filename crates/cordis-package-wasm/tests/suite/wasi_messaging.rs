//! Real compiled WASI messaging (`wasi:messaging/{types,producer,request-reply,incoming-handler}@0.2.0-draft`) component tests.
use super::common_wat::{
  build_wasi_messaging_client_wasm, build_wasi_messaging_handler_wasm, enc_wasi_messaging_publish_opts as enc_publish_opts, enc_wasi_messaging_publish_payload as enc_topic_payload,
  enc_wasi_messaging_request_opts as enc_request_opts, enc_wasi_messaging_request_payload as enc_request_payload,
};
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, default_loader, mem_mod_wat, mount_compiled, mount_loaded, permissive_loader};
use cordis_core::{Context, Fiber, Inject};
use cordis_package_wasm::{
  BrokerMessage, BrokerRequestOptions, CompileOptions, DEFAULT_MAX_MESSAGING_METADATA_ENTRIES, DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS, DEFAULT_MAX_MESSAGING_TOPIC_BYTES, MessagingBackend,
  MessagingBroker, MessagingError, MessagingTopicMatcher, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmComponentWorld, WasmHostError, WasmPluginConfig, WasmPluginHandle, WasmPluginLoader,
  WasmPluginManifest, WasmResourceLimits, WasmRpcCallerContext, WasmSource, WasmTrapKind, decl_wasm_manifest_schema, manifest_canonical_digest, validate_messaging_topic,
  validate_messaging_topic_pattern,
};
use futures_util::future::BoxFuture;
use std::{
  sync::{
    Arc, Barrier, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

async fn load_messaging_handle(loader: &WasmPluginLoader, name: &str, wasm: Vec<u8>) -> Result<(Context, Fiber, WasmPluginHandle), WasmHostError> {
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, loader, name, wasm).await?;
  Ok((ctx, fiber, handle))
}

fn build_wasi_messaging_client_component() -> Vec<u8> {
  build_wasi_messaging_client_wasm("application/octet-stream", "wasm-producer")
}

fn build_wasi_messaging_handler_component(spin_forever: bool) -> Vec<u8> {
  build_wasi_messaging_handler_wasm("echo:", spin_forever)
}

#[tokio::test]
async fn wasi_messaging_producer_publishes_to_memory_broker_subscribers() {
  let (broker, mem) = MessagingBroker::in_memory();
  let (sub, mut rx) = mem.subscribe_channel("orders.created", 8);
  assert_eq!(mem.subscriber_count("orders.created"), 1);

  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["orders.created"]).expect("allow topics");
  assert!(loader.messaging_broker().is_some());
  let (_ctx, _fiber, handle) = load_messaging_handle(&loader, "msg-producer", build_wasi_messaging_client_component()).await.expect("load producer");

  let resp = handle.call_service_bytes("svc", "publish", &enc_topic_payload("orders.created", b"order-42")).await.expect("publish call");
  assert_eq!(resp, b"ok");

  let received = rx.recv().await.expect("subscriber receives published message");
  assert_eq!(received.topic.as_deref(), Some("orders.created"));
  assert_eq!(received.data, b"order-42");
  assert_eq!(received.content_type.as_deref(), Some("application/octet-stream"));
  assert_eq!(received.metadata, vec![("origin".to_owned(), "wasm-producer".to_owned())]);

  drop(sub);
  assert_eq!(mem.subscriber_count("orders.created"), 0);
}

#[tokio::test]
async fn wasi_messaging_request_reply_round_trip_and_timeout() {
  let (broker, mem) = MessagingBroker::in_memory();
  let _ok_sub = mem.register_request_handler("math.double", |msg| {
    Box::pin(async move {
      let mut out = msg.data.clone();
      out.extend_from_slice(&msg.data);
      Ok(vec![BrokerMessage::new(out)])
    })
  });
  let _slow_sub = mem.register_request_handler("slow.topic", |_msg| Box::pin(std::future::pending()));
  assert_eq!(mem.request_handler_count("math.double"), 1);

  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["math.double", "slow.topic"]).expect("allow topics");
  let (_ctx, _fiber, handle) = load_messaging_handle(&loader, "msg-rr", build_wasi_messaging_client_component()).await.expect("load rr");

  let reply = handle.call_service_bytes("svc", "request", &enc_request_payload("math.double", 1_000, b"abc")).await.expect("request succeeds");
  assert_eq!(reply, b"abcabc");

  let timeout_err = handle.call_service_bytes("svc", "request", &enc_request_payload("slow.topic", 20, b"ping")).await.expect_err("slow request times out");
  assert!(timeout_err.to_string().contains("timeout"), "expected timeout error, got: {timeout_err}");
}

#[tokio::test]
async fn wasi_messaging_incoming_handler_world_and_plugin_to_plugin_request_reply() {
  let (broker, mem) = MessagingBroker::in_memory();
  let handler_wasm = build_wasi_messaging_handler_component(false);

  let handler_loader = default_loader().with_messaging_broker(broker.clone()).with_allowed_messaging_topics(["rpc.echo"]).expect("allow topics");
  let compiled = handler_loader.compile(WasmSource::bytes("echo-handler", handler_wasm.clone()), CompileOptions::default()).await.expect("compile handler").expect("compiled");
  assert_eq!(compiled.world(), WasmComponentWorld::WasiMessagingHandler);

  let (_hctx, _hfiber, handler_handle) = load_messaging_handle(&handler_loader, "echo-handler", handler_wasm).await.expect("load handler");
  assert_eq!(handler_handle.world(), WasmComponentWorld::WasiMessagingHandler);

  // Direct host -> WasiMessagingHandler invocation.
  let direct = handler_handle.handle_wasi_messaging_message(BrokerMessage::new(b"hello".to_vec()).with_topic("rpc.echo")).await.expect("direct handler call");
  assert_eq!(direct.len(), 1);
  assert_eq!(direct[0].data, b"echo:hello");
  assert_eq!(direct[0].content_type.as_deref(), Some("text/plain"));

  // Plugin-to-plugin request-reply via MemoryMessagingBackend::subscribe_plugin.
  let _plugin_sub = mem.subscribe_plugin("rpc.echo", handler_handle);
  let client_loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["rpc.echo"]).expect("allow topics");
  let (_cctx, _cfiber, client_handle) = load_messaging_handle(&client_loader, "msg-client", build_wasi_messaging_client_component()).await.expect("load client");

  let reply = client_handle.call_service_bytes("svc", "request", &enc_request_payload("rpc.echo", 2_000, b"world")).await.expect("plugin-to-plugin request-reply");
  assert_eq!(reply, b"echo:world");
}

#[tokio::test]
async fn wasi_messaging_capability_denial_blocks_disallowed_topics_and_unattached_broker() {
  let (broker, mem) = MessagingBroker::in_memory();
  let (_sub, mut rx) = mem.subscribe_channel("secret.topic", 4);
  let _rr_sub = mem.register_request_handler("secret.topic", |_| Box::pin(async { Ok(vec![BrokerMessage::new(b"leaked".to_vec())]) }));

  // Deny-by-default: only "public.topic" is allowed, "secret.topic" is denied.
  let loader = default_loader().with_messaging_broker(broker.clone()).with_allowed_messaging_topics(["public.topic"]).expect("allow topics");
  let (_ctx, _fiber, handle) = load_messaging_handle(&loader, "restricted-client", build_wasi_messaging_client_component()).await.expect("load client");

  let pub_err = handle.call_service_bytes("svc", "publish", &enc_topic_payload("secret.topic", b"nope")).await.expect_err("disallowed publish must fail");
  assert!(pub_err.to_string().contains("capability denied"), "expected capability denial, got: {pub_err}");
  assert!(rx.try_recv().is_err(), "denied publish must not leak message to subscriber");

  let req_err = handle.call_service_bytes("svc", "request", &enc_request_payload("secret.topic", 1_000, b"nope")).await.expect_err("disallowed request must fail");
  assert!(req_err.to_string().contains("capability denied"), "expected capability denial, got: {req_err}");

  // Inbound handler also enforces allowed_messaging_topics (deny-by-default).
  let handler_loader = default_loader().with_messaging_broker(broker);
  let (_hctx, _hfiber, handler) = load_messaging_handle(&handler_loader, "restricted-handler", build_wasi_messaging_handler_component(false)).await.expect("load handler");
  let inbound_err = handler.handle_wasi_messaging_message(BrokerMessage::new(b"hi".to_vec()).with_topic("secret.topic")).await.expect_err("disallowed inbound topic must fail");
  assert!(matches!(&inbound_err, WasmHostError::Plugin { source, .. } if matches!(&**source, WasmHostError::CapabilityDenied(_))), "expected CapabilityDenied, got: {inbound_err}");

  // Unattached broker returns a clean connection error.
  let no_broker_loader = default_loader().with_allowed_messaging_topics(["public.topic"]).expect("allow topics");
  let (_nctx, _nfiber, no_broker_handle) = load_messaging_handle(&no_broker_loader, "no-broker", build_wasi_messaging_client_component()).await.expect("load no-broker");
  let conn_err = no_broker_handle.call_service_bytes("svc", "publish", &enc_topic_payload("public.topic", b"x")).await.expect_err("missing broker must fail");
  assert!(conn_err.to_string().contains("not attached"), "expected not-attached error, got: {conn_err}");
}

#[tokio::test]
async fn wasi_messaging_incoming_handler_enforces_fuel_and_payload_limits() {
  let (broker, _mem) = MessagingBroker::in_memory();
  let limits = WasmResourceLimits { initial_fuel: Some(50_000), max_payload_bytes: 128, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_messaging_broker(broker).with_allowed_messaging_topics(["jobs"]).expect("allow topics");

  // Fuel exhaustion on tight-loop incoming-handler.
  let (_sctx, _sfiber, spin_handle) = load_messaging_handle(&loader, "spin-handler", build_wasi_messaging_handler_component(true)).await.expect("load spin handler");
  let fuel_err = spin_handle.handle_wasi_messaging_message(BrokerMessage::new(b"go".to_vec()).with_topic("jobs")).await.expect_err("infinite loop must trap out of fuel");
  assert!(matches!(fuel_err.trap_kind(), Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel trap, got: {fuel_err}");

  // Oversized inbound payload rejected before guest execution.
  let (_ectx, _efiber, echo_handle) = load_messaging_handle(&loader, "echo-bounded", build_wasi_messaging_handler_component(false)).await.expect("load echo handler");
  let big_err = echo_handle.handle_wasi_messaging_message(BrokerMessage::new(vec![b'A'; 256]).with_topic("jobs")).await.expect_err("oversized payload must fail");
  assert!(matches!(&big_err, WasmHostError::Plugin { source, .. } if matches!(&**source, WasmHostError::PayloadTooLarge { .. })), "expected PayloadTooLarge, got: {big_err}");
}

struct CountingCustomBackend {
  published: Arc<AtomicUsize>,
}

impl MessagingBackend for CountingCustomBackend {
  fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>> {
    Box::pin(std::future::ready(Ok(format!("custom:{broker_name}"))))
  }
  fn disconnect(&self, _connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>> {
    Box::pin(std::future::ready(Ok(())))
  }
  fn publish(&self, _connection_id: &str, _topic: String, _message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> {
    self.published.fetch_add(1, Ordering::AcqRel);
    Box::pin(std::future::ready(Ok(())))
  }
  fn request(&self, _connection_id: &str, topic: String, message: BrokerMessage, _options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
    let mut reply = format!("custom:{topic}:").into_bytes();
    reply.extend_from_slice(&message.data);
    Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(reply)])))
  }
}

#[tokio::test]
async fn wasi_messaging_custom_backend_pluggability() {
  let published = Arc::new(AtomicUsize::new(0));
  let broker = MessagingBroker::new(CountingCustomBackend { published: Arc::clone(&published) });
  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["ext.events", "ext.rpc"]).expect("allow topics");
  let (_ctx, _fiber, handle) = load_messaging_handle(&loader, "custom-broker-client", build_wasi_messaging_client_component()).await.expect("load client");

  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("ext.events", b"hi")).await.expect("publish"), b"ok");
  assert_eq!(published.load(Ordering::Acquire), 1);

  let reply = handle.call_service_bytes("svc", "request", &enc_request_payload("ext.rpc", 500, b"ping")).await.expect("request");
  assert_eq!(reply, b"custom:ext.rpc:ping");
}

#[tokio::test]
async fn wasi_messaging_manifest_schema_digest_and_capability_clamping() {
  assert!(validate_messaging_topic("orders.created").is_ok());
  assert!(validate_messaging_topic("").is_err());
  assert!(validate_messaging_topic("   ").is_err());
  assert!(validate_messaging_topic("bad\0topic").is_err());

  let base = WasmPluginManifest::new("msg-plugin");
  assert!(!base.has_policy_overrides());
  let with_topics = base.clone().with_allowed_messaging_topics(["a.topic", "b.topic"]);
  assert!(with_topics.has_policy_overrides());
  assert!(with_topics.validate().is_ok());
  assert_ne!(manifest_canonical_digest(&base), manifest_canonical_digest(&with_topics));

  let invalid = WasmPluginManifest::new("bad").with_allowed_messaging_topics(["   "]);
  assert!(invalid.validate().is_err());

  let caps = WasmCapabilitySet::from_manifest(&with_topics).expect("caps");
  let ceiling = WasmCapabilitySet::deny_all().with_allowed_messaging_topics(["b.topic", "c.topic"]).expect("allow topics");
  let clamped = caps.clamp_to(&ceiling);
  assert!(!clamped.allowed_messaging_topics().contains("a.topic"));
  assert!(clamped.allowed_messaging_topics().contains("b.topic"));
  assert!(!clamped.allowed_messaging_topics().contains("c.topic"));

  // Verify declarative manifest schema accepts allowed_messaging_topics.
  let schema_dbg = format!("{:?}", decl_wasm_manifest_schema());
  assert!(schema_dbg.contains("allowed_messaging_topics"));

  // Verify manifest clamping works end-to-end when mounting a component.
  let (broker, mem) = MessagingBroker::in_memory();
  let (_sub, mut rx) = mem.subscribe_channel("b.topic", 4);
  let loader = default_loader().with_messaging_broker(broker).with_capabilities(ceiling);
  let compiled = loader.compile(WasmSource::bytes("clamped-msg", build_wasi_messaging_client_component()), CompileOptions::default()).await.expect("compile").expect("compiled");
  let ctx = Context::new();
  let (_fiber, handle, _obs) = mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(with_topics), WasmPluginConfig::empty(), None).await;

  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("b.topic", b"ok")).await.expect("allowed by intersection"), b"ok");
  assert_eq!(rx.recv().await.expect("received").data, b"ok");
  let denied = handle.call_service_bytes("svc", "publish", &enc_topic_payload("a.topic", b"no")).await.expect_err("clamped out by ceiling");
  assert!(denied.to_string().contains("capability denied"), "expected capability denied, got: {denied}");
}

struct TrackingDisconnectBackend {
  next_id: Arc<AtomicUsize>,
  connects: Arc<AtomicUsize>,
  disconnects: Arc<AtomicUsize>,
  disconnect_notify: Arc<tokio::sync::Notify>,
}

impl MessagingBackend for TrackingDisconnectBackend {
  fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>> {
    let id = self.next_id.fetch_add(1, Ordering::AcqRel) + 1;
    self.connects.fetch_add(1, Ordering::AcqRel);
    Box::pin(std::future::ready(Ok(format!("track-{broker_name}-{id}"))))
  }
  fn disconnect(&self, _connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>> {
    let disconnects = Arc::clone(&self.disconnects);
    let notify = Arc::clone(&self.disconnect_notify);
    Box::pin(async move {
      tokio::task::yield_now().await;
      disconnects.fetch_add(1, Ordering::AcqRel);
      notify.notify_waiters();
      Ok(())
    })
  }
  fn publish(&self, _connection_id: &str, _topic: String, _message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> {
    Box::pin(std::future::ready(Ok(())))
  }
  fn request(&self, _connection_id: &str, _topic: String, _message: BrokerMessage, _options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
    Box::pin(std::future::ready(Ok(Vec::new())))
  }
}

fn build_wasi_messaging_drop_trap_component() -> Vec<u8> {
  let mem = mem_mod_wat(2, 8192, "");
  let wat = format!(
    r#"(component
      (import "wasi:messaging/types@0.2.0-draft" (instance $m-types
        (type $err-def (variant
          (case "timeout")
          (case "connection" string)
          (case "permission-denied" string)
          (case "invalid-data" string)
          (case "other" string)
        ))
        (export "error" (type $err (eq $err-def)))
        (export "client" (type $client (sub resource)))
        (export "[static]client.connect" (func (param "name" string) (result (result (own $client) (error $err)))))
        (export "[method]client.disconnect" (func (param "self" (borrow $client)) (result (result (error $err)))))
      ))
      (alias export $m-types "client" (type $client-ty))
      (alias export $m-types "[static]client.connect" (func $f-connect))
      (alias export $m-types "[method]client.disconnect" (func $f-disconnect))
      {mem}
      (core func $c-connect (canon lower (func $f-connect) (memory $memory) (realloc $realloc)))
      (core func $c-disconnect (canon lower (func $f-disconnect) (memory $memory) (realloc $realloc)))
      (core func $c-drop-client (canon resource.drop $client-ty))
      (core module $guest
        (import "env" "memory" (memory 2))
        (import "env" "connect" (func $connect (param i32 i32 i32)))
        (import "env" "disconnect" (func $disconnect (param i32 i32)))
        (import "env" "drop_client" (func $drop_client (param i32)))
        (data (i32.const 64) "default")
        (data (i32.const 80) "ok")
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $client i32)
          (local $mode i32)
          (call $connect (i32.const 64) (i32.const 7) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
          (local.set $client (i32.load (i32.const 516)))
          (local.set $mode (i32.load8_u (local.get $mp)))
          ;; 'k' (107): keep client open in resource table without disconnect or drop_client
          (if (i32.eq (local.get $mode) (i32.const 107))
            (then
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 80))
              (i32.store (i32.const 4104) (i32.const 2))
              (return (i32.const 4096))))
          ;; 'd' (100): drop client without calling disconnect
          (if (i32.eq (local.get $mode) (i32.const 100))
            (then
              (call $drop_client (local.get $client))
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 80))
              (i32.store (i32.const 4104) (i32.const 2))
              (return (i32.const 4096))))
          ;; 't' (116): trap while holding open client
          (if (i32.eq (local.get $mode) (i32.const 116))
            (then (unreachable)))
          ;; 'x' (120): explicit disconnect then drop
          (call $disconnect (local.get $client) (i32.const 544))
          (if (i32.ne (i32.load8_u (i32.const 544)) (i32.const 0)) (then (unreachable)))
          (call $drop_client (local.get $client))
          (i32.store (i32.const 4096) (i32.const 0))
          (i32.store (i32.const 4100) (i32.const 80))
          (i32.store (i32.const 4104) (i32.const 2))
          (i32.const 4096)
        )
      )
      (core instance $impl_inst (instantiate $guest (with "env" (instance
        (export "memory" (memory $memory))
        (export "connect" (func $c-connect))
        (export "disconnect" (func $c-disconnect))
        (export "drop_client" (func $c-drop-client))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("valid drop/trap messaging component wat")
}

#[tokio::test]
async fn wasi_messaging_client_drop_and_trap_disconnect_broker() {
  let connects = Arc::new(AtomicUsize::new(0));
  let disconnects = Arc::new(AtomicUsize::new(0));
  let disconnect_notify = Arc::new(tokio::sync::Notify::new());
  let broker = MessagingBroker::new(TrackingDisconnectBackend {
    next_id: Arc::new(AtomicUsize::new(0)),
    connects: Arc::clone(&connects),
    disconnects: Arc::clone(&disconnects),
    disconnect_notify: Arc::clone(&disconnect_notify),
  });
  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["drop.topic"]).expect("allow topics");
  let wasm = build_wasi_messaging_drop_trap_component();
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "drop-trap-msg", wasm.clone()).await.expect("load drop-trap");

  let wait_for_disconnects = |expected: usize| {
    let disconnects = Arc::clone(&disconnects);
    let notify = Arc::clone(&disconnect_notify);
    async move {
      loop {
        let notified = notify.notified();
        if disconnects.load(Ordering::Acquire) >= expected {
          break;
        }
        notified.await;
      }
    }
  };

  // 1. Guest drops connected client without calling client.disconnect -> Drop disconnects it.
  assert_eq!(handle.call_service_bytes("svc", "drop_only", b"").await.expect("drop_only"), b"ok");
  wait_for_disconnects(1).await;
  assert_eq!(connects.load(Ordering::Acquire), 1);
  assert_eq!(disconnects.load(Ordering::Acquire), 1);

  // 2. Guest traps while holding an open client -> store teardown drops client and disconnects it.
  assert!(handle.call_service_bytes("svc", "trap_open", b"").await.is_err(), "trap_open must trap");
  wait_for_disconnects(2).await;
  assert_eq!(connects.load(Ordering::Acquire), 2);
  assert_eq!(disconnects.load(Ordering::Acquire), 2);

  // 3. Explicit client.disconnect followed by drop -> disconnects exactly once (no double-disconnect).
  assert_eq!(handle.call_service_bytes("svc", "explicit_then_drop", b"").await.expect("explicit_then_drop"), b"ok");
  wait_for_disconnects(3).await;
  tokio::task::yield_now().await;
  assert_eq!(connects.load(Ordering::Acquire), 3);
  assert_eq!(disconnects.load(Ordering::Acquire), 3);

  fiber.dispose().await.expect("dispose");

  // 4. Verify MemoryMessagingBackend also removes dropped connections without leaking MemoryState::connections.
  let (mem_broker, mem) = MessagingBroker::in_memory();
  let mem_loader = default_loader().with_messaging_broker(mem_broker).with_allowed_messaging_topics(["drop.topic"]).expect("allow topics");
  let (_mctx, mfiber, mhandle) = load_messaging_handle(&mem_loader, "mem-drop-msg", wasm).await.expect("load mem drop");
  assert_eq!(mhandle.call_service_bytes("svc", "drop_only", b"").await.expect("mem drop_only"), b"ok");
  // Connection "mem-1" was created and dropped; disconnecting it again must report already disconnected.
  assert!(mem.disconnect("mem-1").await.is_err(), "dropped MemoryMessagingBackend connection must already be removed");
  mfiber.dispose().await.expect("dispose mem");
}

#[tokio::test]
async fn wasi_messaging_client_drop_outside_tokio_runtime_disconnects_via_captured_handle() {
  let connects = Arc::new(AtomicUsize::new(0));
  let disconnects = Arc::new(AtomicUsize::new(0));
  let disconnect_notify = Arc::new(tokio::sync::Notify::new());
  let broker = MessagingBroker::new(TrackingDisconnectBackend {
    next_id: Arc::new(AtomicUsize::new(0)),
    connects: Arc::clone(&connects),
    disconnects: Arc::clone(&disconnects),
    disconnect_notify: Arc::clone(&disconnect_notify),
  });
  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["drop.topic"]).expect("allow topics");
  let wasm = build_wasi_messaging_drop_trap_component();
  let (ctx, fiber, handle) = load_messaging_handle(&loader, "drop-off-runtime-msg", wasm).await.expect("load drop-off-runtime");

  // Keep a connected client open in the instance's resource table.
  assert_eq!(handle.call_service_bytes("svc", "keep_open", b"").await.expect("keep_open"), b"ok");
  assert_eq!(connects.load(Ordering::Acquire), 1);
  assert_eq!(disconnects.load(Ordering::Acquire), 0);

  // Dispose and drop the plugin on a plain OS thread with NO Tokio runtime context so
  // WasiMessagingClient::drop executes outside Tokio and must use its captured runtime handle.
  struct ThreadWaker(std::thread::Thread);
  impl std::task::Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
      self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.unpark();
    }
  }
  let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
  std::thread::spawn(move || {
    assert!(tokio::runtime::Handle::try_current().is_err(), "drop thread must not have a Tokio runtime context");
    let waker = std::task::Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fiber.dispose());
    loop {
      match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(res) => {
          res.expect("dispose on non-Tokio thread");
          break;
        }
        std::task::Poll::Pending => std::thread::park(),
      }
    }
    drop(handle);
    drop(ctx);
    let _ = dropped_tx.send(());
  });
  dropped_rx.await.expect("drop thread must finish");

  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let notified = disconnect_notify.notified();
      if disconnects.load(Ordering::Acquire) >= 1 {
        break;
      }
      notified.await;
    }
  })
  .await
  .expect("WasiMessagingClient::drop must disconnect via captured runtime handle even outside Tokio context");

  assert_eq!(connects.load(Ordering::Acquire), 1);
  assert_eq!(disconnects.load(Ordering::Acquire), 1);
}

fn build_wasi_messaging_metadata_bounds_component() -> Vec<u8> {
  let mem = mem_mod_wat(4, 16384, "");
  let wat = format!(
    r#"(component
      (import "wasi:messaging/types@0.2.0-draft" (instance $m-types
        (type $meta-def (list (tuple string string)))
        (export "metadata" (type $meta (eq $meta-def)))
        (export "message" (type $msg (sub resource)))
        (export "[constructor]message" (func (param "data" (list u8)) (result (own $msg))))
        (export "[method]message.add-metadata" (func (param "self" (borrow $msg)) (param "key" string) (param "value" string)))
        (export "[method]message.set-metadata" (func (param "self" (borrow $msg)) (param "metadata" $meta)))
        (export "[method]message.remove-metadata" (func (param "self" (borrow $msg)) (param "key" string)))
        (export "[method]message.metadata" (func (param "self" (borrow $msg)) (result (option $meta))))
      ))
      (alias export $m-types "message" (type $msg-ty))
      (alias export $m-types "[constructor]message" (func $f-msg-new))
      (alias export $m-types "[method]message.add-metadata" (func $f-msg-add-meta))
      (alias export $m-types "[method]message.set-metadata" (func $f-msg-set-meta))
      (alias export $m-types "[method]message.remove-metadata" (func $f-msg-rm-meta))
      (alias export $m-types "[method]message.metadata" (func $f-msg-meta))
      {mem}
      (core func $c-msg-new (canon lower (func $f-msg-new) (memory $memory) (realloc $realloc)))
      (core func $c-msg-add-meta (canon lower (func $f-msg-add-meta) (memory $memory) (realloc $realloc)))
      (core func $c-msg-set-meta (canon lower (func $f-msg-set-meta) (memory $memory) (realloc $realloc)))
      (core func $c-msg-rm-meta (canon lower (func $f-msg-rm-meta) (memory $memory) (realloc $realloc)))
      (core func $c-msg-meta (canon lower (func $f-msg-meta) (memory $memory) (realloc $realloc)))
      (core func $c-drop-msg (canon resource.drop $msg-ty))
      (core module $guest
        (import "env" "memory" (memory 4))
        (import "env" "msg_new" (func $msg_new (param i32 i32) (result i32)))
        (import "env" "msg_add_meta" (func $msg_add_meta (param i32 i32 i32 i32 i32)))
        (import "env" "msg_set_meta" (func $msg_set_meta (param i32 i32 i32)))
        (import "env" "msg_rm_meta" (func $msg_rm_meta (param i32 i32 i32)))
        (import "env" "msg_meta" (func $msg_meta (param i32 i32)))
        (import "env" "drop_msg" (func $drop_msg (param i32)))
        (data (i32.const 64) "k1")
        (data (i32.const 80) "v1")
        (data (i32.const 96) "k2")
        (data (i32.const 112) "v2")
        (data (i32.const 128) "ok")
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        ;; Fill $len bytes of 'x' at $dst.
        (func $fill_x (param $dst i32) (param $len i32)
          (local $i i32)
          (block $done
            (loop $lp
              (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
              (i32.store8 (i32.add (local.get $dst) (local.get $i)) (i32.const 120))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $lp))))
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $msg i32)
          (local $mode i32)
          (local.set $mode (i32.load8_u (local.get $mp)))
          ;; 's' (115): set-metadata with oversized key (512 bytes) -> must trap
          (if (i32.eq (local.get $mode) (i32.const 115))
            (then
              (local.set $msg (call $msg_new (i32.const 80) (i32.const 2)))
              (call $msg_add_meta (local.get $msg) (i32.const 64) (i32.const 2) (i32.const 80) (i32.const 2))
              (call $fill_x (i32.const 2048) (i32.const 512))
              ;; Tuple entry at 1024: (ptr=2048, len=512, ptr=80, len=2)
              (i32.store (i32.const 1024) (i32.const 2048))
              (i32.store (i32.const 1028) (i32.const 512))
              (i32.store (i32.const 1032) (i32.const 80))
              (i32.store (i32.const 1036) (i32.const 2))
              (call $msg_set_meta (local.get $msg) (i32.const 1024) (i32.const 1))
              (call $drop_msg (local.get $msg))
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 128))
              (i32.store (i32.const 4104) (i32.const 2))
              (return (i32.const 4096))))
          ;; 'b' (98): set-metadata where base (100B) + metadata (40B) > max (128B) -> must trap
          (if (i32.eq (local.get $mode) (i32.const 98))
            (then
              (call $fill_x (i32.const 2048) (i32.const 100))
              (local.set $msg (call $msg_new (i32.const 2048) (i32.const 100)))
              (call $fill_x (i32.const 2304) (i32.const 40))
              (i32.store (i32.const 1024) (i32.const 64))
              (i32.store (i32.const 1028) (i32.const 2))
              (i32.store (i32.const 1032) (i32.const 2304))
              (i32.store (i32.const 1036) (i32.const 40))
              (call $msg_set_meta (local.get $msg) (i32.const 1024) (i32.const 1))
              (call $drop_msg (local.get $msg))
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 128))
              (i32.store (i32.const 4104) (i32.const 2))
              (return (i32.const 4096))))
          ;; 'r' (114): remove-metadata with oversized key (512 bytes) -> must trap
          (if (i32.eq (local.get $mode) (i32.const 114))
            (then
              (local.set $msg (call $msg_new (i32.const 80) (i32.const 2)))
              (call $msg_add_meta (local.get $msg) (i32.const 64) (i32.const 2) (i32.const 80) (i32.const 2))
              (call $fill_x (i32.const 2048) (i32.const 512))
              (call $msg_rm_meta (local.get $msg) (i32.const 2048) (i32.const 512))
              (call $drop_msg (local.get $msg))
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 128))
              (i32.store (i32.const 4104) (i32.const 2))
              (return (i32.const 4096))))
          ;; 'v' (118): valid set-metadata + remove-metadata roundtrip
          (local.set $msg (call $msg_new (i32.const 80) (i32.const 2)))
          (i32.store (i32.const 1024) (i32.const 64))
          (i32.store (i32.const 1028) (i32.const 2))
          (i32.store (i32.const 1032) (i32.const 80))
          (i32.store (i32.const 1036) (i32.const 2))
          (i32.store (i32.const 1040) (i32.const 96))
          (i32.store (i32.const 1044) (i32.const 2))
          (i32.store (i32.const 1048) (i32.const 112))
          (i32.store (i32.const 1052) (i32.const 2))
          (call $msg_set_meta (local.get $msg) (i32.const 1024) (i32.const 2))
          (call $msg_rm_meta (local.get $msg) (i32.const 64) (i32.const 2))
          ;; Verify metadata() returns Some with 1 remaining entry.
          (call $msg_meta (local.get $msg) (i32.const 1152))
          (if (i32.ne (i32.load8_u (i32.const 1152)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load (i32.const 1160)) (i32.const 1)) (then (unreachable)))
          (call $drop_msg (local.get $msg))
          (i32.store (i32.const 4096) (i32.const 0))
          (i32.store (i32.const 4100) (i32.const 128))
          (i32.store (i32.const 4104) (i32.const 2))
          (i32.const 4096)
        )
      )
      (core instance $impl_inst (instantiate $guest (with "env" (instance
        (export "memory" (memory $memory))
        (export "msg_new" (func $c-msg-new))
        (export "msg_add_meta" (func $c-msg-add-meta))
        (export "msg_set_meta" (func $c-msg-set-meta))
        (export "msg_rm_meta" (func $c-msg-rm-meta))
        (export "msg_meta" (func $c-msg-meta))
        (export "drop_msg" (func $c-drop-msg))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("valid metadata bounds component wat")
}

#[tokio::test]
async fn wasi_messaging_metadata_set_and_remove_enforce_bounds_before_alloc() {
  let limits = WasmResourceLimits { max_payload_bytes: 128, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let wasm = build_wasi_messaging_metadata_bounds_component();
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "meta-bounds-msg", wasm).await.expect("load meta-bounds");

  // Oversized key in set-metadata must trap.
  let set_err = handle.call_service_bytes("svc", "set_oversized", b"").await.expect_err("oversized set-metadata must trap");
  assert!(set_err.to_string().contains("exceeds maximum allowed"), "unexpected set-metadata error: {set_err}");

  // Cumulative base + metadata overflow in set-metadata must trap.
  let base_err = handle.call_service_bytes("svc", "base_overflow", b"").await.expect_err("base+meta overflow must trap");
  assert!(base_err.to_string().contains("exceeds maximum allowed"), "unexpected base+meta error: {base_err}");

  // Oversized key in remove-metadata must trap.
  let rm_err = handle.call_service_bytes("svc", "remove_oversized", b"").await.expect_err("oversized remove-metadata must trap");
  assert!(rm_err.to_string().contains("exceeds maximum allowed"), "unexpected remove-metadata error: {rm_err}");

  // Valid set-metadata + remove-metadata roundtrip succeeds.
  assert_eq!(handle.call_service_bytes("svc", "valid_roundtrip", b"").await.expect("valid metadata roundtrip"), b"ok");
  fiber.dispose().await.expect("dispose");
}

#[tokio::test]
async fn wasi_messaging_outbound_payload_metadata_heap_and_topic_bounds() {
  let wasm = build_wasi_messaging_client_component();

  // 1. Outbound max_payload_bytes enforcement in message constructor and resize_message_reservation.
  let (broker, _mem) = MessagingBroker::in_memory();
  let limits = WasmResourceLimits { max_payload_bytes: 128, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_messaging_broker(broker).with_allowed_messaging_topics(["b.topic"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "out-payload-bound", wasm.clone()).await.expect("load payload bound");

  let over_payload = handle.call_service_bytes("svc", "publish", &enc_publish_opts("b.topic", 0, 129, b"")).await.expect_err("payload > max_payload_bytes must fail");
  assert!(over_payload.to_string().contains("exceeds maximum allowed"), "unexpected payload error: {over_payload}");

  // Base 100B fits constructor, then set-content-type (24B) + add-metadata (19B) = 143B > 128B in resize_message_reservation.
  let over_resize = handle.call_service_bytes("svc", "publish", &enc_publish_opts("b.topic", 1, 100, b"")).await.expect_err("resized total > max_payload_bytes must fail");
  assert!(over_resize.to_string().contains("exceeds maximum allowed"), "unexpected resize error: {over_resize}");
  fiber.dispose().await.expect("dispose payload bound");

  // 2. DEFAULT_MAX_MESSAGING_METADATA_ENTRIES (128) and DEFAULT_MAX_MESSAGING_TOPIC_BYTES (256).
  let (broker, mem) = MessagingBroker::in_memory();
  let exact_topic = "t".repeat(DEFAULT_MAX_MESSAGING_TOPIC_BYTES);
  let over_topic = "t".repeat(DEFAULT_MAX_MESSAGING_TOPIC_BYTES + 1);
  assert!(validate_messaging_topic(&exact_topic).is_ok());
  assert!(validate_messaging_topic(&over_topic).is_err());

  let (_sub, mut rx) = mem.subscribe_channel(exact_topic.clone(), 4);
  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics([exact_topic.as_str(), "meta.topic"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "out-meta-topic-bound", wasm.clone()).await.expect("load meta/topic bound");

  // Exactly 128 metadata entries and 256-byte topic succeed.
  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_publish_opts(&exact_topic, DEFAULT_MAX_MESSAGING_METADATA_ENTRIES as u16, 0, b"ok")).await.expect("exact bounds"), b"ok");
  let msg = rx.recv().await.expect("recv exact bounds");
  assert_eq!(msg.metadata.len(), DEFAULT_MAX_MESSAGING_METADATA_ENTRIES);

  // 129 metadata entries exceed DEFAULT_MAX_MESSAGING_METADATA_ENTRIES.
  let over_meta =
    handle.call_service_bytes("svc", "publish", &enc_publish_opts("meta.topic", (DEFAULT_MAX_MESSAGING_METADATA_ENTRIES + 1) as u16, 0, b"x")).await.expect_err("metadata entries > 128 must fail");
  assert!(over_meta.to_string().contains("metadata entries exceed maximum allowed"), "unexpected metadata limit error: {over_meta}");

  // 257-byte topic rejected in prepare_outbound_message for both publish and request.
  let over_topic_pub = handle.call_service_bytes("svc", "publish", &enc_publish_opts(&over_topic, 0, 0, b"x")).await.expect_err("257-byte publish topic must fail");
  assert!(over_topic_pub.to_string().contains("exceeds maximum (256 bytes)"), "unexpected publish topic error: {over_topic_pub}");

  let over_topic_req = handle.call_service_bytes("svc", "request", &enc_request_opts(&over_topic, 1, 500, b"x")).await.expect_err("257-byte request topic must fail");
  assert!(over_topic_req.to_string().contains("exceeds maximum (256 bytes)"), "unexpected request topic error: {over_topic_req}");
  fiber.dispose().await.expect("dispose meta/topic bound");

  // 3. Host heap budget enforcement in push_message (initial alloc) and resize_message_reservation (growth).
  let (broker, _mem) = MessagingBroker::in_memory();
  let heap_limits = WasmResourceLimits { max_payload_bytes: 1024, max_wasi_http_host_bytes: 128, ..WasmResourceLimits::default() };
  let heap_loader = permissive_loader(heap_limits).with_messaging_broker(broker).with_allowed_messaging_topics(["heap.topic"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&heap_loader, "out-heap-bound", wasm).await.expect("load heap bound");

  // 130B payload <= max_payload_bytes (1024) but > max_wasi_http_host_bytes (128) -> push_message fails.
  let init_heap_err = handle.call_service_bytes("svc", "publish", &enc_publish_opts("heap.topic", 0, 130, b"")).await.expect_err("payload > host heap budget must fail");
  assert!(init_heap_err.to_string().contains("host heap budget exceeded"), "unexpected initial heap error: {init_heap_err}");

  // 80B payload fits initially (5B conn + 80B = 85B <= 128B), then set-ct (24B) + 2x add-metadata (38B) = 147B > 128B in resize_message_reservation.
  let resize_heap_err = handle.call_service_bytes("svc", "publish", &enc_publish_opts("heap.topic", 2, 80, b"")).await.expect_err("metadata resize > host heap budget must fail");
  assert!(resize_heap_err.to_string().contains("host heap budget exceeded"), "unexpected resize heap error: {resize_heap_err}");

  // Subsequent small publish succeeds cleanly, confirming no leaked host heap reservation.
  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_publish_opts("heap.topic", 0, 16, b"")).await.expect("small publish after heap errors"), b"ok");
  fiber.dispose().await.expect("dispose heap bound");
}

#[tokio::test]
async fn wasi_messaging_request_reply_zero_multi_no_handler_and_rollback() {
  let wasm = build_wasi_messaging_client_component();
  let (broker, mem) = MessagingBroker::in_memory();

  let zero_hits = Arc::new(AtomicUsize::new(0));
  let zh = Arc::clone(&zero_hits);
  let _zero_sub = mem.register_request_handler("rr.zero", move |_| {
    zh.fetch_add(1, Ordering::AcqRel);
    Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"unused".to_vec())])))
  });

  let third_hits = Arc::new(AtomicUsize::new(0));
  let th = Arc::clone(&third_hits);
  let _m1 = mem.register_request_handler("rr.multi", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"r1".to_vec())]))));
  let _m2 = mem.register_request_handler("rr.multi", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"r2".to_vec())]))));
  let _m3 = mem.register_request_handler("rr.multi", move |_| {
    th.fetch_add(1, Ordering::AcqRel);
    Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"r3".to_vec())])))
  });

  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["rr.zero", "rr.multi", "rr.nobody"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "rr-opts-client", wasm.clone()).await.expect("load rr opts");

  // 1. expected_replies == 0 returns empty bytes without invoking handlers.
  let zero_resp = handle.call_service_bytes("svc", "request", &enc_request_opts("rr.zero", 0, 1_000, b"ping")).await.expect("expected_replies=0 succeeds");
  assert!(zero_resp.is_empty());
  assert_eq!(zero_hits.load(Ordering::Acquire), 0);

  // 2. Multi-reply collection across concurrent responders (2 of 3 stops once 2 replies arrive; 3 of 3 collects all).
  let two_resp = handle.call_service_bytes("svc", "request", &enc_request_opts("rr.multi", 2, 1_000, b"q")).await.expect("expected_replies=2 succeeds");
  let two_parts: Vec<&[u8]> = two_resp.split(|&b| b == b'|').collect();
  assert_eq!(two_parts.len(), 2, "expected exactly 2 replies, got: {:?}", String::from_utf8_lossy(&two_resp));
  assert!(two_parts.iter().all(|p| matches!(*p, b"r1" | b"r2" | b"r3")));

  let three_resp = handle.call_service_bytes("svc", "request", &enc_request_opts("rr.multi", 3, 1_000, b"q")).await.expect("expected_replies=3 succeeds");
  let mut three_parts: Vec<&[u8]> = three_resp.split(|&b| b == b'|').collect();
  three_parts.sort_unstable();
  assert_eq!(three_parts, vec![b"r1".as_slice(), b"r2".as_slice(), b"r3".as_slice()]);
  assert!(third_hits.load(Ordering::Acquire) >= 1);

  // 3. Zero-handler request error.
  let no_handler_err = handle.call_service_bytes("svc", "request", &enc_request_opts("rr.nobody", 1, 1_000, b"q")).await.expect_err("zero-handler request must fail");
  assert!(no_handler_err.to_string().contains("no responders for topic"), "unexpected zero-handler error: {no_handler_err}");
  fiber.dispose().await.expect("dispose rr opts");

  // 4. Resource handle rollback in `request` when a later reply exceeds host heap budget or check_message_bounds.
  let (rb_broker, rb_mem) = MessagingBroker::in_memory();
  let _rb1 = rb_mem.register_request_handler("rr.rollback", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(vec![b'A'; 80])]))));
  let _rb2 = rb_mem.register_request_handler("rr.rollback", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(vec![b'B'; 80])]))));
  let _rb_meta1 = rb_mem.register_request_handler("rr.meta_rollback", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(vec![b'C'; 80])]))));
  let _rb_meta2 = rb_mem.register_request_handler("rr.meta_rollback", |_| {
    let mut bad = BrokerMessage::new(b"x".to_vec());
    bad.metadata = (0..=DEFAULT_MAX_MESSAGING_METADATA_ENTRIES).map(|i| (format!("k{i}"), "v".to_owned())).collect();
    Box::pin(std::future::ready(Ok(vec![bad])))
  });
  let _rb_ok = rb_mem.register_request_handler("rr.small", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(vec![b'Z'; 60])]))));

  // 140B budget: 2x80B replies (160B) overflow; 1x60B reply + 60B message.data() lowering copy + 5B conn_id (125B) fits,
  // while an un-rolled-back 80B reply + 60B reply (145B) would still overflow.
  let rb_limits = WasmResourceLimits { max_payload_bytes: 1024, max_wasi_http_host_bytes: 140, ..WasmResourceLimits::default() };
  let rb_loader = permissive_loader(rb_limits).with_messaging_broker(rb_broker).with_allowed_messaging_topics(["rr.rollback", "rr.meta_rollback", "rr.small"]).expect("allow topics");
  let (_ctx, rb_fiber, rb_handle) = load_messaging_handle(&rb_loader, "rr-rollback-client", wasm).await.expect("load rollback client");

  // Reply 1 (60B) fits in 96B host heap budget; reply 2 (60B) overflows and must roll back reply 1's handle & reservation.
  let heap_rb_err = rb_handle.call_service_bytes("svc", "request", &enc_request_opts("rr.rollback", 2, 1_000, b"go")).await.expect_err("2nd reply exceeding host heap must fail");
  assert!(heap_rb_err.to_string().contains("host heap budget exceeded"), "unexpected rollback error: {heap_rb_err}");

  // Subsequent 60B single-reply request on the same handle must succeed (proving reply 1's 60B reservation was rolled back).
  let ok_after_heap_rb = rb_handle.call_service_bytes("svc", "request", &enc_request_opts("rr.small", 1, 1_000, b"go")).await.expect("post-rollback request must succeed");
  assert_eq!(ok_after_heap_rb, vec![b'Z'; 60]);

  // Reply 1 (60B) fits, reply 2 fails check_message_bounds (>128 metadata entries) -> must roll back reply 1.
  let meta_rb_err = rb_handle.call_service_bytes("svc", "request", &enc_request_opts("rr.meta_rollback", 2, 1_000, b"go")).await.expect_err("2nd reply exceeding metadata entries must fail");
  assert!(meta_rb_err.to_string().contains("exceed maximum allowed"), "unexpected metadata rollback error: {meta_rb_err}");

  let ok_after_meta_rb = rb_handle.call_service_bytes("svc", "request", &enc_request_opts("rr.small", 1, 1_000, b"go")).await.expect("post-meta-rollback request must succeed");
  assert_eq!(ok_after_meta_rb, vec![b'Z'; 60]);
  rb_fiber.dispose().await.expect("dispose rollback client");
}

#[tokio::test]
async fn wasi_messaging_channel_backpressure_capacity_one_with_notify() {
  let (broker, mem) = MessagingBroker::in_memory();
  let (sub, mut rx) = mem.subscribe_channel("bp.topic", 1);
  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["bp.topic"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "bp-client", build_wasi_messaging_client_component()).await.expect("load bp client");

  // Fill capacity-1 channel buffer.
  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("bp.topic", b"m1")).await.expect("publish m1"), b"ok");
  assert_eq!(rx.len(), 1);

  // Second publish does not block when the capacity-1 channel is full (non-blocking try_send drops overflow).
  assert_eq!(
    tokio::time::timeout(Duration::from_secs(5), handle.call_service_bytes("svc", "publish", &enc_topic_payload("bp.topic", b"m2"))).await.expect("publish m2 must not block").expect("publish m2"),
    b"ok"
  );
  assert_eq!(rx.len(), 1);

  // Draining m1 frees the slot so a subsequent publish delivers m3 cleanly.
  let m1 = rx.recv().await.expect("receive m1");
  assert_eq!(m1.data, b"m1");
  assert!(rx.try_recv().is_err(), "overflow m2 must not have blocked or queued");
  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("bp.topic", b"m3")).await.expect("publish m3"), b"ok");
  let m3 = rx.recv().await.expect("receive m3");
  assert_eq!(m3.data, b"m3");

  // Dropping subscription + receiver unregisters cleanly and subsequent publishes remain non-blocking.
  drop(sub);
  drop(rx);
  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("bp.topic", b"m4")).await.expect("publish m4 after drop"), b"ok");
  assert_eq!(mem.subscriber_count("bp.topic"), 0);
  fiber.dispose().await.expect("dispose bp client");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasi_messaging_concurrent_publishers_race_subscription_drop() {
  let (broker, mem) = MessagingBroker::in_memory();
  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["race.topic"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "race-pub-client", build_wasi_messaging_client_component()).await.expect("load race client");

  for round in 0..4usize {
    let mut subs = Vec::new();
    let mut rxs = Vec::new();
    for _ in 0..4 {
      let (s, rx) = mem.subscribe_channel("race.topic", 8);
      subs.push(s);
      rxs.push(rx);
    }
    for _ in 0..2 {
      subs.push(mem.subscribe_handler("race.topic", |_| Box::pin(std::future::ready(Ok(())))));
    }
    assert_eq!(mem.subscriber_count("race.topic"), 6);

    let async_barrier = Arc::new(tokio::sync::Barrier::new(5));
    let sync_barrier = Arc::new(Barrier::new(2));

    let mut pub_tasks = Vec::new();
    for idx in 0..4usize {
      let (h, b) = (handle.clone(), Arc::clone(&async_barrier));
      pub_tasks.push(tokio::spawn(async move {
        b.wait().await;
        let payload = format!("r{round}-p{idx}");
        h.call_service_bytes("svc", "publish", &enc_topic_payload("race.topic", payload.as_bytes())).await
      }));
    }

    let half = subs.split_off(3);
    let sb1 = Arc::clone(&sync_barrier);
    let drop_thread = std::thread::spawn(move || {
      sb1.wait();
      drop(half);
    });

    let sb2 = Arc::clone(&sync_barrier);
    let drop_task = tokio::spawn(async move {
      async_barrier.wait().await;
      sb2.wait();
      drop(subs);
      drop(rxs);
    });

    for task in pub_tasks {
      assert_eq!(task.await.expect("join pub task").expect("concurrent publish succeeds"), b"ok");
    }
    drop_task.await.expect("join drop task");
    drop_thread.join().expect("join drop thread");
    assert_eq!(mem.subscriber_count("race.topic"), 0);
  }
  fiber.dispose().await.expect("dispose race client");
}

#[tokio::test]
async fn wasi_messaging_handler_trap_isolation_and_recovery() {
  let (broker, mem) = MessagingBroker::in_memory();
  let trap_limits = WasmResourceLimits { initial_fuel: Some(50_000), ..WasmResourceLimits::default() };
  let handler_loader = permissive_loader(trap_limits).with_messaging_broker(broker.clone()).with_allowed_messaging_topics(["trap.topic"]).expect("allow topics");

  let (_sctx, sfiber, spin_handle) = load_messaging_handle(&handler_loader, "spin-sub", build_wasi_messaging_handler_component(true)).await.expect("load spin handler");
  let (_hctx, hfiber, healthy_handle) = load_messaging_handle(&handler_loader, "healthy-sub", build_wasi_messaging_handler_component(false)).await.expect("load healthy handler");

  let spin_sub = mem.subscribe_plugin("trap.topic", spin_handle);
  let _healthy_sub = mem.subscribe_plugin("trap.topic", healthy_handle);

  let downstream_pub_hits = Arc::new(AtomicUsize::new(0));
  let dph = Arc::clone(&downstream_pub_hits);
  let _downstream_pub = mem.subscribe_handler("trap.topic", move |_| {
    dph.fetch_add(1, Ordering::AcqRel);
    Box::pin(std::future::ready(Ok(())))
  });

  let downstream_req_hits = Arc::new(AtomicUsize::new(0));
  let drh = Arc::clone(&downstream_req_hits);
  let _downstream_req = mem.register_request_handler("trap.topic", move |_| {
    drh.fetch_add(1, Ordering::AcqRel);
    Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"downstream".to_vec())])))
  });

  let client_loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["trap.topic"]).expect("allow topics");
  let (_cctx, cfiber, client_handle) = load_messaging_handle(&client_loader, "trap-client", build_wasi_messaging_client_component()).await.expect("load trap client");

  // Fuel-exhausting handler traps on both publish and concurrent scatter-gather request while isolating host state.
  let pub_err = client_handle.call_service_bytes("svc", "publish", &enc_topic_payload("trap.topic", b"boom")).await.expect_err("trapping handler must fail publish");
  assert!(pub_err.to_string().contains("fuel"), "expected fuel trap error on publish, got: {pub_err}");
  assert_eq!(downstream_pub_hits.load(Ordering::Acquire), 1);

  let req_err = client_handle.call_service_bytes("svc", "request", &enc_request_opts("trap.topic", 2, 2_000, b"boom")).await.expect_err("trapping handler must fail request");
  assert!(req_err.to_string().contains("fuel"), "expected fuel trap error on request, got: {req_err}");
  let hits_before_recover = downstream_req_hits.load(Ordering::Acquire);

  // Removing the trapping handler leaves the host and healthy handler completely intact.
  drop(spin_sub);
  assert_eq!(client_handle.call_service_bytes("svc", "publish", &enc_topic_payload("trap.topic", b"recover")).await.expect("publish recovers"), b"ok");
  assert_eq!(downstream_pub_hits.load(Ordering::Acquire), 2);

  let reply = client_handle.call_service_bytes("svc", "request", &enc_request_opts("trap.topic", 2, 2_000, b"recover")).await.expect("request recovers");
  let mut parts: Vec<&[u8]> = reply.split(|&b| b == b'|').collect();
  parts.sort_unstable();
  assert_eq!(parts, vec![b"downstream".as_slice(), b"echo:recover".as_slice()]);
  assert_eq!(downstream_req_hits.load(Ordering::Acquire), hits_before_recover + 1);

  cfiber.dispose().await.expect("dispose client");
  hfiber.dispose().await.expect("dispose healthy handler");
  sfiber.dispose().await.expect("dispose spin handler");
}

#[tokio::test]
async fn wasi_messaging_topic_and_pattern_validation() {
  for ok in ["orders", "orders.created", "orders.us.v1.created", "a-b_c:1"] {
    assert!(validate_messaging_topic(ok).is_ok(), "concrete topic should be valid: {ok}");
    assert!(validate_messaging_topic_pattern(ok).is_ok(), "pattern should be valid: {ok}");
  }
  for ok_pat in ["*", ">", "orders.*", "orders.*.created", "*.created", "telemetry.>", "a.*.b.>"] {
    assert!(validate_messaging_topic_pattern(ok_pat).is_ok(), "wildcard pattern should be valid: {ok_pat}");
    assert!(validate_messaging_topic(ok_pat).is_err(), "wildcard must be rejected on concrete topic: {ok_pat}");
  }
  for bad in ["", "   ", ".orders", "orders.", "a..b", "orders created", "orders\tcreated", "bad\0topic", "orders.>.created", ">.orders", "orders.*a", "orders.a*", "orders.a>", "orders.>a", "**"] {
    assert!(validate_messaging_topic(bad).is_err(), "malformed concrete topic must fail: {bad:?}");
    assert!(validate_messaging_topic_pattern(bad).is_err(), "malformed pattern must fail: {bad:?}");
    assert!(WasmPluginManifest::new("bad").with_allowed_messaging_topics([bad]).validate().is_err(), "manifest must reject {bad:?}");
    assert!(matches!(WasmCapabilitySet::deny_all().with_allowed_messaging_topics([bad]), Err(WasmHostError::InvalidManifest(_))), "capability set must reject {bad:?}");
    assert!(matches!(default_loader().with_allowed_messaging_topics([bad]), Err(WasmHostError::InvalidManifest(_))), "loader must reject {bad:?}");
  }

  let (_broker, mem) = MessagingBroker::in_memory();
  assert!(matches!(mem.subscribe_channel_in_group("orders.>.created", "workers", 4), Err(MessagingError::InvalidData(_))));
  assert!(matches!(mem.subscribe_channel_in_group("orders.*", "bad group", 4), Err(MessagingError::InvalidData(_))));
  assert!(matches!(mem.subscribe_channel_in_group("orders.*", "", 4), Err(MessagingError::InvalidData(_))));
  assert!(matches!(mem.subscribe_handler_in_group("a..b", "workers", |_| Box::pin(std::future::ready(Ok(())))), Err(MessagingError::InvalidData(_))));
  assert!(matches!(mem.register_request_handler_in_group("orders.*a", "workers", |_| Box::pin(std::future::ready(Ok(Vec::new())))), Err(MessagingError::InvalidData(_))));
}

#[tokio::test]
async fn wasi_messaging_wildcard_pubsub_and_request_reply_routing() {
  let (broker, mem) = MessagingBroker::in_memory();
  let (_sub_star, mut rx_star) = mem.subscribe_channel("orders.*.created", 8);
  let (_sub_gt, mut rx_gt) = mem.subscribe_channel("telemetry.>", 8);
  let (_sub_all, mut rx_all) = mem.subscribe_channel(">", 8);
  let (_sub_one, mut rx_one) = mem.subscribe_channel("*", 8);
  let (_sub_exact, mut rx_exact) = mem.subscribe_channel("orders.us.created", 8);

  let _rr_wild = mem.register_request_handler("rpc.*.echo", |msg| {
    Box::pin(async move {
      let mut out = format!("wild:{}:", msg.topic.as_deref().unwrap_or("")).into_bytes();
      out.extend_from_slice(&msg.data);
      Ok(vec![BrokerMessage::new(out)])
    })
  });
  let _rr_gt = mem.register_request_handler("rpc.>", |msg| Box::pin(async move { Ok(vec![BrokerMessage::new(format!("gt:{}", msg.topic.as_deref().unwrap_or("")).into_bytes())]) }));

  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["orders.*.created", "telemetry.>", "telemetry", "ping", "rpc.>"]).expect("allow wildcard topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "wild-client", build_wasi_messaging_client_component()).await.expect("load wild client");

  // Single-token `*` + exact + `>` all receive `orders.us.created`.
  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("orders.us.created", b"o1")).await.expect("pub orders.us.created"), b"ok");
  assert_eq!(rx_star.recv().await.expect("star").data, b"o1");
  assert_eq!(rx_exact.recv().await.expect("exact").data, b"o1");
  assert_eq!(rx_all.recv().await.expect("all").data, b"o1");
  assert!(rx_gt.try_recv().is_err());
  assert!(rx_one.try_recv().is_err());

  // `telemetry.>` matches 1+ trailing tokens (`telemetry.cpu`, `telemetry.cpu.temp`) but NOT bare `telemetry`.
  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("telemetry", b"bare")).await.expect("pub telemetry"), b"ok");
  assert!(rx_gt.try_recv().is_err(), "telemetry.> must not match bare telemetry");
  assert_eq!(rx_one.recv().await.expect("single-token * matches telemetry").data, b"bare");
  assert_eq!(rx_all.recv().await.expect("gt matches telemetry").data, b"bare");

  assert_eq!(handle.call_service_bytes("svc", "publish", &enc_topic_payload("telemetry.cpu.temp", b"72c")).await.expect("pub telemetry.cpu.temp"), b"ok");
  assert_eq!(rx_gt.recv().await.expect("telemetry.> matches multi-token").data, b"72c");
  assert_eq!(rx_all.recv().await.expect("gt matches multi-token").data, b"72c");

  // Wildcard request-reply collects from both `rpc.*.echo` and `rpc.>` when expected_replies = 2.
  let rr = handle.call_service_bytes("svc", "request", &enc_request_opts("rpc.v1.echo", 2, 1_000, b"hi")).await.expect("wildcard request");
  let rr_str = String::from_utf8(rr).expect("utf8");
  assert!(rr_str.contains("wild:rpc.v1.echo:hi") && rr_str.contains("gt:rpc.v1.echo"), "unexpected wildcard replies: {rr_str}");

  // Concrete publish with wildcard characters must fail with InvalidData.
  let bad_pub = handle.call_service_bytes("svc", "publish", &enc_topic_payload("orders.*.created", b"no")).await.expect_err("wildcard publish must fail");
  assert!(bad_pub.to_string().contains("wildcards"), "expected wildcard rejection, got: {bad_pub}");

  fiber.dispose().await.expect("dispose wild client");
}

#[tokio::test]
async fn wasi_messaging_queue_groups_round_robin_pubsub_request_and_plugins() {
  let (broker, mem) = MessagingBroker::in_memory();

  // 3 competing channel workers in "billing-workers" on `orders.*.paid` + 1 ungrouped audit subscriber on `orders.>`.
  let (w1_sub, mut w1_rx) = mem.subscribe_channel_in_group("orders.*.paid", "billing-workers", 8).expect("w1");
  let (w2_sub, mut w2_rx) = mem.subscribe_channel_in_group("orders.*.paid", "billing-workers", 8).expect("w2");
  let (w3_sub, mut w3_rx) = mem.subscribe_channel_in_group("orders.*.paid", "billing-workers", 8).expect("w3");
  assert_eq!(w1_sub.queue_group(), Some("billing-workers"));
  assert_eq!(mem.subscriber_count("orders.*.paid"), 3);

  let (_audit_sub, mut audit_rx) = mem.subscribe_channel("orders.>", 16);

  // Overlapping pattern in the SAME queue group: `orders.us.paid` also in "billing-workers".
  let (overlap_sub, mut overlap_rx) = mem.subscribe_channel_in_group("orders.us.paid", "billing-workers", 8).expect("overlap");

  // Competing async handler group "notify-workers" on `orders.*.paid`.
  let h1_hits = Arc::new(AtomicUsize::new(0));
  let h2_hits = Arc::new(AtomicUsize::new(0));
  let (h1c, h2c) = (Arc::clone(&h1_hits), Arc::clone(&h2_hits));
  let _h1 = mem
    .subscribe_handler_in_group("orders.*.paid", "notify-workers", move |_| {
      h1c.fetch_add(1, Ordering::AcqRel);
      Box::pin(std::future::ready(Ok(())))
    })
    .expect("h1");
  let _h2 = mem
    .subscribe_handler_in_group("orders.*.paid", "notify-workers", move |_| {
      h2c.fetch_add(1, Ordering::AcqRel);
      Box::pin(std::future::ready(Ok(())))
    })
    .expect("h2");

  // Publish 6 messages to `orders.eu.paid` (matches only `orders.*.paid`, 3 workers -> 2 each).
  let conn = broker.connect("default").await.expect("connect");
  for i in 0..6u8 {
    broker.publish(&conn, "orders.eu.paid".to_owned(), BrokerMessage::new(vec![i])).await.expect("publish eu");
  }
  let mut counts = [0usize; 3];
  while w1_rx.try_recv().is_ok() {
    counts[0] += 1;
  }
  while w2_rx.try_recv().is_ok() {
    counts[1] += 1;
  }
  while w3_rx.try_recv().is_ok() {
    counts[2] += 1;
  }
  assert_eq!(counts, [2, 2, 2], "billing-workers must round-robin evenly");
  assert!(overlap_rx.try_recv().is_err(), "orders.us.paid must not receive eu messages");
  assert_eq!((h1_hits.load(Ordering::Acquire), h2_hits.load(Ordering::Acquire)), (3, 3), "notify-workers must round-robin evenly");

  // Publish 4 messages to `orders.us.paid` (matches BOTH `orders.*.paid` and `orders.us.paid`, 4 members in "billing-workers" -> 1 each, NEVER duplicate!).
  for i in 10..14u8 {
    broker.publish(&conn, "orders.us.paid".to_owned(), BrokerMessage::new(vec![i])).await.expect("publish us");
  }
  let mut us_counts = [0usize; 4];
  while w1_rx.try_recv().is_ok() {
    us_counts[0] += 1;
  }
  while w2_rx.try_recv().is_ok() {
    us_counts[1] += 1;
  }
  while w3_rx.try_recv().is_ok() {
    us_counts[2] += 1;
  }
  while overlap_rx.try_recv().is_ok() {
    us_counts[3] += 1;
  }
  assert_eq!(us_counts, [1, 1, 1, 1], "overlapping patterns in same queue group must deliver once per message across all 4 members");

  // Ungrouped audit subscriber received all 10 messages.
  let mut audit_count = 0usize;
  while audit_rx.try_recv().is_ok() {
    audit_count += 1;
  }
  assert_eq!(audit_count, 10);

  // Competing request-reply handlers in queue groups + multiple groups with expected_replies=2.
  let _r1 = mem.register_request_handler_in_group("calc.*", "pool-a", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"a1".to_vec())])))).expect("r1");
  let _r2 = mem.register_request_handler_in_group("calc.*", "pool-a", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"a2".to_vec())])))).expect("r2");
  let _r3 = mem.register_request_handler_in_group("calc.*", "pool-b", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"b1".to_vec())])))).expect("r3");
  let mut seen_a = Vec::new();
  for _ in 0..4 {
    let replies = broker.request(&conn, "calc.add".to_owned(), BrokerMessage::new(b"1+1".to_vec()), Some(BrokerRequestOptions::new().with_expected_replies(2))).await.expect("rr");
    assert_eq!(replies.len(), 2, "expected 1 reply from pool-a and 1 from pool-b");
    let payloads: Vec<String> = replies.into_iter().map(|m| String::from_utf8(m.data).expect("utf8")).collect();
    assert!(payloads.iter().any(|p| p == "b1"), "pool-b must reply every time: {payloads:?}");
    let a_reply = payloads.into_iter().find(|p| p.starts_with('a')).expect("pool-a reply");
    seen_a.push(a_reply);
  }
  assert_eq!(seen_a, vec!["a1", "a2", "a1", "a2"], "pool-a must round-robin across requests");
  broker.disconnect(&conn).await.expect("disconnect");

  // 3 real WASI incoming-handler plugin instances in a queue group via `subscribe_plugin_in_group`.
  let handler_wasm = build_wasi_messaging_handler_component(false);
  let handler_loader = default_loader().with_messaging_broker(broker.clone()).with_allowed_messaging_topics(["jobs.*.run"]).expect("allow jobs");
  let worker_ctx = Context::new();
  let mut plugin_fibers = Vec::new();
  let mut plugin_observers = Vec::new();
  let mut plugin_subs = Vec::new();
  for idx in 0..3 {
    let compiled = handler_loader.compile(WasmSource::bytes(format!("worker-{idx}"), handler_wasm.clone()), CompileOptions::default()).await.expect("compile worker").expect("compiled worker");
    let (fiber, h, obs) = mount_compiled(&worker_ctx, &handler_loader, compiled, Inject::default(), None, WasmPluginConfig::empty(), None).await;
    let sub = mem.subscribe_plugin_in_group("jobs.*.run", "wasm-workers", h).expect("sub plugin group");
    plugin_fibers.push(fiber);
    plugin_observers.push(obs);
    plugin_subs.push(sub);
  }
  assert_eq!(mem.request_handler_count("jobs.*.run"), 3);

  let client_loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["jobs.*.run"]).expect("allow jobs client");
  let (_cctx, cfiber, client) = load_messaging_handle(&client_loader, "jobs-client", build_wasi_messaging_client_component()).await.expect("load jobs client");
  for i in 0..6 {
    let payload = format!("task-{i}");
    let reply = client.call_service_bytes("svc", "request", &enc_request_payload("jobs.eu.run", 2_000, payload.as_bytes())).await.expect("plugin group request");
    assert_eq!(reply, format!("echo:{payload}").into_bytes());
  }
  let calls: Vec<u64> = plugin_observers.iter().map(|o| o.snapshot().invocation_count).collect();
  assert_eq!(calls, vec![2, 2, 2], "WASI plugin queue-group workers must share requests evenly");

  drop(plugin_subs);
  assert_eq!(mem.subscriber_count("jobs.*.run"), 0);
  assert_eq!(mem.request_handler_count("jobs.*.run"), 0);
  drop(w1_sub);
  drop(w2_sub);
  drop(w3_sub);
  drop(overlap_sub);
  cfiber.dispose().await.expect("dispose jobs client");
  for fiber in plugin_fibers {
    fiber.dispose().await.expect("dispose worker");
  }
}

#[tokio::test]
async fn wasi_messaging_subscription_drop_prunes_trie_and_preserves_queue_rotation() {
  let (broker, mem) = MessagingBroker::in_memory();
  let (s1, mut rx1) = mem.subscribe_channel_in_group("events.*.v1", "pool", 8).expect("s1");
  let (s2, mut rx2) = mem.subscribe_channel_in_group("events.*.v1", "pool", 8).expect("s2");
  let (s3, mut rx3) = mem.subscribe_channel_in_group("events.*.v1", "pool", 8).expect("s3");
  let (gt_sub, mut rx_gt) = mem.subscribe_channel("events.>", 8);
  assert_eq!(mem.subscriber_count("events.*.v1"), 3);
  assert_eq!(mem.subscriber_count("events.>"), 1);

  let conn = broker.connect("default").await.expect("connect");
  broker.publish(&conn, "events.a.v1".to_owned(), BrokerMessage::new(b"m1".to_vec())).await.expect("m1");
  assert_eq!(rx1.recv().await.expect("rx1 m1").data, b"m1");
  assert_eq!(rx_gt.recv().await.expect("gt m1").data, b"m1");

  // Drop middle worker s2 and explicitly unsubscribe gt_sub; remaining s1 & s3 continue cleanly.
  drop(s2);
  gt_sub.unsubscribe();
  assert_eq!(mem.subscriber_count("events.*.v1"), 2);
  assert_eq!(mem.subscriber_count("events.>"), 0);

  broker.publish(&conn, "events.a.v1".to_owned(), BrokerMessage::new(b"m2".to_vec())).await.expect("m2");
  broker.publish(&conn, "events.a.v1".to_owned(), BrokerMessage::new(b"m3".to_vec())).await.expect("m3");
  assert_eq!(rx3.recv().await.expect("rx3 gets m2").data, b"m2");
  assert_eq!(rx1.recv().await.expect("rx1 gets m3").data, b"m3");
  assert!(rx2.try_recv().is_err());

  // Drop all remaining subscribers; trie & group cursors must prune cleanly.
  s1.unsubscribe();
  drop(s3);
  assert_eq!(mem.subscriber_count("events.*.v1"), 0);

  // Publishing now is a no-op, and re-subscribing starts fresh cleanly.
  broker.publish(&conn, "events.a.v1".to_owned(), BrokerMessage::new(b"nobody".to_vec())).await.expect("nobody");
  let (fresh_sub, mut fresh_rx) = mem.subscribe_channel_in_group("events.*.v1", "pool", 4).expect("fresh");
  broker.publish(&conn, "events.a.v1".to_owned(), BrokerMessage::new(b"back".to_vec())).await.expect("back");
  assert_eq!(fresh_rx.recv().await.expect("fresh").data, b"back");
  drop(fresh_sub);
  assert_eq!(mem.subscriber_count("events.*.v1"), 0);
  broker.disconnect(&conn).await.expect("disconnect");
}

#[tokio::test]
async fn wasi_messaging_capability_matcher_merge_clamp_and_enforcement() {
  // 1. Direct MessagingTopicMatcher + WasmCapabilitySet::clamp_to and merge soundness.
  let manifest_caps = WasmCapabilitySet::deny_all().with_allowed_messaging_topics(["orders.*.created", "admin.>", "metrics.cpu", "shared.*"]).expect("manifest caps");
  let ceiling_caps = WasmCapabilitySet::deny_all().with_allowed_messaging_topics(["orders.>", "metrics.>", "*.us"]).expect("ceiling caps");
  let clamped = manifest_caps.clamp_to(&ceiling_caps);
  let m = clamped.allowed_messaging_topics();
  assert!(m.is_allowed("orders.us.created"));
  assert!(m.is_allowed("orders.eu.created"));
  assert!(!m.is_allowed("orders.us.paid"), "must not over-grant beyond manifest orders.*.created");
  assert!(!m.is_allowed("admin.users"), "admin.> must be dropped by ceiling");
  assert!(m.is_allowed("metrics.cpu"), "exact metrics.cpu is permitted by ceiling metrics.>");
  assert!(m.is_allowed("shared.us"), "intersection of shared.* and *.us is shared.us");
  assert!(!m.is_allowed("shared.eu"), "shared.eu is not in shared.* ∩ *.us");
  assert!(!m.is_allowed("orders.*.created"), "wildcard string is not a valid concrete topic");

  // Wildcard-vs-wildcard edge cases: `orders.*` ∩ `orders.us.>` == ∅, `orders.*.*` ∩ `orders.us.>` == `orders.us.*`.
  let a = MessagingTopicMatcher::compile(["orders.*", "orders.*.*"]).expect("compile a");
  let b = MessagingTopicMatcher::compile(["orders.us.>"]).expect("compile b");
  let inter = a.clamp_to(&b);
  assert!(!inter.is_allowed("orders.us"), "2-token orders.us must not match orders.us.>");
  assert!(inter.is_allowed("orders.us.created"), "3-token orders.us.created matches orders.us.*");
  assert!(!inter.is_allowed("orders.us.v1.created"), "4-token must not match orders.*.*");

  // Merge combines exact and wildcard rules cleanly.
  let merged = WasmCapabilitySet::deny_all().with_allowed_messaging_topics(["a.exact"]).expect("a").merge(&WasmCapabilitySet::deny_all().with_allowed_messaging_topics(["b.>"]).expect("b"));
  assert!(merged.allowed_messaging_topics().is_allowed("a.exact"));
  assert!(merged.allowed_messaging_topics().is_allowed("b.one.two"));
  assert!(!merged.allowed_messaging_topics().is_allowed("b"));

  // WasmRpcCallerContext::check_messaging_topic enforces wildcard matcher directly.
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(std::collections::HashSet::new()), &WasmResourceLimits::default())
    .with_allowed_messaging_topics(Arc::new(MessagingTopicMatcher::compile(["orders.*.created"]).expect("compile")));
  assert!(caller.check_messaging_topic("orders.us.created").is_ok());
  assert!(caller.check_messaging_topic("orders.us.paid").is_err());

  // 2. End-to-end policy ceiling clamping on both outbound client and inbound handler components.
  let (broker, mem) = MessagingBroker::in_memory();
  let (_sub, mut rx) = mem.subscribe_channel("orders.>", 8);
  let ceiling_policy = WasmCapabilityCeilingPolicy::allowlist(WasmCapabilitySet::deny_all().with_allowed_messaging_topics(["orders.>"]).expect("ceiling"));

  let client_manifest = WasmPluginManifest::new("clamped-wild-client").with_allowed_messaging_topics(["orders.*.created", "admin.>"]);
  assert!(client_manifest.validate().is_ok());
  let loader = default_loader().with_messaging_broker(broker.clone()).with_capability_ceiling(ceiling_policy.clone());
  let compiled_client = loader.compile(WasmSource::bytes("clamped-wild-client", build_wasi_messaging_client_component()), CompileOptions::default()).await.expect("compile").expect("compiled");
  let ctx = Context::new();
  let (cfiber, client_handle, _obs) = mount_compiled(&ctx, &loader, compiled_client, Inject::default(), Some(client_manifest), WasmPluginConfig::empty(), None).await;

  assert_eq!(client_handle.call_service_bytes("svc", "publish", &enc_topic_payload("orders.us.created", b"ok")).await.expect("allowed by clamped wildcard"), b"ok");
  assert_eq!(rx.recv().await.expect("recv").data, b"ok");
  let denied_paid = client_handle.call_service_bytes("svc", "publish", &enc_topic_payload("orders.us.paid", b"no")).await.expect_err("orders.us.paid denied");
  assert!(denied_paid.to_string().contains("capability denied"), "unexpected err: {denied_paid}");
  let denied_admin = client_handle.call_service_bytes("svc", "publish", &enc_topic_payload("admin.audit", b"no")).await.expect_err("admin.audit clamped out");
  assert!(denied_admin.to_string().contains("capability denied"), "unexpected err: {denied_admin}");

  // Inbound handler with the same ceiling policy enforces clamped wildcard matcher.
  let handler_manifest = WasmPluginManifest::new("clamped-wild-handler").with_allowed_messaging_topics(["orders.*.created", "admin.>"]);
  let compiled_handler =
    loader.compile(WasmSource::bytes("clamped-wild-handler", build_wasi_messaging_handler_component(false)), CompileOptions::default()).await.expect("compile handler").expect("compiled handler");
  let (hfiber, handler_handle, _hobs) = mount_compiled(&ctx, &loader, compiled_handler, Inject::default(), Some(handler_manifest), WasmPluginConfig::empty(), None).await;

  let ok_inbound = handler_handle.handle_wasi_messaging_message(BrokerMessage::new(b"hi".to_vec()).with_topic("orders.eu.created")).await.expect("inbound allowed by wildcard");
  assert_eq!(ok_inbound[0].data, b"echo:hi");
  let denied_inbound = handler_handle.handle_wasi_messaging_message(BrokerMessage::new(b"hi".to_vec()).with_topic("admin.secret")).await.expect_err("inbound admin.secret must be denied");
  assert!(matches!(&denied_inbound, WasmHostError::Plugin { source, .. } if matches!(&**source, WasmHostError::CapabilityDenied(_))), "expected CapabilityDenied, got: {denied_inbound}");

  cfiber.dispose().await.expect("dispose client");
  hfiber.dispose().await.expect("dispose handler");
}

#[tokio::test]
async fn wasi_messaging_connect_denied_without_allowed_topics() {
  // Direct O(1) capability check on WasmRpcCallerContext.
  assert!(WasmRpcCallerContext::host().check_messaging_connect("default").is_ok());
  let denied_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(std::collections::HashSet::new()), &WasmResourceLimits::default());
  let deny_err = denied_caller.check_messaging_connect("default").expect_err("empty allowed_messaging_topics must deny connect");
  assert!(deny_err.contains("capability denied"), "unexpected deny error: {deny_err}");
  let allowed_caller = denied_caller.with_allowed_messaging_topics(Arc::new(MessagingTopicMatcher::compile(["orders.>"]).expect("compile")));
  assert!(allowed_caller.check_messaging_connect("default").is_ok());

  // Compiled WASI component with deny-all default policy fails at client.connect with PermissionDenied and zero broker.connect calls.
  let connects = Arc::new(AtomicUsize::new(0));
  let disconnects = Arc::new(AtomicUsize::new(0));
  let broker = MessagingBroker::new(TrackingDisconnectBackend {
    next_id: Arc::new(AtomicUsize::new(0)),
    connects: Arc::clone(&connects),
    disconnects: Arc::clone(&disconnects),
    disconnect_notify: Arc::new(tokio::sync::Notify::new()),
  });
  let loader = default_loader().with_messaging_broker(broker);
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "deny-connect-client", build_wasi_messaging_client_component()).await.expect("load client");

  let pub_err = handle.call_service_bytes("svc", "publish", &enc_topic_payload("orders.created", b"hi")).await.expect_err("publish must fail at client.connect");
  assert!(pub_err.to_string().contains("capability denied"), "expected capability denied, got: {pub_err}");
  let req_err = handle.call_service_bytes("svc", "request", &enc_request_payload("orders.created", 500, b"hi")).await.expect_err("request must fail at client.connect");
  assert!(req_err.to_string().contains("capability denied"), "expected capability denied, got: {req_err}");
  assert_eq!(connects.load(Ordering::Acquire), 0, "broker.connect must never be invoked when allowed_messaging_topics is empty");
  assert_eq!(disconnects.load(Ordering::Acquire), 0);

  fiber.dispose().await.expect("dispose");
}

struct RecordingTimeoutBackend {
  recorded_timeouts: Arc<Mutex<Vec<Option<u32>>>>,
}

impl MessagingBackend for RecordingTimeoutBackend {
  fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>> {
    Box::pin(std::future::ready(Ok(format!("rec:{broker_name}"))))
  }
  fn disconnect(&self, _connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>> {
    Box::pin(std::future::ready(Ok(())))
  }
  fn publish(&self, _connection_id: &str, _topic: String, _message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> {
    Box::pin(std::future::ready(Ok(())))
  }
  fn request(&self, _connection_id: &str, _topic: String, _message: BrokerMessage, options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
    self.recorded_timeouts.lock().expect("lock").push(options.and_then(|o| o.timeout_ms));
    Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"ok".to_vec())])))
  }
}

#[tokio::test]
async fn wasi_messaging_request_timeout_clamped_without_max_call_duration() {
  assert_eq!(DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS, 30_000);
  assert_eq!(WasmResourceLimits::default().max_messaging_request_timeout_ms, DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS);
  let tight_ceiling = WasmResourceLimits { max_messaging_request_timeout_ms: 250, ..WasmResourceLimits::default() };
  let wide = WasmResourceLimits { max_messaging_request_timeout_ms: 10_000, ..WasmResourceLimits::default() };
  assert_eq!(wide.clamp_to(&tight_ceiling).max_messaging_request_timeout_ms, 250);

  let wasm = build_wasi_messaging_client_component();

  // 1. Real compiled WASI component passes timeout_ms = u32::MAX with max_call_duration = None; host clamps to 40 ms and returns Timeout promptly.
  let (broker, mem) = MessagingBroker::in_memory();
  let _pending_sub = mem.register_request_handler("slow.clamped", |_| Box::pin(std::future::pending()));
  let limits = WasmResourceLimits { max_messaging_request_timeout_ms: 40, max_call_duration: None, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_messaging_broker(broker).with_allowed_messaging_topics(["slow.clamped"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "timeout-clamp-client", wasm.clone()).await.expect("load timeout client");

  let err = tokio::time::timeout(Duration::from_secs(5), handle.call_service_bytes("svc", "request", &enc_request_payload("slow.clamped", u32::MAX, b"ping")))
    .await
    .expect("clamped request must time out promptly")
    .expect_err("pending handler must time out");
  assert!(err.to_string().contains("timeout"), "expected timeout error, got: {err}");
  fiber.dispose().await.expect("dispose timeout client");

  // 2. Verify exact clamped timeout_ms forwarded to broker.request with max_call_duration: None vs tighter max_call_duration: Some(25ms).
  let recorded = Arc::new(Mutex::new(Vec::new()));
  let rec_broker = MessagingBroker::new(RecordingTimeoutBackend { recorded_timeouts: Arc::clone(&recorded) });

  let no_call_dur_limits = WasmResourceLimits { max_messaging_request_timeout_ms: 40, max_call_duration: None, ..WasmResourceLimits::default() };
  let no_call_dur_loader = permissive_loader(no_call_dur_limits).with_messaging_broker(rec_broker.clone()).with_allowed_messaging_topics(["rec.topic"]).expect("allow topics");
  let (_ctx1, fiber1, h1) = load_messaging_handle(&no_call_dur_loader, "rec-none", wasm.clone()).await.expect("load rec-none");
  assert_eq!(h1.call_service_bytes("svc", "request", &enc_request_payload("rec.topic", u32::MAX, b"a")).await.expect("req u32::MAX"), b"ok");
  assert_eq!(h1.call_service_bytes("svc", "request", &enc_request_payload("rec.topic", 10, b"b")).await.expect("req 10ms"), b"ok");
  fiber1.dispose().await.expect("dispose rec-none");

  let tight_call_dur_limits = WasmResourceLimits { max_messaging_request_timeout_ms: 40, max_call_duration: Some(Duration::from_millis(25)), ..WasmResourceLimits::default() };
  let tight_call_dur_loader = permissive_loader(tight_call_dur_limits).with_messaging_broker(rec_broker).with_allowed_messaging_topics(["rec.topic"]).expect("allow topics");
  let (_ctx2, fiber2, h2) = load_messaging_handle(&tight_call_dur_loader, "rec-some", wasm).await.expect("load rec-some");
  assert_eq!(h2.call_service_bytes("svc", "request", &enc_request_payload("rec.topic", u32::MAX, b"c")).await.expect("req tight call_dur"), b"ok");
  fiber2.dispose().await.expect("dispose rec-some");

  assert_eq!(*recorded.lock().expect("lock"), vec![Some(40), Some(10), Some(25)]);
}

#[tokio::test(start_paused = true)]
async fn wasi_messaging_memory_backend_request_enforces_hard_timeout_cap() {
  let (broker, mem) = MessagingBroker::in_memory();
  let _pending = mem.register_request_handler("cap.topic", |_| Box::pin(std::future::pending()));
  let conn = broker.connect("default").await.expect("connect");

  let start = tokio::time::Instant::now();
  let err = broker.request(&conn, "cap.topic".to_owned(), BrokerMessage::new(b"x".to_vec()), Some(BrokerRequestOptions::new().with_timeout_ms(u32::MAX))).await.expect_err("must time out at hard cap");
  assert_eq!(err, MessagingError::Timeout);
  assert_eq!(start.elapsed(), Duration::from_millis(u64::from(DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS)));
  broker.disconnect(&conn).await.expect("disconnect");
}

#[tokio::test]
async fn wasi_messaging_publish_nonblocking_fanout_with_full_channel_and_concurrent_handlers() {
  let (broker, mem) = MessagingBroker::in_memory();
  let (_full_sub, mut rx_full) = mem.subscribe_channel("fanout.topic", 1);
  let (_healthy_sub, mut rx_healthy) = mem.subscribe_channel("fanout.topic", 8);

  // Two async handlers synchronizing on a 2-party barrier prove concurrent execution via try_join_all.
  let barrier = Arc::new(tokio::sync::Barrier::new(2));
  let h1_hits = Arc::new(AtomicUsize::new(0));
  let h2_hits = Arc::new(AtomicUsize::new(0));
  let (b1, c1) = (Arc::clone(&barrier), Arc::clone(&h1_hits));
  let _h1 = mem.subscribe_handler("fanout.topic", move |_| {
    let (b, c) = (Arc::clone(&b1), Arc::clone(&c1));
    Box::pin(async move {
      b.wait().await;
      c.fetch_add(1, Ordering::AcqRel);
      Ok(())
    })
  });
  let (b2, c2) = (Arc::clone(&barrier), Arc::clone(&h2_hits));
  let _h2 = mem.subscribe_handler("fanout.topic", move |_| {
    let (b, c) = (Arc::clone(&b2), Arc::clone(&c2));
    Box::pin(async move {
      b.wait().await;
      c.fetch_add(1, Ordering::AcqRel);
      Ok(())
    })
  });

  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["fanout.topic"]).expect("allow topics");
  let (_ctx, fiber, handle) = load_messaging_handle(&loader, "fanout-client", build_wasi_messaging_client_component()).await.expect("load fanout client");

  // First publish fills rx_full (capacity 1) and delivers to rx_healthy + both concurrent handlers.
  assert_eq!(
    tokio::time::timeout(Duration::from_secs(5), handle.call_service_bytes("svc", "publish", &enc_topic_payload("fanout.topic", b"m1"))).await.expect("m1 must not deadlock").expect("publish m1"),
    b"ok"
  );
  assert_eq!(rx_full.len(), 1);

  // Leave rx_full completely full; second publish must still deliver immediately to rx_healthy and both concurrent handlers.
  assert_eq!(
    tokio::time::timeout(Duration::from_secs(5), handle.call_service_bytes("svc", "publish", &enc_topic_payload("fanout.topic", b"m2")))
      .await
      .expect("m2 must not block on full channel")
      .expect("publish m2"),
    b"ok"
  );

  assert_eq!(rx_healthy.recv().await.expect("healthy m1").data, b"m1");
  assert_eq!(rx_healthy.recv().await.expect("healthy m2").data, b"m2");
  assert_eq!(rx_full.recv().await.expect("full keeps m1").data, b"m1");
  assert!(rx_full.try_recv().is_err(), "full channel dropped m2 without blocking peers");
  assert_eq!((h1_hits.load(Ordering::Acquire), h2_hits.load(Ordering::Acquire)), (2, 2));

  fiber.dispose().await.expect("dispose fanout client");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_messaging_snapshot_wildcard_cache_invalidation_and_concurrent_fanout() {
  let (broker, mem) = MessagingBroker::in_memory();
  let conn = broker.connect("default").await.expect("connect");

  // Single-recipient channel publish and single-handler request verify exact topic + payload move path.
  let (single_ch_sub, mut single_rx) = mem.subscribe_channel("single.ch", 4);
  broker.publish(&conn, "single.ch".to_owned(), BrokerMessage::new(b"only-channel".to_vec())).await.expect("single channel pub");
  let got = single_rx.recv().await.expect("single channel recv");
  assert_eq!(got.topic.as_deref(), Some("single.ch"));
  assert_eq!(got.data, b"only-channel");
  single_ch_sub.unsubscribe();

  let single_req_sub = mem.register_request_handler("single.req", |msg| {
    Box::pin(async move {
      let mut out = msg.topic.unwrap_or_default().into_bytes();
      out.push(b':');
      out.extend_from_slice(&msg.data);
      Ok(vec![BrokerMessage::new(out)])
    })
  });
  let replies = broker.request(&conn, "single.req".to_owned(), BrokerMessage::new(b"ping".to_vec()), None).await.expect("single req");
  assert_eq!(replies.len(), 1);
  assert_eq!(replies[0].data, b"single.req:ping");
  single_req_sub.unsubscribe();

  // Wildcard pub/sub + request handlers on overlapping patterns with queue groups.
  let pub_w1 = Arc::new(AtomicUsize::new(0));
  let pub_w2 = Arc::new(AtomicUsize::new(0));
  let (pw1, pw2) = (Arc::clone(&pub_w1), Arc::clone(&pub_w2));
  let sub_p1 = mem
    .subscribe_handler_in_group("events.*.created", "workers", move |_| {
      pw1.fetch_add(1, Ordering::AcqRel);
      Box::pin(std::future::ready(Ok(())))
    })
    .expect("p1");
  let sub_p2 = mem
    .subscribe_handler_in_group("events.us.created", "workers", move |_| {
      pw2.fetch_add(1, Ordering::AcqRel);
      Box::pin(std::future::ready(Ok(())))
    })
    .expect("p2");

  let req_r1 = Arc::new(AtomicUsize::new(0));
  let (rr1, rr2) = (Arc::clone(&req_r1), Arc::new(AtomicUsize::new(0)));
  let rr2_c = Arc::clone(&rr2);
  let sub_r1 = mem
    .register_request_handler_in_group("events.*.created", "rpc-pool", move |_| {
      rr1.fetch_add(1, Ordering::AcqRel);
      Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"r1".to_vec())])))
    })
    .expect("r1");
  let sub_r2 = mem
    .register_request_handler_in_group("events.us.created", "rpc-pool", move |_| {
      rr2_c.fetch_add(1, Ordering::AcqRel);
      Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"r2".to_vec())])))
    })
    .expect("r2");

  // Warm wildcard caches and run concurrent publish + request tasks.
  let mut tasks = Vec::new();
  for _ in 0..4 {
    let b = broker.clone();
    let c = conn.clone();
    tasks.push(tokio::spawn(async move {
      for _ in 0..25 {
        b.publish(&c, "events.us.created".to_owned(), BrokerMessage::new(b"ev".to_vec())).await.expect("concurrent pub");
        let rep = b.request(&c, "events.us.created".to_owned(), BrokerMessage::new(b"q".to_vec()), None).await.expect("concurrent req");
        assert_eq!(rep.len(), 1);
      }
    }));
  }
  for t in tasks {
    t.await.expect("join concurrent task");
  }
  assert_eq!(pub_w1.load(Ordering::Acquire) + pub_w2.load(Ordering::Acquire), 100);
  assert_eq!((pub_w1.load(Ordering::Acquire), pub_w2.load(Ordering::Acquire)), (50, 50));
  assert_eq!((req_r1.load(Ordering::Acquire), rr2.load(Ordering::Acquire)), (50, 50));

  // Unsubscribing a pub/sub-only subscription must invalidate pub/sub wildcard cache without disturbing request handlers.
  sub_p2.unsubscribe();
  assert_eq!(mem.subscriber_count("events.us.created"), 0);
  assert_eq!(mem.request_handler_count("events.us.created"), 1);
  for _ in 0..4 {
    broker.publish(&conn, "events.us.created".to_owned(), BrokerMessage::new(b"after-p2".to_vec())).await.expect("pub after p2 drop");
  }
  assert_eq!(pub_w1.load(Ordering::Acquire), 54);
  assert_eq!(pub_w2.load(Ordering::Acquire), 50);

  // Unsubscribing a request-only subscription must invalidate request wildcard cache without disturbing pub/sub.
  sub_r2.unsubscribe();
  assert_eq!(mem.request_handler_count("events.us.created"), 0);
  assert_eq!(mem.subscriber_count("events.*.created"), 1);
  for _ in 0..4 {
    let rep = broker.request(&conn, "events.us.created".to_owned(), BrokerMessage::new(b"after-r2".to_vec()), None).await.expect("req after r2 drop");
    assert_eq!(rep[0].data, b"r1");
  }
  assert_eq!(req_r1.load(Ordering::Acquire), 54);
  assert_eq!(rr2.load(Ordering::Acquire), 50);

  drop(sub_p1);
  drop(sub_r1);
  broker.disconnect(&conn).await.expect("disconnect");
}

#[test]
fn wasi_messaging_topic_matcher_pattern_subsumption_and_queue_group_validation() {
  // 1. `events.>` subsumes narrower wildcard and concrete patterns, rejects broader/disjoint ones.
  let m_gt = MessagingTopicMatcher::compile(["events.>"]).expect("compile events.>");
  assert!(m_gt.is_pattern_allowed("events.*"));
  assert!(m_gt.is_pattern_allowed("events.us.>"));
  assert!(m_gt.is_pattern_allowed("events.us.*"));
  assert!(m_gt.is_pattern_allowed("events.us.created"));
  assert!(m_gt.is_pattern_allowed("events.>"));
  assert!(!m_gt.is_pattern_allowed("events"));
  assert!(!m_gt.is_pattern_allowed(">"));
  assert!(!m_gt.is_pattern_allowed("*.*"));
  assert!(!m_gt.is_pattern_allowed("admin.>"));

  // 2. `events.*` and `events.*.>` reject `events.>`.
  let m_star = MessagingTopicMatcher::compile(["events.*"]).expect("compile events.*");
  assert!(m_star.is_pattern_allowed("events.*"));
  assert!(m_star.is_pattern_allowed("events.created"));
  assert!(!m_star.is_pattern_allowed("events.>"));
  assert!(!m_star.is_pattern_allowed("events.*.*"));
  assert!(!m_star.is_pattern_allowed("events"));

  let m_star_gt = MessagingTopicMatcher::compile(["events.*.>"]).expect("compile events.*.>");
  assert!(m_star_gt.is_pattern_allowed("events.us.>"));
  assert!(m_star_gt.is_pattern_allowed("events.*.>"));
  assert!(m_star_gt.is_pattern_allowed("events.*.*"));
  assert!(m_star_gt.is_pattern_allowed("events.us.created"));
  assert!(!m_star_gt.is_pattern_allowed("events.>"));
  assert!(!m_star_gt.is_pattern_allowed("events.*"));
  assert!(!m_star_gt.is_pattern_allowed("events.us"));

  // 3. Exact-only and empty matchers.
  let m_exact = MessagingTopicMatcher::compile(["orders.created"]).expect("compile exact");
  assert!(m_exact.is_pattern_allowed("orders.created"));
  assert!(!m_exact.is_pattern_allowed("orders.*"));
  assert!(!m_exact.is_pattern_allowed("orders.>"));
  assert!(!MessagingTopicMatcher::empty().is_pattern_allowed("orders.created"));

  // 4. Root `>` subsumes all valid patterns, rejects malformed patterns, and `is_allowed` stays strict.
  let m_all = MessagingTopicMatcher::compile([">"]).expect("compile >");
  assert!(m_all.is_pattern_allowed("a"));
  assert!(m_all.is_pattern_allowed("*"));
  assert!(m_all.is_pattern_allowed(">"));
  assert!(m_all.is_pattern_allowed("a.*.>"));
  assert!(!m_all.is_pattern_allowed(""));
  assert!(!m_all.is_pattern_allowed("a..b"));
  assert!(!m_all.is_pattern_allowed(">.a"));
  assert!(!m_all.is_pattern_allowed("a*"));
  assert!(!m_all.is_pattern_allowed("a b"));
  assert!(m_all.is_allowed("events.created"));
  assert!(!m_all.is_allowed("events.*"), "is_allowed must stay strict for concrete topics");
  assert!(!m_all.is_allowed("events.>"), "is_allowed must stay strict for concrete topics");
  assert!(!m_all.is_allowed(">"), "is_allowed must stay strict for concrete topics");

  // 5. Public `validate_queue_group` validation.
  assert!(cordis_package_wasm::validate_queue_group("workers").is_ok());
  assert!(cordis_package_wasm::validate_queue_group("pool-1.us").is_ok());
  assert!(cordis_package_wasm::validate_queue_group("").is_err());
  assert!(cordis_package_wasm::validate_queue_group("bad group").is_err());
  assert!(cordis_package_wasm::validate_queue_group("bad\0group").is_err());
  assert!(cordis_package_wasm::validate_queue_group(&"g".repeat(257)).is_err());
}

#[tokio::test]
async fn wasi_messaging_sharded_wildcard_lru_saturation_and_queue_fairness() {
  use cordis_package_wasm::MemoryMessagingBackend;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let mem = Arc::new(MemoryMessagingBackend::new());
  let conn_id = mem.connect("default").await.expect("connect");
  let ungrouped_hits = Arc::new(AtomicUsize::new(0));
  let uh = Arc::clone(&ungrouped_hits);
  let _ungrouped = mem.subscribe_handler("events.*", move |_msg| {
    uh.fetch_add(1, Ordering::Relaxed);
    Box::pin(std::future::ready(Ok(())))
  });

  let group_hits: Vec<Arc<AtomicUsize>> = (0..3).map(|_| Arc::new(AtomicUsize::new(0))).collect();
  let mut _group_subs = Vec::new();
  for hits in &group_hits {
    let h = Arc::clone(hits);
    _group_subs.push(
      mem
        .subscribe_handler_in_group("events.*", "workers", move |_msg| {
          h.fetch_add(1, Ordering::Relaxed);
          Box::pin(std::future::ready(Ok(())))
        })
        .expect("subscribe queue handler"),
    );
  }

  // Saturate all 16 LRU shards (> 1,024 unique concrete topics) concurrently across 4 publisher tasks.
  let mut tasks = Vec::new();
  for worker in 0..4usize {
    let b = Arc::clone(&mem);
    let cid = conn_id.clone();
    tasks.push(tokio::spawn(async move {
      for i in 0..512usize {
        let topic = format!("events.t{}", worker * 512 + i);
        b.publish(&cid, topic, BrokerMessage::new(b"ev".to_vec())).await.expect("publish");
      }
    }));
  }
  for t in tasks {
    t.await.expect("join publisher");
  }

  // Re-publish 64 hot topics (evicted earlier, now re-cached cleanly).
  for i in 0..64usize {
    let topic = format!("events.t{i}");
    mem.publish(&conn_id, topic, BrokerMessage::new(b"hot".to_vec())).await.expect("publish hot");
  }

  let expected_total = 4 * 512 + 64; // 2112 (divisible by 3 -> 704 each)
  assert_eq!(ungrouped_hits.load(Ordering::Acquire), expected_total);
  for (idx, hits) in group_hits.iter().enumerate() {
    assert_eq!(hits.load(Ordering::Acquire), expected_total / 3, "queue group member {idx} must receive exact round-robin share");
  }
}

#[tokio::test(start_paused = true)]
async fn wasi_messaging_concurrent_scatter_gather_request_skips_stalled_responder() {
  use cordis_package_wasm::{BrokerRequestOptions, MemoryMessagingBackend};
  let mem = Arc::new(MemoryMessagingBackend::new());
  let conn_id = mem.connect("default").await.expect("connect");

  // 1. Stalled responder registered FIRST must not block fast responder for expected_replies = 1.
  let _stalled1 = mem.register_request_handler("sg.one", |_| Box::pin(std::future::pending()));
  let _fast1 = mem.register_request_handler("sg.one", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"fast-1".to_vec())]))));
  let replies = mem
    .request(&conn_id, "sg.one".into(), BrokerMessage::new(b"q".to_vec()), Some(BrokerRequestOptions { timeout_ms: Some(5_000), expected_replies: Some(1) }))
    .await
    .expect("fast responder fulfills expected_replies=1");
  assert_eq!(replies.len(), 1);
  assert_eq!(replies[0].data, b"fast-1");

  // 2. Two fast responders + one stalled responder fulfill expected_replies = 2 immediately.
  let _stalled2 = mem.register_request_handler("sg.two", |_| Box::pin(std::future::pending()));
  let _fast2a = mem.register_request_handler("sg.two", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"a".to_vec())]))));
  let _fast2b = mem.register_request_handler("sg.two", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"b".to_vec())]))));
  let replies2 = mem
    .request(&conn_id, "sg.two".into(), BrokerMessage::new(b"q".to_vec()), Some(BrokerRequestOptions { timeout_ms: Some(5_000), expected_replies: Some(2) }))
    .await
    .expect("two fast responders fulfill expected_replies=2");
  let mut bodies: Vec<&[u8]> = replies2.iter().map(|m| m.data.as_slice()).collect();
  bodies.sort_unstable();
  assert_eq!(bodies, vec![b"a".as_slice(), b"b".as_slice()]);

  // 3. All-stalled responders time out cleanly under paused virtual time.
  let _stalled3a = mem.register_request_handler("sg.timeout", |_| Box::pin(std::future::pending()));
  let _stalled3b = mem.register_request_handler("sg.timeout", |_| Box::pin(std::future::pending()));
  let err = mem
    .request(&conn_id, "sg.timeout".into(), BrokerMessage::new(b"q".to_vec()), Some(BrokerRequestOptions { timeout_ms: Some(50), expected_replies: Some(1) }))
    .await
    .expect_err("all stalled responders must time out")
    .to_string();
  assert!(err.contains("timed out") || err.contains("timeout"), "expected timeout error, got: {err}");
}

#[test]
fn wasi_messaging_topic_allowlist_cap_and_direct_trie_intersection() {
  use cordis_package_wasm::{DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS, manifest::WasmPluginManifest};

  let max_patterns: Vec<String> = (0..DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS).map(|i| format!("svc.t{i}")).collect();
  assert!(MessagingTopicMatcher::compile(max_patterns.iter().map(String::as_str)).is_ok());

  let mut manifest_ok = WasmPluginManifest::new("cap-ok");
  manifest_ok.allowed_messaging_topics = max_patterns.iter().cloned().collect();
  assert!(manifest_ok.validate().is_ok());

  let mut over_patterns = max_patterns;
  over_patterns.push("svc.overflow".into());
  let compile_err = MessagingTopicMatcher::compile(over_patterns.iter().map(String::as_str)).expect_err("257 patterns must be rejected by compile").to_string();
  assert!(compile_err.contains("exceeds maximum"), "unexpected compile cap error: {compile_err}");

  let mut manifest_err = WasmPluginManifest::new("cap-over");
  manifest_err.allowed_messaging_topics = over_patterns.into_iter().collect();
  let val_err = manifest_err.validate().expect_err("257 patterns must be rejected by manifest validate").to_string();
  assert!(val_err.contains("exceeds maximum"), "unexpected manifest cap error: {val_err}");

  // Direct TopicTrie wildcard intersections via clamp_to:
  let m1 = MessagingTopicMatcher::compile(["a.*"]).unwrap().clamp_to(&MessagingTopicMatcher::compile(["*.>"]).unwrap());
  assert!(m1.is_allowed("a.b"));
  assert!(!m1.is_allowed("a.b.c"));
  assert!(!m1.is_allowed("x.b"));

  let m2 = MessagingTopicMatcher::compile([">"]).unwrap().clamp_to(&MessagingTopicMatcher::compile(["a.b.*"]).unwrap());
  assert!(m2.is_allowed("a.b.c"));
  assert!(!m2.is_allowed("a.b"));
  assert!(!m2.is_allowed("a.b.c.d"));

  let m3 = MessagingTopicMatcher::compile(["a.*.c"]).unwrap().clamp_to(&MessagingTopicMatcher::compile(["a.b.*"]).unwrap());
  assert!(m3.is_allowed("a.b.c"));
  assert!(!m3.is_allowed("a.x.c"));
  assert!(!m3.is_allowed("a.b.x"));

  let m4 = MessagingTopicMatcher::compile(["a.*.c"]).unwrap().clamp_to(&MessagingTopicMatcher::compile(["x.*.c"]).unwrap());
  assert!(m4.is_empty());

  let m5 = MessagingTopicMatcher::compile(["a.>"]).unwrap().clamp_to(&MessagingTopicMatcher::compile(["a.b.>"]).unwrap());
  assert!(m5.is_allowed("a.b.c"));
  assert!(m5.is_allowed("a.b.c.d"));
  assert!(!m5.is_allowed("a.x"));
}

#[test]
fn decl_wasm_manifest_schema_validates_messaging_topics_and_queue_group() {
  use cordis_package_wasm::decl_wasm_manifest_schema;
  use cordis_spec::ConfigValue;

  let schema = decl_wasm_manifest_schema();
  let obj = |entries: Vec<(&str, ConfigValue)>| ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>());

  // Valid snake_case and camelCase string, object, array, and null forms
  for valid in [
    obj(vec![("messaging_queue_group", "workers".into()), ("messaging_topics", "jobs.*".into())]),
    obj(vec![("messagingQueueGroup", "workers".into()), ("messagingTopics", "jobs.*".into())]),
    obj(vec![("messaging_topics", obj(vec![("topic", "orders.created".into()), ("queue_group", "billing".into())]))]),
    obj(vec![("messagingTopics", obj(vec![("topic", "orders.created".into()), ("queueGroup", "billing".into())]))]),
    obj(vec![(
      "messaging_topics",
      ConfigValue::Array(vec!["events.>".into(), obj(vec![("topic", "jobs.*".into()), ("queue_group", "workers".into())]), obj(vec![("topic", "rpc.echo".into()), ("queueGroup", "rpc".into())])]),
    )]),
    obj(vec![("messaging_queue_group", ConfigValue::Null), ("messaging_topics", ConfigValue::Null)]),
  ] {
    assert!(schema.validate(&valid).is_ok(), "expected valid manifest schema for {valid:?}");
  }

  // Invalid types and unknown topic object keys are rejected
  for invalid in [
    obj(vec![("messaging_queue_group", 42i64.into())]),
    obj(vec![("messaging_topics", 123i64.into())]),
    obj(vec![("messaging_topics", obj(vec![("topic", "orders.created".into()), ("group", "typo".into())]))]),
    obj(vec![("messaging_topics", ConfigValue::Array(vec![obj(vec![("queue_group", "missing-topic".into())])]))]),
  ] {
    assert!(schema.validate(&invalid).is_err(), "expected invalid manifest schema for {invalid:?}");
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasi_messaging_barrier_concurrent_queue_group_membership_churn() {
  use cordis_package_wasm::{BrokerRequestOptions, MemoryMessagingBackend};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use tokio::sync::Barrier;

  let mem = Arc::new(MemoryMessagingBackend::new());
  let conn_id = mem.connect("default").await.expect("connect");

  // Pinned baseline handlers ensure every publish/request has an active delivery target
  // while the churning queue groups rapidly subscribe and unsubscribe concurrently.
  let baseline_pub_hits = Arc::new(AtomicUsize::new(0));
  let bph = Arc::clone(&baseline_pub_hits);
  let baseline_pub_sub = mem
    .subscribe_handler_in_group("churn.*", "baseline-pub", move |_| {
      bph.fetch_add(1, Ordering::Relaxed);
      Box::pin(std::future::ready(Ok(())))
    })
    .expect("baseline pub sub");
  let baseline_rpc_sub =
    mem.register_request_handler_in_group("churn.rpc.*", "baseline-rpc", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"baseline".to_vec())])))).expect("baseline rpc sub");

  let churn_pub_hits = Arc::new(AtomicUsize::new(0));
  let churn_rpc_hits = Arc::new(AtomicUsize::new(0));
  let churn_done = Arc::new(AtomicBool::new(false));
  let post_churn_leaked_hits = Arc::new(AtomicUsize::new(0));

  const CHURN_TASKS: usize = 4;
  const PUB_TASKS: usize = 4;
  const REQ_TASKS: usize = 4;
  const PUBS_PER_TASK: usize = 60;
  const REQS_PER_TASK: usize = 40;
  const CHURN_ITERS: usize = 40;

  let barrier = Arc::new(Barrier::new(CHURN_TASKS + PUB_TASKS + REQ_TASKS));
  let mut handles = Vec::new();

  for _ in 0..CHURN_TASKS {
    let b = Arc::clone(&mem);
    let bar = Arc::clone(&barrier);
    let pub_hits = Arc::clone(&churn_pub_hits);
    let rpc_hits = Arc::clone(&churn_rpc_hits);
    let done = Arc::clone(&churn_done);
    let leaked = Arc::clone(&post_churn_leaked_hits);
    handles.push(tokio::spawn(async move {
      bar.wait().await;
      for i in 0..CHURN_ITERS {
        let ph = Arc::clone(&pub_hits);
        let d1 = Arc::clone(&done);
        let l1 = Arc::clone(&leaked);
        let pub_guard = b
          .subscribe_handler_in_group(if i % 2 == 0 { "churn.*" } else { "churn.a" }, "workers", move |_| {
            if d1.load(Ordering::Acquire) {
              l1.fetch_add(1, Ordering::Relaxed);
            } else {
              ph.fetch_add(1, Ordering::Relaxed);
            }
            Box::pin(std::future::ready(Ok(())))
          })
          .expect("subscribe churn worker");

        let rh = Arc::clone(&rpc_hits);
        let d2 = Arc::clone(&done);
        let l2 = Arc::clone(&leaked);
        let rpc_guard = b
          .register_request_handler_in_group(if i % 2 == 0 { "churn.rpc.*" } else { "churn.rpc.echo" }, "rpc-workers", move |_| {
            if d2.load(Ordering::Acquire) {
              l2.fetch_add(1, Ordering::Relaxed);
            } else {
              rh.fetch_add(1, Ordering::Relaxed);
            }
            Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(b"churn".to_vec())])))
          })
          .expect("register churn rpc worker");

        tokio::task::yield_now().await;
        pub_guard.unsubscribe();
        rpc_guard.unsubscribe();
      }
    }));
  }

  for worker in 0..PUB_TASKS {
    let b = Arc::clone(&mem);
    let cid = conn_id.clone();
    let bar = Arc::clone(&barrier);
    handles.push(tokio::spawn(async move {
      bar.wait().await;
      for i in 0..PUBS_PER_TASK {
        let topic = match (worker + i) % 3 {
          0 => "churn.a",
          1 => "churn.b",
          _ => "churn.c",
        };
        b.publish(&cid, topic.to_owned(), BrokerMessage::new(b"payload".to_vec())).await.expect("publish during churn");
      }
    }));
  }

  for worker in 0..REQ_TASKS {
    let b = Arc::clone(&mem);
    let cid = conn_id.clone();
    let bar = Arc::clone(&barrier);
    handles.push(tokio::spawn(async move {
      bar.wait().await;
      for i in 0..REQS_PER_TASK {
        let topic = if (worker + i) % 2 == 0 { "churn.rpc.echo" } else { "churn.rpc.ping" };
        let replies = b
          .request(&cid, topic.to_owned(), BrokerMessage::new(b"req".to_vec()), Some(BrokerRequestOptions { timeout_ms: Some(5_000), expected_replies: Some(1) }))
          .await
          .expect("request during churn must receive reply from baseline or churn group");
        assert!(!replies.is_empty());
        assert!(replies.iter().all(|m| m.data == b"baseline" || m.data == b"churn"), "unexpected reply payload during churn: {:?}", replies);
      }
    }));
  }

  for h in handles {
    h.await.expect("concurrent churn task must not panic");
  }

  assert_eq!(baseline_pub_hits.load(Ordering::Acquire), PUB_TASKS * PUBS_PER_TASK);

  // After all churn tasks unsubscribed, verify zero leaked churn handlers fire.
  churn_done.store(true, Ordering::Release);
  mem.publish(&conn_id, "churn.a".to_owned(), BrokerMessage::new(b"after".to_vec())).await.expect("post-churn publish");
  let post_replies = mem
    .request(&conn_id, "churn.rpc.echo".to_owned(), BrokerMessage::new(b"after".to_vec()), Some(BrokerRequestOptions { timeout_ms: Some(5_000), expected_replies: Some(1) }))
    .await
    .expect("post-churn request");
  assert_eq!(post_replies.len(), 1);
  assert_eq!(post_replies[0].data, b"baseline");
  assert_eq!(post_churn_leaked_hits.load(Ordering::Acquire), 0, "unsubscribed churn handlers must not leak");

  baseline_pub_sub.unsubscribe();
  baseline_rpc_sub.unsubscribe();
}

#[test]
fn messaging_topic_matcher_enforces_pattern_cap_on_clamp_to_and_merge() {
  use cordis_package_wasm::{DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS, MessagingTopicMatcher, WasmCapabilitySet};

  // 256 x 256 wildcard counterexample: clamping 256 `a{i}.*` patterns against 256 `*.b{j}` patterns
  // would produce 65,536 intersected patterns without cap enforcement.
  let left_pats: Vec<String> = (0..DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS).map(|i| format!("a{i}.*")).collect();
  let right_pats: Vec<String> = (0..DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS).map(|j| format!("*.b{j}")).collect();
  let left = MessagingTopicMatcher::compile(left_pats.iter().map(String::as_str)).expect("compile 256 left wildcards");
  let right = MessagingTopicMatcher::compile(right_pats.iter().map(String::as_str)).expect("compile 256 right wildcards");

  let err = left.try_clamp_to(&right).expect_err("256x256 wildcard intersection must exceed pattern cap").to_string();
  assert!(err.contains("exceeds maximum"), "unexpected try_clamp_to error: {err}");

  // Infallible clamp_to fails closed (empty deny-all matcher) and never explodes to 65,536 patterns.
  let clamped = left.clamp_to(&right);
  assert!(clamped.is_empty(), "overflowing clamp_to must fail closed to empty");
  assert_eq!(clamped.len(), 0);
  assert!(!clamped.is_allowed("a0.b0"));

  // Chained WasmCapabilitySet::with_allowed_messaging_topics enforces the pattern cap during merge.
  let merge_err = WasmCapabilitySet::deny_all()
    .with_allowed_messaging_topics(&left_pats)
    .expect("first 256 patterns")
    .with_allowed_messaging_topics(&right_pats)
    .expect_err("merging another 256 disjoint patterns must exceed cap")
    .to_string();
  assert!(merge_err.contains("exceeds maximum"), "unexpected merge error: {merge_err}");

  // Infallible WasmCapabilitySet::merge also fails closed when merged pattern count exceeds cap.
  let set_a = WasmCapabilitySet::deny_all().with_allowed_messaging_topics(&left_pats[..200]).expect("200 patterns a");
  let set_b = WasmCapabilitySet::deny_all().with_allowed_messaging_topics(&right_pats[..200]).expect("200 patterns b");
  let merged = set_a.merge(&set_b);
  assert!(merged.allowed_messaging_topics().is_empty(), "overflowing merge must fail closed to empty");
}

struct HangingMessagingBackend {
  hang_connect: bool,
  hang_publish: bool,
}

impl MessagingBackend for HangingMessagingBackend {
  fn connect(&self, broker_name: &str) -> BoxFuture<'static, Result<String, MessagingError>> {
    if self.hang_connect { Box::pin(std::future::pending()) } else { Box::pin(std::future::ready(Ok(format!("conn:{broker_name}")))) }
  }
  fn disconnect(&self, _connection_id: &str) -> BoxFuture<'static, Result<(), MessagingError>> {
    Box::pin(std::future::ready(Ok(())))
  }
  fn publish(&self, _connection_id: &str, _topic: String, _message: BrokerMessage) -> BoxFuture<'static, Result<(), MessagingError>> {
    if self.hang_publish { Box::pin(std::future::pending()) } else { Box::pin(std::future::ready(Ok(()))) }
  }
  fn request(&self, _connection_id: &str, _topic: String, _message: BrokerMessage, _options: Option<BrokerRequestOptions>) -> BoxFuture<'static, Result<Vec<BrokerMessage>, MessagingError>> {
    Box::pin(std::future::pending())
  }
}

#[tokio::test]
async fn wasi_messaging_async_hostcalls_enforce_max_call_duration_timeout() {
  tokio::time::pause();
  let limits = WasmResourceLimits { max_call_duration: Some(Duration::from_millis(50)), ..WasmResourceLimits::default() };

  // 1. Hanging connect times out cleanly.
  let broker_conn = MessagingBroker::new(HangingMessagingBackend { hang_connect: true, hang_publish: false });
  let loader_conn = permissive_loader(limits.clone()).with_messaging_broker(broker_conn).with_allowed_messaging_topics(["events"]).expect("allow");
  let (_c1, f1, h1) = load_messaging_handle(&loader_conn, "hang-connect", build_wasi_messaging_client_component()).await.expect("load");
  let err_conn = h1.call_service_bytes("svc", "publish", &enc_topic_payload("events", b"x")).await.expect_err("hanging connect must time out");
  assert!(err_conn.to_string().contains("timeout"), "expected timeout error on connect, got: {err_conn}");
  let _ = f1.dispose().await;

  // 2. Hanging publish times out cleanly.
  let broker_pub = MessagingBroker::new(HangingMessagingBackend { hang_connect: false, hang_publish: true });
  let loader_pub = permissive_loader(limits).with_messaging_broker(broker_pub).with_allowed_messaging_topics(["events"]).expect("allow");
  let (_c2, f2, h2) = load_messaging_handle(&loader_pub, "hang-publish", build_wasi_messaging_client_component()).await.expect("load");
  let err_pub = h2.call_service_bytes("svc", "publish", &enc_topic_payload("events", b"x")).await.expect_err("hanging publish must time out");
  assert!(err_pub.to_string().contains("timeout"), "expected timeout error on publish, got: {err_pub}");
  let _ = f2.dispose().await;
}

#[tokio::test]
async fn wasi_messaging_exact_topic_multi_group_spill_and_getter_host_heap_budget() {
  // 1. Exact-topic pub/sub and request dispatch across 10 queue groups (> SMALL_GROUP_REF_CAP=8) exercises both inline and spilled SmallRefBuf paths.
  let (broker, mem) = MessagingBroker::in_memory();
  let conn = broker.connect("local").await.unwrap();
  let mut subs = Vec::new();
  let mut rxs = Vec::new();
  for i in 0..10usize {
    let (sub, rx) = mem.subscribe_channel_in_group("exact.spill", format!("g{i}"), 4).unwrap();
    subs.push(sub);
    rxs.push(rx);
    let rsub = mem
      .register_request_handler_in_group("exact.req.spill", format!("g{i}"), move |msg| {
        let mut data = msg.data;
        data.push(u8::try_from(i).unwrap());
        Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(data)])))
      })
      .unwrap();
    subs.push(rsub);
  }
  broker.publish(&conn, "exact.spill".into(), BrokerMessage::new(b"hi".to_vec())).await.unwrap();
  for (i, rx) in rxs.iter_mut().enumerate() {
    let got = rx.try_recv().unwrap_or_else(|_| panic!("group g{i} must receive published message"));
    assert_eq!(got.data, b"hi");
    assert_eq!(got.topic.as_deref(), Some("exact.spill"));
  }
  let replies = broker.request(&conn, "exact.req.spill".into(), BrokerMessage::new(b"q".to_vec()), Some(BrokerRequestOptions { expected_replies: Some(10), timeout_ms: Some(1_000) })).await.unwrap();
  assert_eq!(replies.len(), 10, "all 10 exact-topic queue groups must reply");
  drop(subs);

  // 2. message.data() enforces HostHeapBudget before cloning buffer onto host heap.
  let (hb_broker, hb_mem) = MessagingBroker::in_memory();
  let _hb_sub = hb_mem.register_request_handler("hb.topic", |_| Box::pin(std::future::ready(Ok(vec![BrokerMessage::new(vec![b'X'; 60])]))));
  // 96B budget fits the incoming 60B message resource + 5B conn_id (65B),
  // but message.data() needs another 60B to clone the Vec<u8> for Wasmtime lowering (125B > 96B).
  let hb_limits = WasmResourceLimits { max_payload_bytes: 1024, max_wasi_http_host_bytes: 96, ..WasmResourceLimits::default() };
  let hb_loader = permissive_loader(hb_limits).with_messaging_broker(hb_broker).with_allowed_messaging_topics(["hb.topic"]).expect("allow");
  let (_ctx, hb_fiber, hb_handle) = load_messaging_handle(&hb_loader, "hb-getter", build_wasi_messaging_client_component()).await.expect("load");
  let err = hb_handle.call_service_bytes("svc", "request", &enc_request_opts("hb.topic", 1, 1_000, b"go")).await.expect_err("message.data() exceeding host heap budget must fail");
  assert!(err.to_string().contains("host heap budget exceeded"), "expected host heap budget exceeded, got: {err}");
  hb_fiber.dispose().await.unwrap();
}
