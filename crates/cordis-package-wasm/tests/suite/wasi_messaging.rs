//! Real compiled WASI messaging (`wasi:messaging/{types,producer,request-reply,incoming-handler}@0.2.0-draft`) component tests.
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, default_loader, mem_mod_wat, mount_compiled, mount_loaded, permissive_loader};
use cordis_core::{Context, Fiber, Inject};
use cordis_package_wasm::{
  BrokerMessage, BrokerRequestOptions, CompileOptions, MessagingBackend, MessagingBroker, MessagingError, WasmCapabilitySet, WasmComponentWorld, WasmHostError, WasmPluginConfig, WasmPluginHandle,
  WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmSource, WasmTrapKind, decl_wasm_manifest_schema, manifest_canonical_digest, validate_messaging_topic,
};
use futures_util::future::BoxFuture;
use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};

async fn load_messaging_handle(loader: &WasmPluginLoader, name: &str, wasm: Vec<u8>) -> Result<(Context, Fiber, WasmPluginHandle), WasmHostError> {
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, loader, name, wasm).await?;
  Ok((ctx, fiber, handle))
}

fn enc_topic_payload(topic: &str, payload: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(1 + topic.len() + payload.len());
  out.push(topic.len() as u8);
  out.extend_from_slice(topic.as_bytes());
  out.extend_from_slice(payload);
  out
}

fn enc_request_payload(topic: &str, timeout_ms: u32, payload: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(5 + topic.len() + payload.len());
  out.push(topic.len() as u8);
  out.extend_from_slice(topic.as_bytes());
  out.extend_from_slice(&timeout_ms.to_le_bytes());
  out.extend_from_slice(payload);
  out
}

/// Builds a real `cordis:plugin/guest@1.0.0` component importing `wasi:messaging/{types,producer,request-reply}@0.2.0-draft`.
/// - `on-call("publish", [tlen:u8, topic..., payload...])`: connects to `"default"`, constructs a message with content-type
///   and metadata, calls `producer.send`, disconnects, returns `b"ok"`.
/// - `on-call("request", [tlen:u8, topic..., timeout_ms:u32_le, payload...])`: connects to `"default"`, sends request with
///   `expected-replies: Some(1)` and `timeout-ms: Some(timeout_ms)`, returns first reply payload bytes.
fn build_wasi_messaging_client_component() -> Vec<u8> {
  let mem = mem_mod_wat(4, 16384, "");
  let wat = format!(
    r#"(component
      (import "wasi:messaging/types@0.2.0-draft" (instance $m-types
        (type $meta-def (list (tuple string string)))
        (export "metadata" (type $meta (eq $meta-def)))
        (type $err-def (variant
          (case "timeout")
          (case "connection" string)
          (case "permission-denied" string)
          (case "invalid-data" string)
          (case "other" string)
        ))
        (export "error" (type $err (eq $err-def)))
        (export "client" (type $client (sub resource)))
        (export "message" (type $msg (sub resource)))
        (export "[static]client.connect" (func (param "name" string) (result (result (own $client) (error $err)))))
        (export "[method]client.disconnect" (func (param "self" (borrow $client)) (result (result (error $err)))))
        (export "[constructor]message" (func (param "data" (list u8)) (result (own $msg))))
        (export "[method]message.set-content-type" (func (param "self" (borrow $msg)) (param "content-type" string)))
        (export "[method]message.add-metadata" (func (param "self" (borrow $msg)) (param "key" string) (param "value" string)))
        (export "[method]message.data" (func (param "self" (borrow $msg)) (result (list u8))))
      ))
      (alias export $m-types "error" (type $err-ty))
      (alias export $m-types "client" (type $client-ty))
      (alias export $m-types "message" (type $msg-ty))
      (import "wasi:messaging/producer@0.2.0-draft" (instance $m-prod
        (alias outer 1 $err-ty (type $e-o))
        (export "error" (type $e (eq $e-o)))
        (alias outer 1 $client-ty (type $c-o))
        (export "client" (type $c (eq $c-o)))
        (alias outer 1 $msg-ty (type $m-o))
        (export "message" (type $m (eq $m-o)))
        (export "send" (func (param "c" (borrow $c)) (param "topic" string) (param "message" (own $m)) (result (result (error $e)))))
      ))
      (import "wasi:messaging/request-reply@0.2.0-draft" (instance $m-rr
        (alias outer 1 $err-ty (type $e-o))
        (export "error" (type $e (eq $e-o)))
        (alias outer 1 $client-ty (type $c-o))
        (export "client" (type $c (eq $c-o)))
        (alias outer 1 $msg-ty (type $m-o))
        (export "message" (type $m (eq $m-o)))
        (type $ro-def (record (field "expected-replies" (option u32)) (field "timeout-ms" (option u32))))
        (export "request-options" (type $ro (eq $ro-def)))
        (export "request" (func (param "c" (borrow $c)) (param "topic" string) (param "message" (own $m)) (param "options" (option $ro)) (result (result (list (own $m)) (error $e)))))
      ))
      (alias export $m-types "[static]client.connect" (func $f-connect))
      (alias export $m-types "[method]client.disconnect" (func $f-disconnect))
      (alias export $m-types "[constructor]message" (func $f-msg-new))
      (alias export $m-types "[method]message.set-content-type" (func $f-msg-set-ct))
      (alias export $m-types "[method]message.add-metadata" (func $f-msg-add-meta))
      (alias export $m-types "[method]message.data" (func $f-msg-data))
      (alias export $m-prod "send" (func $f-send))
      (alias export $m-rr "request" (func $f-request))
      {mem}
      (core func $c-connect (canon lower (func $f-connect) (memory $memory) (realloc $realloc)))
      (core func $c-disconnect (canon lower (func $f-disconnect) (memory $memory) (realloc $realloc)))
      (core func $c-msg-new (canon lower (func $f-msg-new) (memory $memory) (realloc $realloc)))
      (core func $c-msg-set-ct (canon lower (func $f-msg-set-ct) (memory $memory) (realloc $realloc)))
      (core func $c-msg-add-meta (canon lower (func $f-msg-add-meta) (memory $memory) (realloc $realloc)))
      (core func $c-msg-data (canon lower (func $f-msg-data) (memory $memory) (realloc $realloc)))
      (core func $c-send (canon lower (func $f-send) (memory $memory) (realloc $realloc)))
      (core func $c-request (canon lower (func $f-request) (memory $memory) (realloc $realloc)))
      (core func $c-drop-client (canon resource.drop $client-ty))
      (core func $c-drop-msg (canon resource.drop $msg-ty))
      (core module $guest
        (import "env" "memory" (memory 4))
        (import "env" "connect" (func $connect (param i32 i32 i32)))
        (import "env" "disconnect" (func $disconnect (param i32 i32)))
        (import "env" "msg_new" (func $msg_new (param i32 i32) (result i32)))
        (import "env" "msg_set_ct" (func $msg_set_ct (param i32 i32 i32)))
        (import "env" "msg_add_meta" (func $msg_add_meta (param i32 i32 i32 i32 i32)))
        (import "env" "msg_data" (func $msg_data (param i32 i32)))
        (import "env" "send" (func $send (param i32 i32 i32 i32 i32)))
        (import "env" "request" (func $request (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "env" "drop_client" (func $drop_client (param i32)))
        (import "env" "drop_msg" (func $drop_msg (param i32)))
        (data (i32.const 64) "default")
        (data (i32.const 96) "application/octet-stream")
        (data (i32.const 128) "origin")
        (data (i32.const 144) "wasm-producer")
        (data (i32.const 176) "ok")
        (data (i32.const 192) "timeout")
        (data (i32.const 208) "permission-denied:")
        (data (i32.const 240) "connection:")
        (data (i32.const 264) "other:")
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        ;; Helper: format variant error at $err_ptr (disc at +0, payload str at +4/+8) into guest Result at 4096.
        (func $ret_variant_err (param $err_ptr i32) (result i32)
          (local $tag i32)
          (local.set $tag (i32.load8_u (local.get $err_ptr)))
          (i32.store (i32.const 4096) (i32.const 1))
          (if (i32.eq (local.get $tag) (i32.const 0))
            (then
              (i32.store (i32.const 4100) (i32.const 192))
              (i32.store (i32.const 4104) (i32.const 7))
              (return (i32.const 4096))))
          (i32.store (i32.const 4100) (i32.load (i32.add (local.get $err_ptr) (i32.const 4))))
          (i32.store (i32.const 4104) (i32.load (i32.add (local.get $err_ptr) (i32.const 8))))
          (i32.const 4096))
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $client i32)
          (local $msg i32)
          (local $tlen i32)
          (local $tptr i32)
          (local $dptr i32)
          (local $dlen i32)
          (local $timeout_ms i32)
          (local $replies_ptr i32)
          (local $replies_len i32)
          (local $first_reply i32)
          ;; Connect to "default" -> retptr 1024 (result<client, err>: tag u8 at 1024, payload at 1028)
          (call $connect (i32.const 64) (i32.const 7) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0))
            (then (return (call $ret_variant_err (i32.const 1028)))))
          (local.set $client (i32.load (i32.const 1028)))
          (local.set $tlen (i32.load8_u (local.get $pp)))
          (local.set $tptr (i32.add (local.get $pp) (i32.const 1)))
          ;; Method dispatch by first byte: 'p' (112) = publish, 'r' (114) = request
          (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 112))
            (then
              (local.set $dptr (i32.add (local.get $tptr) (local.get $tlen)))
              (local.set $dlen (i32.sub (local.get $pl) (i32.add (i32.const 1) (local.get $tlen))))
              (local.set $msg (call $msg_new (local.get $dptr) (local.get $dlen)))
              (call $msg_set_ct (local.get $msg) (i32.const 96) (i32.const 24))
              (call $msg_add_meta (local.get $msg) (i32.const 128) (i32.const 6) (i32.const 144) (i32.const 13))
              (call $send (local.get $client) (local.get $tptr) (local.get $tlen) (local.get $msg) (i32.const 1152))
              (if (i32.ne (i32.load8_u (i32.const 1152)) (i32.const 0))
                (then
                  (call $drop_client (local.get $client))
                  (return (call $ret_variant_err (i32.const 1156)))))
              (call $disconnect (local.get $client) (i32.const 1280))
              (call $drop_client (local.get $client))
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 176))
              (i32.store (i32.const 4104) (i32.const 2))
              (return (i32.const 4096))))
          ;; Request path
          (local.set $timeout_ms (i32.load (i32.add (local.get $tptr) (local.get $tlen))))
          (local.set $dptr (i32.add (i32.add (local.get $tptr) (local.get $tlen)) (i32.const 4)))
          (local.set $dlen (i32.sub (local.get $pl) (i32.add (i32.const 5) (local.get $tlen))))
          (local.set $msg (call $msg_new (local.get $dptr) (local.get $dlen)))
          ;; request(client, tptr, tlen, msg, opt_some=1, exp_some=1, exp=1, to_some=1, to=timeout_ms, retptr=1408)
          (call $request (local.get $client) (local.get $tptr) (local.get $tlen) (local.get $msg) (i32.const 1) (i32.const 1) (i32.const 1) (i32.const 1) (local.get $timeout_ms) (i32.const 1408))
          (if (i32.ne (i32.load8_u (i32.const 1408)) (i32.const 0))
            (then
              (call $drop_client (local.get $client))
              (return (call $ret_variant_err (i32.const 1412)))))
          (local.set $replies_ptr (i32.load (i32.const 1412)))
          (local.set $replies_len (i32.load (i32.const 1416)))
          (call $drop_client (local.get $client))
          (if (i32.eq (local.get $replies_len) (i32.const 0))
            (then
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 0))
              (i32.store (i32.const 4104) (i32.const 0))
              (return (i32.const 4096))))
          (local.set $first_reply (i32.load (local.get $replies_ptr)))
          (call $msg_data (local.get $first_reply) (i32.const 1536))
          (call $drop_msg (local.get $first_reply))
          (i32.store (i32.const 4096) (i32.const 0))
          (i32.store (i32.const 4100) (i32.load (i32.const 1536)))
          (i32.store (i32.const 4104) (i32.load (i32.const 1540)))
          (i32.const 4096))
      )
      (core instance $impl_inst (instantiate $guest (with "env" (instance
        (export "memory" (memory $memory))
        (export "connect" (func $c-connect))
        (export "disconnect" (func $c-disconnect))
        (export "msg_new" (func $c-msg-new))
        (export "msg_set_ct" (func $c-msg-set-ct))
        (export "msg_add_meta" (func $c-msg-add-meta))
        (export "msg_data" (func $c-msg-data))
        (export "send" (func $c-send))
        (export "request" (func $c-request))
        (export "drop_client" (func $c-drop-client))
        (export "drop_msg" (func $c-drop-msg))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("parse wasi messaging client component WAT")
}

/// Builds a real `wasi:messaging/incoming-handler@0.2.0-draft` component.
/// - When `spin_forever` is true, loops infinitely to test fuel enforcement.
/// - Otherwise reads `msg.data()`, prepends `"echo:"`, constructs a reply message, and calls `request-reply.reply`.
fn build_wasi_messaging_handler_component(spin_forever: bool) -> Vec<u8> {
  let mem = mem_mod_wat(4, 16384, "");
  let body = if spin_forever {
    r#"
      (loop $spin
        (br $spin))
      (i32.store (i32.const 1024) (i32.const 0))
      (i32.const 1024)
    "#
  } else {
    r#"
      ;; Read incoming message data into retptr 1024 (ptr at 1024, len at 1028)
      (call $msg_data (local.get $msg) (i32.const 1024))
      (local.set $in_ptr (i32.load (i32.const 1024)))
      (local.set $in_len (i32.load (i32.const 1028)))
      ;; Copy "echo:" (5 bytes at 64) + incoming bytes into 2048
      (memory.copy (i32.const 2048) (i32.const 64) (i32.const 5))
      (memory.copy (i32.const 2053) (local.get $in_ptr) (local.get $in_len))
      (local.set $reply_msg (call $msg_new (i32.const 2048) (i32.add (i32.const 5) (local.get $in_len))))
      (call $msg_set_ct (local.get $reply_msg) (i32.const 80) (i32.const 10))
      ;; reply(msg, reply_msg, retptr=1280) -> consumes both resources
      (call $reply (local.get $msg) (local.get $reply_msg) (i32.const 1280))
      (i32.const 1280)
    "#
  };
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
        (export "message" (type $msg (sub resource)))
        (export "[constructor]message" (func (param "data" (list u8)) (result (own $msg))))
        (export "[method]message.set-content-type" (func (param "self" (borrow $msg)) (param "content-type" string)))
        (export "[method]message.data" (func (param "self" (borrow $msg)) (result (list u8))))
      ))
      (alias export $m-types "error" (type $err-ty))
      (alias export $m-types "message" (type $msg-ty))
      (import "wasi:messaging/request-reply@0.2.0-draft" (instance $m-rr
        (alias outer 1 $err-ty (type $e-o))
        (export "error" (type $e (eq $e-o)))
        (alias outer 1 $msg-ty (type $m-o))
        (export "message" (type $m (eq $m-o)))
        (export "reply" (func (param "reply-to" (own $m)) (param "message" (own $m)) (result (result (error $e)))))
      ))
      (alias export $m-types "[constructor]message" (func $f-msg-new))
      (alias export $m-types "[method]message.set-content-type" (func $f-msg-set-ct))
      (alias export $m-types "[method]message.data" (func $f-msg-data))
      (alias export $m-rr "reply" (func $f-reply))
      {mem}
      (core func $c-msg-new (canon lower (func $f-msg-new) (memory $memory) (realloc $realloc)))
      (core func $c-msg-set-ct (canon lower (func $f-msg-set-ct) (memory $memory) (realloc $realloc)))
      (core func $c-msg-data (canon lower (func $f-msg-data) (memory $memory) (realloc $realloc)))
      (core func $c-reply (canon lower (func $f-reply) (memory $memory) (realloc $realloc)))
      (core module $handler
        (import "env" "memory" (memory 4))
        (import "env" "msg_new" (func $msg_new (param i32 i32) (result i32)))
        (import "env" "msg_set_ct" (func $msg_set_ct (param i32 i32 i32)))
        (import "env" "msg_data" (func $msg_data (param i32 i32)))
        (import "env" "reply" (func $reply (param i32 i32 i32)))
        (data (i32.const 64) "echo:")
        (data (i32.const 80) "text/plain")
        (func (export "handle") (param $msg i32) (result i32)
          (local $in_ptr i32)
          (local $in_len i32)
          (local $reply_msg i32)
          {body}
        )
      )
      (core instance $h_inst (instantiate $handler (with "env" (instance
        (export "memory" (memory $memory))
        (export "msg_new" (func $c-msg-new))
        (export "msg_set_ct" (func $c-msg-set-ct))
        (export "msg_data" (func $c-msg-data))
        (export "reply" (func $c-reply))
      ))))
      (func $lifted-handle (param "message" (own $msg-ty)) (result (result (error $err-ty)))
        (canon lift (core func $h_inst "handle") (memory $memory) (realloc $realloc))
      )
      (instance $ih-export
        (export "handle" (func $lifted-handle))
      )
      (export "wasi:messaging/incoming-handler@0.2.0-draft" (instance $ih-export))
    )"#
  );
  wat::parse_str(&wat).expect("parse wasi messaging incoming-handler component WAT")
}

#[tokio::test]
async fn wasi_messaging_producer_publishes_to_memory_broker_subscribers() {
  let (broker, mem) = MessagingBroker::in_memory();
  let (sub, mut rx) = mem.subscribe_channel("orders.created", 8);
  assert_eq!(mem.subscriber_count("orders.created"), 1);

  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["orders.created"]);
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

  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["math.double", "slow.topic"]);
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

  let handler_loader = default_loader().with_messaging_broker(broker.clone()).with_allowed_messaging_topics(["rpc.echo"]);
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
  let client_loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["rpc.echo"]);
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
  let loader = default_loader().with_messaging_broker(broker.clone()).with_allowed_messaging_topics(["public.topic"]);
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
  let no_broker_loader = default_loader().with_allowed_messaging_topics(["public.topic"]);
  let (_nctx, _nfiber, no_broker_handle) = load_messaging_handle(&no_broker_loader, "no-broker", build_wasi_messaging_client_component()).await.expect("load no-broker");
  let conn_err = no_broker_handle.call_service_bytes("svc", "publish", &enc_topic_payload("public.topic", b"x")).await.expect_err("missing broker must fail");
  assert!(conn_err.to_string().contains("not attached"), "expected not-attached error, got: {conn_err}");
}

#[tokio::test]
async fn wasi_messaging_incoming_handler_enforces_fuel_and_payload_limits() {
  let (broker, _mem) = MessagingBroker::in_memory();
  let limits = WasmResourceLimits { initial_fuel: Some(50_000), max_payload_bytes: 128, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_messaging_broker(broker).with_allowed_messaging_topics(["jobs"]);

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
  let loader = default_loader().with_messaging_broker(broker).with_allowed_messaging_topics(["ext.events", "ext.rpc"]);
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
  let ceiling = WasmCapabilitySet::deny_all().with_allowed_messaging_topics(["b.topic", "c.topic"]);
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
  let loader = default_loader().with_messaging_broker(broker);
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
  let mem_loader = default_loader().with_messaging_broker(mem_broker);
  let (_mctx, mfiber, mhandle) = load_messaging_handle(&mem_loader, "mem-drop-msg", wasm).await.expect("load mem drop");
  assert_eq!(mhandle.call_service_bytes("svc", "drop_only", b"").await.expect("mem drop_only"), b"ok");
  // Connection "mem-1" was created and dropped; disconnecting it again must report already disconnected.
  assert!(mem.disconnect("mem-1").await.is_err(), "dropped MemoryMessagingBackend connection must already be removed");
  mfiber.dispose().await.expect("dispose mem");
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
