use super::common;
use super::core_and_fs::EchoResponse;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmRpcService,
    WasmTrustPolicy, decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[tokio::test]
async fn delivers_subscribed_wasm_events_round_trip_and_respects_unsubscribe() {
    use cordis_package_wasm::{WasmEvent, WasmEventEnvelope};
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
async fn event_router_uses_single_shared_listener_and_handle_clone_shares_arc_init_output() {
    use cordis_core::EventKey;
    use cordis_package_wasm::{WasmEvent, WasmEventEnvelope};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let ctx = Context::new();
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let hits_a_clone = Arc::clone(&hits_a);
    let hits_a_notify = Arc::new(tokio::sync::Notify::new());
    let hits_a_notify_cb = Arc::clone(&hits_a_notify);
    ctx.provide_named(
        "rec_a",
        Arc::new(WasmRpcService::new_sync("rec_a", move |_, _| {
            hits_a_clone.fetch_add(1, Ordering::SeqCst);
            hits_a_notify_cb.notify_waiters();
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

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = hits_a_notify.notified();
            if hits_a.load(Ordering::SeqCst) >= 1 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("timed out waiting for topic:a delivery");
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
    use cordis_package_wasm::WasmResourceLimits;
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
    use cordis_package_wasm::WasmPluginManifest;
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    ctx.events().register_codec::<NativeToWasmTopic>();
    ctx.events().register_codec::<WasmToNativeTopic>();

    // 1. Native -> WASM: typed `ctx.events().emit::<NativeToWasmTopic>` delivers to WASM subscriber.
    let wasm_received = Arc::new(Mutex::new(Vec::<NativeBridgeMsg>::new()));
    let wasm_received_for_svc = Arc::clone(&wasm_received);
    let wasm_received_notify = Arc::new(tokio::sync::Notify::new());
    let wasm_received_notify_cb = Arc::clone(&wasm_received_notify);
    ctx.provide_named(
        "recorder",
        Arc::new(WasmRpcService::new_sync(
            "recorder",
            move |_method, payload| {
                let decoded: NativeBridgeMsg =
                    decode_postcard(&payload).map_err(|e| e.to_string())?;
                wasm_received_for_svc.lock().unwrap().push(decoded);
                wasm_received_notify_cb.notify_waiters();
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

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = wasm_received_notify.notified();
            if !wasm_received.lock().unwrap().is_empty() {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("timed out waiting for native-to-wasm typed event");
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
    let emit_wasm = common::build_event_emit_plugin_wasm_with_payload(
        "bridge:to-native",
        &encode_postcard(&inbound).unwrap(),
    );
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

/// Builds a Component Model `.wasm` plugin whose:
/// - `init`: calls `pool_probe::init`, stores the returned 8-byte little-endian instance ID at
///   linear memory offset 1024, and returns `Ok(id_bytes)`.
/// - `on-event(event_name, payload)`: if `event_name` starts with `b'w'` ("work"), calls
///   `pool_probe::work` passing the 8-byte instance ID, then returns `Ok(id_bytes)`; otherwise
///   returns `Ok(id_bytes)` directly from linear memory without calling any host RPC.
/// - `dispose`: calls `pool_probe::dispose` passing the 8-byte instance ID from offset 1024 and
///   propagates any host error string as `Err(msg)`.
fn build_pool_probe_plugin_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    (export "has-service" (func (param "service-name" string) (result bool)))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "pool_probe")
    (data (i32.const 128) "init")
    (data (i32.const 144) "work")
    (data (i32.const 160) "dispose")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (local $res_ptr i32)
      (call $svc_call
        (i32.const 64) (i32.const 10)
        (i32.const 128) (i32.const 4)
        (local.get $cfg_ptr) (local.get $cfg_len)
        (i32.const 256)
      )
      ;; Copy 8-byte instance ID from Ok payload into offset 1024.
      (if (i32.eqz (i32.load (i32.const 256)))
        (then
          (local.set $res_ptr (i32.load (i32.const 260)))
          (i64.store (i32.const 1024) (i64.load (local.get $res_ptr)))
        )
      )
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      ;; If event name starts with 'w' (0x77), invoke pool_probe::work with our 8-byte ID.
      (if (i32.and (i32.gt_u (local.get $ev_len) (i32.const 0))
                   (i32.eq (i32.load8_u (local.get $ev_ptr)) (i32.const 0x77)))
        (then
          (call $svc_call
            (i32.const 64) (i32.const 10)
            (i32.const 144) (i32.const 4)
            (i32.const 1024) (i32.const 8)
            (i32.const 256)
          )
        )
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1024))
      (i32.store (i32.const 264) (i32.const 8))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (call $svc_call
        (i32.const 64) (i32.const 10)
        (i32.const 160) (i32.const 7)
        (i32.const 1024) (i32.const 8)
        (i32.const 256)
      )
      ;; If svc_call returned Ok(list<u8>), discriminant at 256 is 0 -> Ok(()).
      ;; If svc_call returned Err(string), discriminant at 256 is 1 and (260, 264) is (ptr, len) -> Err(string).
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;
    crate::common::parse_v2_component_wat(wat)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifo_instance_pool_reuses_warm_instance_and_disposes_concurrently_via_join_all() {
    use cordis_package_wasm::WasmResourceLimits;
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use tokio::sync::Barrier;

    let ctx = Context::new();
    let pool_size = 4usize;
    let next_id = Arc::new(AtomicU64::new(1));
    let work_barrier = Arc::new(Barrier::new(pool_size));
    let dispose_barrier = Arc::new(Barrier::new(pool_size));
    let disposed_ids = Arc::new(Mutex::new(Vec::<u64>::new()));

    let next_id_svc = Arc::clone(&next_id);
    let work_barrier_svc = Arc::clone(&work_barrier);
    let dispose_barrier_svc = Arc::clone(&dispose_barrier);
    let disposed_ids_svc = Arc::clone(&disposed_ids);

    ctx.provide_named(
        "pool_probe",
        Arc::new(WasmRpcService::new("pool_probe", move |method, payload| {
            let next_id = Arc::clone(&next_id_svc);
            let work_barrier = Arc::clone(&work_barrier_svc);
            let dispose_barrier = Arc::clone(&dispose_barrier_svc);
            let disposed_ids = Arc::clone(&disposed_ids_svc);
            let method = method.to_owned();
            Box::pin(async move {
                match method.as_str() {
                    "init" => {
                        let id = next_id.fetch_add(1, Ordering::SeqCst);
                        Ok(id.to_le_bytes().to_vec())
                    }
                    "work" => {
                        work_barrier.wait().await;
                        Ok(payload)
                    }
                    "dispose" => {
                        let id = u64::from_le_bytes(payload.as_slice().try_into().unwrap());
                        // All 4 pooled instances MUST reach this barrier concurrently; serial
                        // disposal would deadlock here.
                        dispose_barrier.wait().await;
                        tokio::task::yield_now().await;
                        disposed_ids.lock().unwrap().push(id);
                        Ok(Vec::new())
                    }
                    other => Err(format!("unexpected method {other}")),
                }
            })
        })),
    )
    .unwrap();

    let limits = WasmResourceLimits {
        max_concurrent_instances: pool_size,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = build_pool_probe_plugin_wasm();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("lifo-pool-probe", &wasm).unwrap(),
        Inject::from(["pool_probe"]),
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

    // 1. Warm all 4 pooled instances concurrently via the 4-way barrier.
    let mut warmup_tasks = Vec::with_capacity(pool_size);
    for _ in 0..pool_size {
        let h = handle.clone();
        warmup_tasks.push(tokio::spawn(async move {
            let bytes = h.call_event("work", Vec::new()).await.unwrap();
            u64::from_le_bytes(bytes.as_slice().try_into().unwrap())
        }));
    }
    let mut warmed_ids = HashSet::new();
    for task in warmup_tasks {
        let id = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("warmup must not deadlock")
            .unwrap();
        warmed_ids.insert(id);
    }
    assert_eq!(warmed_ids.len(), pool_size);

    // 2. Under LIFO stack reuse, sequential calls MUST repeatedly reuse the single hottest
    //    instance at the top of the stack instead of rotating across all 4 pooled instances.
    let mut sequential_ids = Vec::with_capacity(12);
    for _ in 0..12 {
        let bytes = handle.call_event("id", Vec::new()).await.unwrap();
        let id = u64::from_le_bytes(bytes.as_slice().try_into().unwrap());
        sequential_ids.push(id);
    }
    let hot_id = sequential_ids[0];
    assert!(
        sequential_ids.iter().all(|&id| id == hot_id),
        "expected LIFO stack to reuse single warm instance {hot_id}, got rotation: {sequential_ids:?}"
    );

    // 3. Concurrent join_all disposal must complete all 4 x 80ms disposals in ~1x duration
    //    (and pass the 4-way barrier without deadlocking) while dropping all stores.
    let dispose_start = Instant::now();
    tokio::time::timeout(Duration::from_secs(5), fiber.dispose())
        .await
        .expect("concurrent join_all disposal must not deadlock")
        .unwrap();
    let dispose_elapsed = dispose_start.elapsed();
    assert!(
        dispose_elapsed < Duration::from_millis(280),
        "expected concurrent disposal (~80ms), took {dispose_elapsed:?} (serial would be >= 320ms)"
    );

    let disposed_set: HashSet<u64> = disposed_ids.lock().unwrap().iter().copied().collect();
    assert_eq!(disposed_set, warmed_ids);
    assert!(observer.drop_tracker().all_dropped());
    assert_eq!(observer.drop_tracker().dropped_count(), pool_size);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_join_all_disposal_runs_all_instances_and_drops_all_stores_on_error() {
    use cordis_package_wasm::WasmResourceLimits;
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::sync::Barrier;

    let ctx = Context::new();
    let pool_size = 4usize;
    let next_id = Arc::new(AtomicU64::new(1));
    let work_barrier = Arc::new(Barrier::new(pool_size));
    let dispose_barrier = Arc::new(Barrier::new(pool_size));
    let disposed_ids = Arc::new(Mutex::new(Vec::<u64>::new()));

    let next_id_svc = Arc::clone(&next_id);
    let work_barrier_svc = Arc::clone(&work_barrier);
    let dispose_barrier_svc = Arc::clone(&dispose_barrier);
    let disposed_ids_svc = Arc::clone(&disposed_ids);

    ctx.provide_named(
        "pool_probe",
        Arc::new(WasmRpcService::new("pool_probe", move |method, payload| {
            let next_id = Arc::clone(&next_id_svc);
            let work_barrier = Arc::clone(&work_barrier_svc);
            let dispose_barrier = Arc::clone(&dispose_barrier_svc);
            let disposed_ids = Arc::clone(&disposed_ids_svc);
            let method = method.to_owned();
            Box::pin(async move {
                match method.as_str() {
                    "init" => {
                        let id = next_id.fetch_add(1, Ordering::SeqCst);
                        Ok(id.to_le_bytes().to_vec())
                    }
                    "work" => {
                        work_barrier.wait().await;
                        Ok(payload)
                    }
                    "dispose" => {
                        let id = u64::from_le_bytes(payload.as_slice().try_into().unwrap());
                        dispose_barrier.wait().await;
                        disposed_ids.lock().unwrap().push(id);
                        if id == 2 {
                            Err("boom-dispose-instance-2".to_owned())
                        } else {
                            Ok(Vec::new())
                        }
                    }
                    other => Err(format!("unexpected method {other}")),
                }
            })
        })),
    )
    .unwrap();

    let limits = WasmResourceLimits {
        max_concurrent_instances: pool_size,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = build_pool_probe_plugin_wasm();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader
            .compile_bytes("lifo-pool-dispose-err", &wasm)
            .unwrap(),
        Inject::from(["pool_probe"]),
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
    let mut warmup_tasks = Vec::with_capacity(pool_size);
    for _ in 0..pool_size {
        let h = handle.clone();
        warmup_tasks.push(tokio::spawn(async move {
            let bytes = h.call_event("work", Vec::new()).await.unwrap();
            u64::from_le_bytes(bytes.as_slice().try_into().unwrap())
        }));
    }
    let mut warmed_ids = HashSet::new();
    for task in warmup_tasks {
        let id = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("warmup must not deadlock")
            .unwrap();
        warmed_ids.insert(id);
    }
    assert_eq!(warmed_ids.len(), pool_size);

    let ledger_before = loader.ledger_len();
    let dispose_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let dispose_errors_cb = Arc::clone(&dispose_errors);
    let _err_listener = ctx
        .components()
        .events()
        .on::<cordis_core::ErrorEvent, _>(
            move |report| {
                dispose_errors_cb
                    .lock()
                    .unwrap()
                    .push(report.error.to_string());
                Ok(())
            },
            cordis_core::EventOptions::default(),
        )
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), fiber.dispose())
        .await
        .expect("concurrent disposal with error must not deadlock")
        .unwrap();
    let recorded_errors = dispose_errors.lock().unwrap();
    assert!(
        recorded_errors
            .iter()
            .any(|msg| msg.contains("boom-dispose-instance-2")),
        "expected ErrorEvent to receive failing dispose error, got: {recorded_errors:?}"
    );

    // All 4 instances still ran call_dispose and all 4 Wasmtime stores dropped deterministically.
    let disposed_set: HashSet<u64> = disposed_ids.lock().unwrap().iter().copied().collect();
    assert_eq!(disposed_set, warmed_ids);
    assert!(observer.drop_tracker().all_dropped());
    assert_eq!(observer.drop_tracker().dropped_count(), pool_size);

    // Integrity ledger still recorded wasm.unload and remains verifiable.
    assert_eq!(loader.ledger_len(), ledger_before + 1);
    assert!(loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn pooled_event_delivery_reports_task_join_panics_via_observer_and_error_event() {
    use cordis_core::{ErrorEvent, EventOptions};
    use cordis_package_wasm::{WasmEvent, WasmPluginManifest};
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    ctx.provide_named(
        "panicking_rpc",
        Arc::new(WasmRpcService::new_sync(
            "panicking_rpc",
            move |_method, _payload| -> Result<Vec<u8>, String> {
                panic!("simulated pooled delivery host panic");
            },
        )),
    )
    .unwrap();

    let reported_context_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let reported_context_errors_cb = Arc::clone(&reported_context_errors);
    let _err_disp = ctx
        .components()
        .events()
        .on::<ErrorEvent, _>(
            move |report| {
                reported_context_errors_cb
                    .lock()
                    .unwrap()
                    .push(report.error.to_string());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let limits = WasmResourceLimits {
        max_concurrent_instances: 2,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let manifest = WasmPluginManifest::new("pooled-panic-plugin")
        .with_inject(["panicking_rpc"])
        .with_allowed_events(["pool:panic"]);
    let wasm = common::build_event_pubsub_plugin_wasm("pool:panic", "panicking_rpc");
    let compiled = loader
        .compile_bytes_with_manifest(&manifest, &wasm)
        .unwrap();

    let observer_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let observer_errors_cb = Arc::clone(&observer_errors);
    let observer_notify = Arc::new(tokio::sync::Notify::new());
    let observer_notify_cb = Arc::clone(&observer_notify);
    let observer = WasmPluginObserver::new().with_on_error(move |err| {
        observer_errors_cb.lock().unwrap().push(err.to_string());
        observer_notify_cb.notify_waiters();
    });

    let comp = loader
        .into_component_with_manifest(compiled, &manifest, Some(observer.clone()))
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    ctx.events()
        .emit::<WasmEvent>(&cordis_package_wasm::WasmEventEnvelope {
            event_name: "pool:panic".to_owned(),
            payload: b"trigger".to_vec(),
            hops: 0,
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let notified = observer_notify.notified();
            if observer.error_count() > 0 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("timed out waiting for pooled panic error notification");

    assert!(
        observer.error_count() >= 1,
        "pooled delivery JoinError panic must increment observer.error_count()"
    );
    {
        let obs_msgs = observer_errors.lock().unwrap();
        assert!(
            obs_msgs
                .iter()
                .any(|m| m.contains("task join error") && m.contains("pooled-panic-plugin")),
            "expected TaskJoin error in observer on_error, got: {obs_msgs:?}"
        );
    }
    {
        let ctx_msgs = reported_context_errors.lock().unwrap();
        assert!(
            ctx_msgs
                .iter()
                .any(|m| m.contains("task join error") && m.contains("pooled-panic-plugin")),
            "expected TaskJoin error in ErrorEvent, got: {ctx_msgs:?}"
        );
    }

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}
