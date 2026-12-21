use super::common;
use super::core_and_fs::EchoResponse;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_wasm_host::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmRpcService, WasmTrustPolicy,
    decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[tokio::test]
async fn delivers_subscribed_wasm_events_round_trip_and_respects_unsubscribe() {
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope};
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
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let ctx = Context::new();
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let hits_a_clone = Arc::clone(&hits_a);
    ctx.provide_named(
        "rec_a",
        Arc::new(WasmRpcService::new_sync("rec_a", move |_, _| {
            hits_a_clone.fetch_add(1, Ordering::SeqCst);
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while hits_a.load(Ordering::SeqCst) < 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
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
    use cordis_wasm_host::WasmResourceLimits;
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
    use cordis_wasm_host::WasmPluginManifest;
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    ctx.events().register_codec::<NativeToWasmTopic>();
    ctx.events().register_codec::<WasmToNativeTopic>();

    // 1. Native -> WASM: typed `ctx.events().emit::<NativeToWasmTopic>` delivers to WASM subscriber.
    let wasm_received = Arc::new(Mutex::new(Vec::<NativeBridgeMsg>::new()));
    let wasm_received_for_svc = Arc::clone(&wasm_received);
    ctx.provide_named(
        "recorder",
        Arc::new(WasmRpcService::new_sync(
            "recorder",
            move |_method, payload| {
                let decoded: NativeBridgeMsg =
                    decode_postcard(&payload).map_err(|e| e.to_string())?;
                wasm_received_for_svc.lock().unwrap().push(decoded);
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while wasm_received.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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
    let emit_wasm = common::build_event_emit_plugin_wasm("bridge:to-native");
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
