use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::{
    AsyncCascadeMode, AsyncMode, CascadeMode, Component, Context, CoreError, EffectOutput,
    EventKey, EventOptions, Inject, Service, SyncMode, WaterfallMode,
};
#[cfg(feature = "raw-events")]
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

// ---------------------------------------------------------------------------
// Event keys for HookBucket arena, TypeId routing, shared-name, and raw-events
// ---------------------------------------------------------------------------

struct OrderEvent;
impl EventKey for OrderEvent {
    const NAME: &'static str = "o1/order";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
}

struct SharedNamePrimary;
impl EventKey for SharedNamePrimary {
    const NAME: &'static str = "o1/shared-topic";
    type Mode = SyncMode;
    type Payload = String;
    type Output = ();
}

struct SharedNameAlias;
impl EventKey for SharedNameAlias {
    const NAME: &'static str = "o1/shared-topic";
    type Mode = SyncMode;
    type Payload = String;
    type Output = ();
}

struct TypedSerialEvent;
impl EventKey for TypedSerialEvent {
    const NAME: &'static str = "o1/serial";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = ();
}

struct TypedBailAsyncEvent;
impl EventKey for TypedBailAsyncEvent {
    const NAME: &'static str = "o1/bail-async";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = Option<u32>;
}

struct TypedWaterfallEvent;
impl EventKey for TypedWaterfallEvent {
    const NAME: &'static str = "o1/waterfall";
    type Mode = WaterfallMode;
    type Payload = Vec<&'static str>;
    type Output = Vec<&'static str>;
}

struct TypedCascadeEvent;
impl EventKey for TypedCascadeEvent {
    const NAME: &'static str = "o1/cascade";
    type Mode = CascadeMode;
    type Payload = ();
    type Output = Vec<&'static str>;
}

struct TypedCascadeAsyncEvent;
impl EventKey for TypedCascadeAsyncEvent {
    const NAME: &'static str = "o1/cascade-async";
    type Mode = AsyncCascadeMode;
    type Payload = ();
    type Output = Vec<&'static str>;
}

#[cfg(feature = "raw-events")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RawInteropPayload {
    seq: u32,
    tag: String,
}

#[cfg(feature = "raw-events")]
struct RawInteropEvent;
#[cfg(feature = "raw-events")]
impl EventKey for RawInteropEvent {
    const NAME: &'static str = "o1/raw-interop";
    type Mode = SyncMode;
    type Payload = RawInteropPayload;
    type Output = ();
}

#[cfg(feature = "raw-events")]
struct RawInteropAsyncEvent;
#[cfg(feature = "raw-events")]
impl EventKey for RawInteropAsyncEvent {
    const NAME: &'static str = "o1/raw-interop-async";
    type Mode = AsyncMode;
    type Payload = RawInteropPayload;
    type Output = ();
}

// ---------------------------------------------------------------------------
// Service for intercept merge precedence tests
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TraceMeta {
    layers: Vec<String>,
}

struct TraceService;

impl Service for TraceService {
    const NAME: &'static str = "o1-trace-service";
    type Metadata = TraceMeta;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        let mut merged = Vec::new();
        for v in values {
            merged.extend(v.layers.iter().cloned());
        }
        TraceMeta { layers: merged }
    }
}

// ---------------------------------------------------------------------------
// 1. HookBucket O(1) prepend/append/remove order & ABA-safe disposal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hook_bucket_prepend_append_remove_order_and_aba_safe_disposal() {
    let root = Context::new();
    let emitter = root.events();
    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let reg = |tag: &'static str, prepend: bool| {
        let log = Arc::clone(&log);
        emitter
            .on::<OrderEvent, _>(
                move |_| {
                    log.lock().unwrap().push(tag);
                    Ok(())
                },
                EventOptions {
                    prepend,
                    ..Default::default()
                },
            )
            .unwrap()
    };

    let d_a1 = reg("a1", false);
    let d_a2 = reg("a2", false);
    let d_p1 = reg("p1", true);
    let d_a3 = reg("a3", false);
    let d_p2 = reg("p2", true);

    assert!(emitter.has_hooks(OrderEvent::NAME));
    assert!(emitter.has_bucket(OrderEvent::NAME));
    assert_eq!(emitter.listener_count(OrderEvent::NAME), 5);

    emitter.emit::<OrderEvent>(&1).unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["p2", "p1", "a1", "a2", "a3"]);

    // Remove head ("p2"), middle ("a1"), and tail ("a3").
    d_p2.dispose().await.unwrap();
    d_a1.dispose().await.unwrap();
    d_a3.dispose().await.unwrap();
    assert_eq!(emitter.listener_count(OrderEvent::NAME), 2);

    // Double-dispose of already-disposed handles must be a safe no-op even after
    // their arena slots are recycled by new insertions (ABA safety).
    let d_p3 = reg("p3", true);
    let d_a4 = reg("a4", false);
    assert_eq!(emitter.listener_count(OrderEvent::NAME), 4);

    d_p2.dispose().await.unwrap();
    d_a1.dispose().await.unwrap();
    d_a3.dispose().await.unwrap();
    assert_eq!(emitter.listener_count(OrderEvent::NAME), 4);

    log.lock().unwrap().clear();
    emitter.emit::<OrderEvent>(&2).unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["p3", "p1", "a2", "a4"]);

    // Dispose all listeners -> bucket is deleted cleanly.
    d_p3.dispose().await.unwrap();
    d_p1.dispose().await.unwrap();
    d_a2.dispose().await.unwrap();
    d_a4.dispose().await.unwrap();
    assert!(!emitter.has_hooks(OrderEvent::NAME));
    assert!(!emitter.has_bucket(OrderEvent::NAME));
    assert_eq!(emitter.listener_count(OrderEvent::NAME), 0);

    // Recreate bucket on the same event name and verify old disposables cannot
    // affect newly registered entries in the recreated bucket.
    let d_fresh = reg("fresh", false);
    d_p3.dispose().await.unwrap();
    d_a4.dispose().await.unwrap();
    assert_eq!(emitter.listener_count(OrderEvent::NAME), 1);

    log.lock().unwrap().clear();
    emitter.emit::<OrderEvent>(&3).unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["fresh"]);

    d_fresh.dispose().await.unwrap();
    assert!(!emitter.has_bucket(OrderEvent::NAME));
}

// ---------------------------------------------------------------------------
// 2. TypeId and name-based bucket parity + shared event names + all modes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn type_id_and_name_bucket_parity_with_shared_event_names() {
    let root = Context::new();
    let emitter = root.events();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));

    let s1 = Arc::clone(&seen);
    let d1 = emitter
        .on::<SharedNamePrimary, _>(
            move |msg| {
                s1.lock().unwrap().push(format!("primary:{msg}"));
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // Emitting via SharedNameAlias before any SharedNameAlias listener is registered
    // must still route to the shared bucket and bind SharedNameAlias's TypeId.
    emitter
        .emit::<SharedNameAlias>(&"hello".to_owned())
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), vec!["primary:hello"]);

    let s2 = Arc::clone(&seen);
    let d2 = emitter
        .on::<SharedNameAlias, _>(
            move |msg| {
                s2.lock().unwrap().push(format!("alias:{msg}"));
                Ok(())
            },
            EventOptions {
                prepend: true,
                ..Default::default()
            },
        )
        .unwrap();

    assert!(emitter.has_hooks(SharedNamePrimary::NAME));
    assert!(emitter.has_bucket(SharedNamePrimary::NAME));
    assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 2);

    seen.lock().unwrap().clear();
    emitter
        .emit::<SharedNamePrimary>(&"both".to_owned())
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), vec!["alias:both", "primary:both"]);

    // Dispose primary; alias still remains in the shared bucket.
    d1.dispose().await.unwrap();
    assert!(emitter.has_hooks(SharedNamePrimary::NAME));
    assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 1);

    seen.lock().unwrap().clear();
    emitter
        .emit::<SharedNamePrimary>(&"after-d1".to_owned())
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), vec!["alias:after-d1"]);

    // Dispose alias; bucket and all TypeId bindings must be removed.
    d2.dispose().await.unwrap();
    assert!(!emitter.has_hooks(SharedNamePrimary::NAME));
    assert!(!emitter.has_bucket(SharedNamePrimary::NAME));
    assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 0);

    seen.lock().unwrap().clear();
    emitter
        .emit::<SharedNamePrimary>(&"none".to_owned())
        .unwrap();
    emitter.emit::<SharedNameAlias>(&"none".to_owned()).unwrap();
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn type_id_routing_covers_serial_bail_async_waterfall_and_cascade_modes() {
    let root = Context::new();
    let emitter = root.events();

    // Serial async
    let serial_log = Arc::new(Mutex::new(Vec::<u32>::new()));
    let sl1 = Arc::clone(&serial_log);
    let d_s1 = emitter
        .on_async::<TypedSerialEvent, _>(
            move |v| {
                let sl = Arc::clone(&sl1);
                Box::pin(async move {
                    sl.lock().unwrap().push(*v + 1);
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let sl2 = Arc::clone(&serial_log);
    let d_s2 = emitter
        .on::<TypedSerialEvent, _>(
            move |v| {
                sl2.lock().unwrap().push(*v);
                Ok(())
            },
            EventOptions {
                prepend: true,
                ..Default::default()
            },
        )
        .unwrap();
    emitter
        .emit_serial::<TypedSerialEvent>(Arc::new(10))
        .await
        .unwrap();
    assert_eq!(*serial_log.lock().unwrap(), vec![10, 11]);
    d_s1.dispose().await.unwrap();
    d_s2.dispose().await.unwrap();
    assert!(!emitter.has_bucket(TypedSerialEvent::NAME));

    // Bail async
    let d_b1 = emitter
        .on_async::<TypedBailAsyncEvent, _>(
            |v| Box::pin(async move { Ok((*v == 5).then_some(50)) }),
            EventOptions::default(),
        )
        .unwrap();
    assert_eq!(
        emitter
            .bail_async::<TypedBailAsyncEvent, _>(Arc::new(5))
            .await
            .unwrap(),
        Some(50)
    );
    d_b1.dispose().await.unwrap();
    assert!(!emitter.has_bucket(TypedBailAsyncEvent::NAME));

    // Waterfall sync + async
    let d_w1 = emitter
        .on_map::<TypedWaterfallEvent, _>(
            |mut v| {
                v.push("sync");
                Ok(v)
            },
            EventOptions::default(),
        )
        .unwrap();
    let d_w2 = emitter
        .on_map_async::<TypedWaterfallEvent, _>(
            |mut v| {
                Box::pin(async move {
                    v.push("async");
                    Ok(v)
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let out = emitter
        .waterfall_async::<TypedWaterfallEvent>(vec!["start"])
        .await
        .unwrap();
    assert_eq!(out, vec!["start", "sync", "async"]);
    d_w2.dispose().await.unwrap();
    let out_sync = emitter
        .waterfall::<TypedWaterfallEvent>(vec!["start"])
        .unwrap();
    assert_eq!(out_sync, vec!["start", "sync"]);
    d_w1.dispose().await.unwrap();
    assert!(!emitter.has_bucket(TypedWaterfallEvent::NAME));

    // Cascade sync + async
    let d_c1 = emitter
        .on_cascade::<TypedCascadeEvent, _>(
            |_, next| {
                let mut v = vec!["outer-before"];
                v.extend(next()?);
                v.push("outer-after");
                Ok(v)
            },
            EventOptions::default(),
        )
        .unwrap();
    let c_out = emitter
        .cascade::<TypedCascadeEvent, _>(&(), || Ok(vec!["inner"]))
        .unwrap();
    assert_eq!(c_out, vec!["outer-before", "inner", "outer-after"]);
    d_c1.dispose().await.unwrap();
    assert!(!emitter.has_bucket(TypedCascadeEvent::NAME));

    let d_ca1 = emitter
        .on_cascade_async::<TypedCascadeAsyncEvent, _>(
            |_, next| {
                Box::pin(async move {
                    let mut v = vec!["async-before"];
                    v.extend(next().await?);
                    v.push("async-after");
                    Ok(v)
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let ca_out = emitter
        .cascade_async::<TypedCascadeAsyncEvent, _>(Arc::new(()), || {
            Box::pin(async { Ok(vec!["inner"]) })
        })
        .await
        .unwrap();
    assert_eq!(ca_out, vec!["async-before", "inner", "async-after"]);
    d_ca1.dispose().await.unwrap();
    assert!(!emitter.has_bucket(TypedCascadeAsyncEvent::NAME));
}

#[test]
fn concurrent_event_register_dispose_and_emit_keeps_buckets_consistent() {
    let root = Context::new();
    let emitter = root.events();
    let hits = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for worker in 0..8usize {
        let emitter = emitter.clone();
        let hits = Arc::clone(&hits);
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            for iter in 0..60u32 {
                let h = Arc::clone(&hits);
                let d = emitter
                    .on::<OrderEvent, _>(
                        move |_| {
                            h.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        },
                        EventOptions {
                            prepend: (worker + iter as usize).is_multiple_of(2),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                emitter.emit::<OrderEvent>(&iter).unwrap();
                rt.block_on(d.dispose()).unwrap();
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    assert!(hits.load(Ordering::Relaxed) >= 8 * 60);
    assert!(!emitter.has_hooks(OrderEvent::NAME));
    assert!(!emitter.has_bucket(OrderEvent::NAME));
    assert_eq!(emitter.listener_count(OrderEvent::NAME), 0);
}

// ---------------------------------------------------------------------------
// 3. raw-events interop with TypeId routing and bucket lifecycle
// ---------------------------------------------------------------------------

#[cfg(feature = "raw-events")]
#[tokio::test]
async fn raw_events_interop_stays_synchronized_with_type_id_routing() {
    let root = Context::new();
    let emitter = root.events();
    emitter.register_codec::<RawInteropEvent>();
    emitter.register_codec::<RawInteropAsyncEvent>();

    // Register raw listener FIRST (before any typed listener binds RawInteropEvent's TypeId).
    let raw_seen = Arc::new(Mutex::new(Vec::<RawInteropPayload>::new()));
    let rs = Arc::clone(&raw_seen);
    let d_raw = emitter
        .on_raw(
            RawInteropEvent::NAME,
            move |bytes| {
                let decoded: RawInteropPayload = cordis_core::decode_postcard(&bytes).unwrap();
                rs.lock().unwrap().push(decoded);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let payload = RawInteropPayload {
        seq: 1,
        tag: "typed->raw".to_owned(),
    };
    emitter.emit::<RawInteropEvent>(&payload).unwrap();
    assert_eq!(*raw_seen.lock().unwrap(), vec![payload.clone()]);

    // Now add a typed listener to the same bucket and emit raw bytes.
    let typed_seen = Arc::new(Mutex::new(Vec::<RawInteropPayload>::new()));
    let ts = Arc::clone(&typed_seen);
    let d_typed = emitter
        .on::<RawInteropEvent, _>(
            move |p| {
                ts.lock().unwrap().push(p.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    assert_eq!(emitter.listener_count(RawInteropEvent::NAME), 2);
    let payload2 = RawInteropPayload {
        seq: 2,
        tag: "raw->both".to_owned(),
    };
    let encoded: Arc<[u8]> = Arc::from(cordis_core::encode_postcard(&payload2).unwrap());
    emitter.emit_raw(RawInteropEvent::NAME, encoded).unwrap();
    assert_eq!(*raw_seen.lock().unwrap(), vec![payload, payload2.clone()]);
    assert_eq!(*typed_seen.lock().unwrap(), vec![payload2]);

    // Dispose typed listener while raw listener stays active; typed emit must still bridge.
    d_typed.dispose().await.unwrap();
    assert_eq!(emitter.listener_count(RawInteropEvent::NAME), 1);
    let payload3 = RawInteropPayload {
        seq: 3,
        tag: "typed->raw-after-dispose".to_owned(),
    };
    emitter.emit::<RawInteropEvent>(&payload3).unwrap();
    assert_eq!(raw_seen.lock().unwrap().last(), Some(&payload3));

    // Dispose raw listener; bucket must be gone.
    d_raw.dispose().await.unwrap();
    assert!(!emitter.has_hooks(RawInteropEvent::NAME));
    assert!(!emitter.has_bucket(RawInteropEvent::NAME));

    // Async raw-events interop: typed listener registered first, then emit_raw_async.
    let async_seen = Arc::new(Mutex::new(Vec::<RawInteropPayload>::new()));
    let as_cb = Arc::clone(&async_seen);
    let d_async = emitter
        .on_async::<RawInteropAsyncEvent, _>(
            move |p| {
                let s = Arc::clone(&as_cb);
                Box::pin(async move {
                    s.lock().unwrap().push((*p).clone());
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    let payload4 = RawInteropPayload {
        seq: 4,
        tag: "raw-async->typed".to_owned(),
    };
    let encoded4: Arc<[u8]> = Arc::from(cordis_core::encode_postcard(&payload4).unwrap());
    emitter
        .emit_raw_async(RawInteropAsyncEvent::NAME, encoded4)
        .await
        .unwrap();
    assert_eq!(*async_seen.lock().unwrap(), vec![payload4]);
    d_async.dispose().await.unwrap();
    assert!(!emitter.has_bucket(RawInteropAsyncEvent::NAME));
}

// ---------------------------------------------------------------------------
// 4. O(1) PendingUpdateList: rejected updates & concurrent update ordering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pending_updates_rejection_preserves_order_and_falls_back_to_latest_valid() {
    let root = Context::new();
    let applied = Arc::new(Mutex::new(Vec::<u32>::new()));
    let gate_10 = Arc::new(Notify::new());
    let gate_20 = Arc::new(Notify::new());
    let gate_30 = Arc::new(Notify::new());

    let g10 = Arc::clone(&gate_10);
    let g20 = Arc::clone(&gate_20);
    let g30 = Arc::clone(&gate_30);
    let applied_cb = Arc::clone(&applied);

    let comp = Component::with_config::<u32, _>(move |_ctx, cfg| {
        applied_cb.lock().unwrap().push(*cfg);
        Ok(EffectOutput::None)
    })
    .with_name("PendingUpdateOrder")
    .with_validator(Arc::new(move |raw| {
        let val = *raw.downcast_ref::<u32>().unwrap();
        let g10 = Arc::clone(&g10);
        let g20 = Arc::clone(&g20);
        let g30 = Arc::clone(&g30);
        Box::pin(async move {
            match val {
                1 => Ok(raw),
                10 => {
                    g10.notified().await;
                    Ok(raw)
                }
                20 => {
                    g20.notified().await;
                    Err(CoreError::custom("reject-20"))
                }
                30 => {
                    g30.notified().await;
                    Err(CoreError::custom("reject-30"))
                }
                _ => Ok(raw),
            }
        })
    }));

    let fiber = root
        .use_component_with(comp, Arc::new(1u32), Default::default())
        .unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(*applied.lock().unwrap(), vec![1]);

    // Queue three concurrent updates: 10 (will fulfill), 20 (middle reject), 30 (tail reject).
    let f10 = fiber.update(Arc::new(10u32));
    let f20 = fiber.update(Arc::new(20u32));
    let f30 = fiber.update(Arc::new(30u32));

    // Allow tasks to start waiting on their gates.
    tokio::task::yield_now().await;

    // 1. Fulfill 10 first (not yet tail, so must NOT commit yet).
    gate_10.notify_one();
    tokio::task::yield_now().await;

    // 2. Reject middle update 20 (O(1) unlink from middle of PendingUpdateList).
    gate_20.notify_one();
    let r20 = f20.await;
    assert!(r20.unwrap_err().to_string().contains("reject-20"));

    // 3. Reject tail update 30 -> 10 becomes the new tail and is already fulfilled, so 10 commits!
    gate_30.notify_one();
    let r30 = f30.await;
    assert!(r30.unwrap_err().to_string().contains("reject-30"));

    f10.await.unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(*applied.lock().unwrap(), vec![1, 10]);
}

#[tokio::test]
async fn pending_updates_middle_rejection_with_later_valid_supersedes_earlier() {
    let root = Context::new();
    let applied = Arc::new(Mutex::new(Vec::<u32>::new()));
    let gate_10 = Arc::new(Notify::new());
    let gate_20 = Arc::new(Notify::new());
    let gate_30 = Arc::new(Notify::new());

    let g10 = Arc::clone(&gate_10);
    let g20 = Arc::clone(&gate_20);
    let g30 = Arc::clone(&gate_30);
    let applied_cb = Arc::clone(&applied);

    let comp = Component::with_config::<u32, _>(move |_ctx, cfg| {
        applied_cb.lock().unwrap().push(*cfg);
        Ok(EffectOutput::None)
    })
    .with_name("PendingUpdateSupersede")
    .with_validator(Arc::new(move |raw| {
        let val = *raw.downcast_ref::<u32>().unwrap();
        let g10 = Arc::clone(&g10);
        let g20 = Arc::clone(&g20);
        let g30 = Arc::clone(&g30);
        Box::pin(async move {
            match val {
                1 => Ok(raw),
                10 => {
                    g10.notified().await;
                    Ok(raw)
                }
                20 => {
                    g20.notified().await;
                    Err(CoreError::custom("reject-middle"))
                }
                30 => {
                    g30.notified().await;
                    Ok(raw)
                }
                _ => Ok(raw),
            }
        })
    }));

    let fiber = root
        .use_component_with(comp, Arc::new(1u32), Default::default())
        .unwrap();
    fiber.await_active().await.unwrap();

    let f10 = fiber.update(Arc::new(10u32));
    let f20 = fiber.update(Arc::new(20u32));
    let f30 = fiber.update(Arc::new(30u32));
    tokio::task::yield_now().await;

    // Reject middle (20), then fulfill tail (30): 30 wins and supersedes 10.
    gate_20.notify_one();
    assert!(f20.await.unwrap_err().to_string().contains("reject-middle"));

    gate_30.notify_one();
    f30.await.unwrap();
    assert!(matches!(f10.await, Err(CoreError::UpdateSuperseded(_))));

    fiber.await_active().await.unwrap();
    assert_eq!(*applied.lock().unwrap(), vec![1, 30]);
}

// ---------------------------------------------------------------------------
// 5. Shift-free intercept merging precedence
// ---------------------------------------------------------------------------

#[tokio::test]
async fn intercept_merge_preserves_declaring_fiber_and_nested_layer_precedence() {
    let root = Context::new();
    let provider = Component::new(|ctx| {
        ctx.provide(Arc::new(TraceService))?;
        Ok(EffectOutput::None)
    })
    .with_name("TraceProvider");
    root.use_component(provider)
        .unwrap()
        .await_active()
        .await
        .unwrap();

    // Consumer fiber declares TraceService with leading inject metadata.
    let consumer = Component::new(|_| Ok(EffectOutput::None))
        .with_name("TraceConsumer")
        .with_inject(Inject::empty().with::<TraceService>(TraceMeta {
            layers: vec!["inject-meta".to_owned()],
        }));
    let consumer_fiber = root.use_component(consumer).unwrap();
    consumer_fiber.await_active().await.unwrap();
    let consumer_ctx = consumer_fiber.ctx();

    // 1. Only inject metadata, no use_site intercepts.
    let svc = consumer_ctx.service::<TraceService>().unwrap();
    assert_eq!(
        svc.resolve_intercept(),
        TraceMeta {
            layers: vec!["inject-meta".to_owned()],
        }
    );
    assert_eq!(
        Service::resolve_intercept(&*svc, &consumer_ctx),
        TraceMeta {
            layers: vec!["inject-meta".to_owned()],
        }
    );

    // 2. Inject metadata + multiple nested ctx.intercept layers (outer -> mid -> inner).
    let layered = consumer_ctx
        .intercept::<TraceService>(TraceMeta {
            layers: vec!["outer".to_owned()],
        })
        .intercept::<TraceService>(TraceMeta {
            layers: vec!["mid".to_owned()],
        })
        .intercept::<TraceService>(TraceMeta {
            layers: vec!["inner".to_owned()],
        });
    assert_eq!(
        Service::resolve_intercept(&*svc, &layered),
        TraceMeta {
            layers: vec![
                "inject-meta".to_owned(),
                "outer".to_owned(),
                "mid".to_owned(),
                "inner".to_owned(),
            ],
        }
    );

    // 3. Explicit caller context supplies inject metadata while use_site supplies intercepts.
    let use_site_only = root
        .intercept::<TraceService>(TraceMeta {
            layers: vec!["site-outer".to_owned()],
        })
        .intercept::<TraceService>(TraceMeta {
            layers: vec!["site-inner".to_owned()],
        });
    assert_eq!(
        svc.resolve_intercept_with_caller(&use_site_only, Some(&consumer_ctx)),
        TraceMeta {
            layers: vec![
                "inject-meta".to_owned(),
                "site-outer".to_owned(),
                "site-inner".to_owned(),
            ],
        }
    );

    // 4. Only use_site intercepts (root has no inject metadata).
    assert_eq!(
        Service::resolve_intercept(&*svc, &use_site_only),
        TraceMeta {
            layers: vec!["site-outer".to_owned(), "site-inner".to_owned()],
        }
    );

    // 5. Neither inject metadata nor use_site intercepts -> Default.
    assert_eq!(
        Service::resolve_intercept(&*svc, &root),
        TraceMeta::default()
    );
}
