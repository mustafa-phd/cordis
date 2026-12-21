use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::{
    AsyncMode, Blake3Hasher, Component, Context, CoreError, EffectOutput, EventKey, EventOptions,
    FiberOptions, Service, SyncMode, Timestamp,
};
use serde::{Deserialize, Serialize};

#[derive(Debug)]
struct TargetService {
    label: String,
}

impl Service for TargetService {
    const NAME: &'static str = "target-service";
    type Metadata = ();
}

#[derive(Debug)]
struct SiblingService(u32);

impl Service for SiblingService {
    const NAME: &'static str = "sibling-service";
    type Metadata = ();
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RichBailEvent;

impl EventKey for RichBailEvent {
    const NAME: &'static str = "hotpath/rich-bail";
    type Payload = u32;
    type Output = Option<String>;
    type Mode = SyncMode;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MixedAsyncEvent;

impl EventKey for MixedAsyncEvent {
    const NAME: &'static str = "hotpath/mixed-async";
    type Payload = u32;
    type Output = ();
    type Mode = AsyncMode;
}

#[tokio::test]
async fn per_service_epochs_and_value_epoch_refresh_on_set_service() {
    let root = Context::new();
    let provider = Component::new(|ctx| {
        ctx.provide(Arc::new(TargetService {
            label: "v1".to_owned(),
        }))?;
        Ok(EffectOutput::None)
    })
    .with_name("TargetProvider");
    let provider_fiber = root.use_component(provider).unwrap();
    provider_fiber.await_active().await.unwrap();

    // Build a deep chain of child contexts.
    let mut leaf = root.clone();
    for depth in 0..32 {
        let mut comp =
            Component::new(|_| Ok(EffectOutput::None)).with_name(format!("Depth{depth}"));
        if depth == 31 {
            comp = comp.with_inject([TargetService::NAME]);
        }
        let fiber = leaf.use_component(comp).unwrap();
        fiber.await_active().await.unwrap();
        leaf = fiber.ctx();
    }

    // Warm the leaf fiber's typed cache for TargetService.
    let first = leaf.service::<TargetService>().unwrap();
    assert_eq!(first.label, "v1");

    // Register unrelated sibling services at root; TargetService lookup must remain valid.
    for i in 0..16u32 {
        let name = format!("unrelated-{i}");
        let comp = Component::new(move |ctx| {
            ctx.provide_named(name.clone(), Arc::new(i))?;
            Ok(EffectOutput::None)
        });
        let f = root.use_component(comp).unwrap();
        f.await_active().await.unwrap();
    }
    let after_siblings = leaf.service::<TargetService>().unwrap();
    assert_eq!(after_siblings.label, "v1");
    assert!(std::ptr::eq(&*first, &*after_siblings));

    // Mutate TargetService via set_service on the provider context; leaf cache must refresh immediately.
    provider_fiber
        .ctx()
        .set_service(Arc::new(TargetService {
            label: "v2".to_owned(),
        }))
        .unwrap();
    let updated = leaf.service::<TargetService>().unwrap();
    assert_eq!(updated.label, "v2");
    assert!(!std::ptr::eq(&*first, &*updated));
}

#[tokio::test]
async fn direct_service_lookup_respects_isolation_boundaries() {
    let root = Context::new();
    let p = Component::new(|ctx| {
        ctx.provide(Arc::new(SiblingService(42)))?;
        Ok(EffectOutput::None)
    });
    root.use_component(p).unwrap().await_active().await.unwrap();

    let isolated = root.isolate::<SiblingService>(None);
    assert_eq!(root.service::<SiblingService>().unwrap().0, 42);
    assert!(isolated.service::<SiblingService>().is_err());
    assert!(isolated.services().get::<SiblingService>().is_none());
}

#[tokio::test]
async fn typed_bail_returns_non_zst_output_with_order_and_once() {
    let root = Context::new();
    let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));

    let o1 = Arc::clone(&order);
    root.on::<RichBailEvent, _>(
        move |v| {
            o1.lock().unwrap().push("append-none");
            Ok((*v == 99).then(|| "matched-99".to_owned()))
        },
        EventOptions::default(),
    )
    .unwrap();

    let o2 = Arc::clone(&order);
    root.on::<RichBailEvent, _>(
        move |v| {
            o2.lock().unwrap().push("prepend-hit");
            Ok((*v == 7).then(|| format!("hit-{v}")))
        },
        EventOptions {
            prepend: true,
            ..Default::default()
        },
    )
    .unwrap();

    let o3 = Arc::clone(&order);
    root.events()
        .once::<RichBailEvent, _>(
            move |v| {
                o3.lock().unwrap().push("once-fallback");
                Ok(Some(format!("once-{v}")))
            },
            EventOptions::default(),
        )
        .unwrap();

    // Prepend hits on 7 and short-circuits before append-none / once-fallback.
    let res = root.events().bail::<RichBailEvent, _>(&7).unwrap();
    assert_eq!(res.as_deref(), Some("hit-7"));
    assert_eq!(*order.lock().unwrap(), vec!["prepend-hit"]);

    // On 1, prepend returns None, append returns None, once returns Some("once-1").
    order.lock().unwrap().clear();
    let res2 = root.events().bail::<RichBailEvent, _>(&1).unwrap();
    assert_eq!(res2.as_deref(), Some("once-1"));
    assert_eq!(
        *order.lock().unwrap(),
        vec!["prepend-hit", "append-none", "once-fallback"]
    );

    // Second call with 1 skips the already-consumed once listener and returns None.
    order.lock().unwrap().clear();
    let res3 = root.events().bail::<RichBailEvent, _>(&1).unwrap();
    assert_eq!(res3, None);
    assert_eq!(*order.lock().unwrap(), vec!["prepend-hit", "append-none"]);
}

#[tokio::test]
async fn sync_only_and_mixed_emit_async_preserve_order_and_isolate_panics() {
    // 1. Sync-only emit_async (runs completely inline without join_all).
    let root_sync = Context::new();
    let sync_log = Arc::new(std::sync::Mutex::new(Vec::<u32>::new()));

    let l1 = Arc::clone(&sync_log);
    root_sync
        .on::<MixedAsyncEvent, _>(
            move |v| {
                l1.lock().unwrap().push(*v + 1);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    root_sync
        .on::<MixedAsyncEvent, _>(|_| panic!("sync boom"), EventOptions::default())
        .unwrap();
    let l2 = Arc::clone(&sync_log);
    root_sync
        .on::<MixedAsyncEvent, _>(
            move |v| {
                l2.lock().unwrap().push(*v + 2);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let agg = root_sync
        .events()
        .emit_async::<MixedAsyncEvent>(Arc::new(10))
        .await
        .unwrap_err();
    assert_eq!(*sync_log.lock().unwrap(), vec![11, 12]);
    assert_eq!(agg.errors.len(), 1);
    assert!(agg.errors[0].contains("sync boom"));

    // 2. Mixed sync + async listeners preserve registration order.
    let root_mixed = Context::new();
    let mixed_log = Arc::new(std::sync::Mutex::new(Vec::<u32>::new()));

    let m1 = Arc::clone(&mixed_log);
    root_mixed
        .on::<MixedAsyncEvent, _>(
            move |_| {
                m1.lock().unwrap().push(1);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let m2 = Arc::clone(&mixed_log);
    root_mixed
        .events()
        .on_async::<MixedAsyncEvent, _>(
            move |_| {
                let m = Arc::clone(&m2);
                Box::pin(async move {
                    m.lock().unwrap().push(2);
                    tokio::task::yield_now().await;
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let m3 = Arc::clone(&mixed_log);
    root_mixed
        .on::<MixedAsyncEvent, _>(
            move |_| {
                m3.lock().unwrap().push(3);
                Err(CoreError::custom("sync-err"))
            },
            EventOptions::default(),
        )
        .unwrap();

    let m4 = Arc::clone(&mixed_log);
    root_mixed
        .events()
        .on_async::<MixedAsyncEvent, _>(
            move |_| {
                let m = Arc::clone(&m4);
                Box::pin(async move {
                    m.lock().unwrap().push(4);
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let agg = root_mixed
        .events()
        .emit_async::<MixedAsyncEvent>(Arc::new(0))
        .await
        .unwrap_err();
    assert_eq!(*mixed_log.lock().unwrap(), vec![1, 2, 3, 4]);
    assert_eq!(agg.errors.len(), 1);
    assert!(agg.errors[0].contains("sync-err"));
}

#[tokio::test]
async fn anchored_timestamp_now_is_monotonic_and_tracks_wall_clock() {
    let t1 = Timestamp::now();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let t2 = Timestamp::now();

    assert!(t2.uptime_nanos >= t1.uptime_nanos);
    assert!(t2.uptime_nanos - t1.uptime_nanos >= 1_000_000);

    let sys_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(t2.unix_secs.abs_diff(sys_secs) <= 2);
}

#[tokio::test]
async fn lazy_timeout_does_not_arm_sleep_for_sync_components_and_consolidates_unload() {
    let sleep_calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&sleep_calls);

    let root = Context::new();
    root.set_sleep(Some(Arc::new(move |d| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        Box::pin(tokio::time::sleep(d))
    })));
    root.set_apply_timeout(Some(Duration::from_millis(250)));
    root.set_dispose_timeout(Some(Duration::from_millis(250)));

    // Sync component with no config_validator / options.config completes inline -> 0 sleep calls.
    for i in 0..10 {
        let comp =
            Component::new(|_| Ok(EffectOutput::sync(|| Ok(())))).with_name(format!("SyncFast{i}"));
        let fiber = root.use_component(comp).unwrap();
        fiber.await_active().await.unwrap();
        fiber.dispose().await.unwrap();
    }
    assert_eq!(
        sleep_calls.load(Ordering::SeqCst),
        0,
        "immediately ready sync apply + dispose should not arm any sleep timer"
    );

    // Async disposer that yields once should arm at most 1 consolidated unload timer.
    let async_comp = Component::new(|_| {
        Ok(EffectOutput::async_disposer(|| {
            Box::pin(async {
                tokio::task::yield_now().await;
                Ok(())
            })
        }))
    })
    .with_name("AsyncYieldDisposer");
    let fiber = root.use_component(async_comp).unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(sleep_calls.load(Ordering::SeqCst), 0);

    fiber.dispose().await.unwrap();
    assert!(
        sleep_calls.load(Ordering::SeqCst) <= 1,
        "consolidated run_unload must arm at most one sleep timer across wait + dispose"
    );
}

#[tokio::test]
async fn shared_root_deadline_coordinator_preempts_later_deadline() {
    let root = Context::new();
    let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

    let slow_comp = Component::new_async(|_| {
        Box::pin(async {
            futures_util::future::pending::<()>().await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("SlowHung");

    let fast_comp = Component::new_async(|_| {
        Box::pin(async {
            futures_util::future::pending::<()>().await;
            Ok(EffectOutput::None)
        })
    })
    .with_name("FastHung");

    let slow_fiber = root
        .use_component_with(
            slow_comp,
            Arc::new(()),
            FiberOptions {
                apply_timeout: Some(Duration::from_millis(500)),
                dispose_timeout: Some(Duration::from_millis(50)),
                ..Default::default()
            },
        )
        .unwrap();

    // Give slow_fiber a tick to arm its 500ms deadline on the shared coordinator first.
    tokio::task::yield_now().await;

    let started = std::time::Instant::now();
    let fast_fiber = root
        .use_component_with(
            fast_comp,
            Arc::new(()),
            FiberOptions {
                apply_timeout: Some(Duration::from_millis(30)),
                dispose_timeout: Some(Duration::from_millis(50)),
                ..Default::default()
            },
        )
        .unwrap();

    let fast_err = fast_fiber.await_active().await.unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        fast_err.to_string().contains("timed out"),
        "expected timeout error, got {fast_err:?}"
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "earlier 30ms deadline must preempt 500ms deadline (elapsed {elapsed:?})"
    );

    slow_fiber.dispose().await.unwrap();
}

#[test]
fn blake3_hasher_finalize_xof_into_matches_standard_prefix_and_is_deterministic() {
    let mut h1 = Blake3Hasher::new();
    h1.update(b"cordis-journal-xof-test");
    let digest = h1.finalize();

    let mut xof_a = [0u8; 2048];
    let mut xof_b = [0u8; 2048];
    h1.finalize_xof_into(&mut xof_a);
    h1.finalize_xof_into(&mut xof_b);

    assert_eq!(xof_a, xof_b);
    assert_eq!(&xof_a[..32], digest.as_bytes());

    let mut h2 = Blake3Hasher::new();
    h2.update(b"cordis-journal-xof-test-2");
    let mut xof_c = [0u8; 2048];
    h2.finalize_xof_into(&mut xof_c);
    assert_ne!(xof_a, xof_c);
}

#[test]
#[ignore = "release scaling benchmark: run with cargo test --release -- --ignored --nocapture"]
fn bench_context_batch_isolate_and_intercept_scaling() {
    use cordis_core::RealmId;
    use std::any::Any;
    use std::hint::black_box;
    use std::time::Instant;

    let root = Context::new();
    for &k in &[10usize, 50, 100, 200] {
        let iso_entries: Vec<(String, Option<RealmId>)> = (0..k)
            .map(|i| (format!("svc_{i}"), Some(RealmId::new())))
            .collect();
        let iters = if k <= 50 { 500 } else { 200 };

        let t0 = Instant::now();
        for _ in 0..iters {
            let mut ctx = root.clone();
            for (name, realm) in &iso_entries {
                ctx = ctx.isolate_named(name.clone(), *realm);
            }
            black_box(ctx);
        }
        let seq_iso = t0.elapsed();

        let t1 = Instant::now();
        for _ in 0..iters {
            let ctx = root.isolate_named_batch(
                iso_entries
                    .iter()
                    .map(|(name, realm)| (name.clone(), *realm)),
            );
            black_box(ctx);
        }
        let batch_iso = t1.elapsed();

        let int_entries: Vec<(String, Arc<dyn Any + Send + Sync>)> = (0..k)
            .flat_map(|i| {
                let name = format!("svc_{i}");
                [
                    (
                        name.clone(),
                        Arc::new(i as u64) as Arc<dyn Any + Send + Sync>,
                    ),
                    (name, Arc::new(Some(i as u64)) as Arc<dyn Any + Send + Sync>),
                ]
            })
            .collect();

        let t2 = Instant::now();
        for _ in 0..iters {
            let mut ctx = root.clone();
            for i in 0..k {
                let name = format!("svc_{i}");
                ctx = ctx.intercept_named(name.clone(), i as u64);
                ctx = ctx.intercept_named(name, Some(i as u64));
            }
            black_box(ctx);
        }
        let seq_int = t2.elapsed();

        let t3 = Instant::now();
        for _ in 0..iters {
            let ctx = root.intercept_named_batch(
                int_entries
                    .iter()
                    .map(|(name, meta)| (name.clone(), Arc::clone(meta))),
            );
            black_box(ctx);
        }
        let batch_int = t3.elapsed();

        let iso_speedup = seq_iso.as_secs_f64() / batch_iso.as_secs_f64().max(1e-9);
        let int_speedup = seq_int.as_secs_f64() / batch_int.as_secs_f64().max(1e-9);
        eprintln!(
            "K={k:3}: isolate seq={seq_iso:?} batch={batch_iso:?} ({iso_speedup:.1}x) | intercept seq={seq_int:?} batch={batch_int:?} ({int_speedup:.1}x)"
        );
        if k >= 50 {
            assert!(
                batch_iso < seq_iso,
                "expected batch isolate to outperform sequential at K={k}"
            );
            assert!(
                batch_int < seq_int,
                "expected batch intercept to outperform sequential at K={k}"
            );
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncPingEvent;

impl EventKey for SyncPingEvent {
    const NAME: &'static str = "hotpath/sync-ping";
    type Payload = u32;
    type Output = ();
    type Mode = SyncMode;
}

#[test]
fn empty_emitter_short_circuit_and_total_hooks_accuracy_across_dispose_and_once() {
    let ctx = Context::new();
    // Fresh context has 0 hooks; emit must succeed immediately via empty short-circuit.
    ctx.emit::<SyncPingEvent>(&1).unwrap();

    let count = Arc::new(AtomicUsize::new(0));
    let c1 = Arc::clone(&count);
    let d1 = ctx
        .on::<SyncPingEvent, _>(
            move |v| {
                c1.fetch_add(*v as usize, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    ctx.emit::<SyncPingEvent>(&2).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2);

    // Double-disposing the same handle must not underflow total_hooks.
    d1.dispose_sync().unwrap();
    d1.dispose_sync().unwrap();

    ctx.emit::<SyncPingEvent>(&4).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2);

    // Register a once listener, consume it, and verify subsequent emit + re-registration work.
    let c2 = Arc::clone(&count);
    ctx.events()
        .once::<SyncPingEvent, _>(
            move |v| {
                c2.fetch_add(*v as usize, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    ctx.emit::<SyncPingEvent>(&10).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 12);
    ctx.emit::<SyncPingEvent>(&10).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 12);

    // Register again after draining to 0 hooks.
    let c3 = Arc::clone(&count);
    let d2 = ctx
        .on::<SyncPingEvent, _>(
            move |v| {
                c3.fetch_add(*v as usize, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    ctx.emit::<SyncPingEvent>(&3).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 15);
    d2.dispose_sync().unwrap();
}

#[test]
fn hook_bucket_single_slot_fast_path_and_invalidation_on_register_and_dispose() {
    let ctx = Context::new();
    let sum = Arc::new(AtomicUsize::new(0));

    let s1 = Arc::clone(&sum);
    let d1 = ctx
        .on::<SyncPingEvent, _>(
            move |v| {
                s1.fetch_add(*v as usize, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // Populate single-slot typed cache and hit it repeatedly.
    ctx.emit::<SyncPingEvent>(&1).unwrap();
    ctx.emit::<SyncPingEvent>(&2).unwrap();
    assert_eq!(sum.load(Ordering::SeqCst), 3);

    // Register a second listener on the same event; cache must invalidate and include both.
    let s2 = Arc::clone(&sum);
    let d2 = ctx
        .on::<SyncPingEvent, _>(
            move |v| {
                s2.fetch_add((*v as usize) * 10, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    ctx.emit::<SyncPingEvent>(&1).unwrap();
    assert_eq!(sum.load(Ordering::SeqCst), 14);

    // Dispose the first listener; cache must invalidate and only fire the second.
    d1.dispose_sync().unwrap();
    ctx.emit::<SyncPingEvent>(&2).unwrap();
    assert_eq!(sum.load(Ordering::SeqCst), 34);

    d2.dispose_sync().unwrap();
    ctx.emit::<SyncPingEvent>(&5).unwrap();
    assert_eq!(sum.load(Ordering::SeqCst), 34);
}

#[test]
fn root_realm_flag_transitions_from_empty_to_populated_and_builtin_std_namespace_is_seeded() {
    let ctx = Context::new();

    // Built-in "std" namespace is pre-seeded without registering a root disposable.
    assert!(ctx.services().has_property("std"));

    // Fresh context has no root realms yet (lock-free None fast path).
    assert_eq!(ctx.realm_of(TargetService::NAME), None);
    assert_eq!(ctx.realm_of("custom-service"), None);

    // Providing a typed service populates root realms and flips has_root_realms.
    let _d1 = ctx
        .provide(Arc::new(TargetService {
            label: "root".to_owned(),
        }))
        .unwrap();
    assert!(ctx.realm_of(TargetService::NAME).is_some());
    assert_eq!(ctx.realm_of("custom-service"), None);

    // Providing a named service populates its root realm as well.
    let _d2 = ctx
        .provide_named("custom-service", Arc::new(99u32))
        .unwrap();
    assert!(ctx.realm_of("custom-service").is_some());
}

#[tokio::test]
async fn lock_free_fiber_state_rejects_operations_after_disposal() {
    let root = Context::new();
    let comp = Component::new(|_| Ok(EffectOutput::None)).with_name("TempChild");
    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();
    let child_ctx = fiber.ctx();

    assert!(fiber.is_running());
    fiber.dispose().await.unwrap();
    assert!(!fiber.is_running());

    // Registering an effect, listener, or service on the disposed child context must fail.
    assert!(child_ctx.effect(|| Ok(EffectOutput::None), None).is_err());
    assert!(
        child_ctx
            .on::<SyncPingEvent, _>(|_| Ok(()), EventOptions::default())
            .is_err()
    );
    assert!(child_ctx.provide(Arc::new(SiblingService(1))).is_err());
}
