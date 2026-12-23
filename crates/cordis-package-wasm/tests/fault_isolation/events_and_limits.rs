use super::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmTrustPolicy,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn enforces_event_hop_limit_and_prevents_infinite_bounce() {
    use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService};
    use std::time::Duration;

    let ctx = Context::new();
    let bounces = Arc::new(AtomicUsize::new(0));
    let bounces_clone = Arc::clone(&bounces);
    let bounce_notify = Arc::new(tokio::sync::Notify::new());
    let bounce_notify_clone = Arc::clone(&bounce_notify);
    ctx.provide_named(
        "recorder",
        Arc::new(WasmRpcService::new_sync(
            "recorder",
            move |_method, _payload| {
                if bounces_clone.fetch_add(1, Ordering::SeqCst) + 1 >= 4 {
                    bounce_notify_clone.notify_waiters();
                }
                Ok(Vec::new())
            },
        )),
    )
    .unwrap();

    let limits = WasmResourceLimits {
        max_event_hops: 3,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:bounce"]);

    let wasm = common::build_event_bounce_plugin_wasm("topic:bounce", "recorder");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("bouncer", &wasm).unwrap(),
        Inject::from(["recorder"]),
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

    // Emit initial event at hop 0:
    // hop 0 -> guest emits hop 1 -> guest emits hop 2 -> guest emits hop 3 -> hop 4 rejected.
    // Total deliveries = 4 (hops 0, 1, 2, 3).
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:bounce".to_owned(),
            payload: vec![1, 2, 3],
            hops: 0,
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while bounces.load(Ordering::SeqCst) < 4 {
            bounce_notify.notified().await;
        }
    })
    .await
    .expect("timed out waiting for 4 bounce deliveries");
    // Yield to ensure no additional bounces are scheduled past the cap.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        bounces.load(Ordering::SeqCst),
        4,
        "expected exactly 4 deliveries (hops 0..=3) before hop limit stops re-emission"
    );

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn enforces_payload_size_limits_across_service_events_and_fs() {
    use cordis_fs::Fs;
    use cordis_fs::memory::MemoryFs;
    use cordis_package_wasm::{WasmFsScope, WasmRpcService};
    use url::Url;

    let ctx = Context::new();
    ctx.provide_named(
        "echo",
        Arc::new(WasmRpcService::new_sync("echo", |_method, payload| {
            Ok(payload)
        })),
    )
    .unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    fs.mkdir(
        Url::parse("memory:///sandbox").unwrap(),
        cordis_fs::MkdirOptions { recursive: true },
    )
    .await
    .unwrap();
    let scope = WasmFsScope::new(fs, Url::parse("memory:///sandbox/").unwrap()).unwrap();

    let limits = WasmResourceLimits {
        max_payload_bytes: 64,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope)
        .with_allowed_events(["topic:payload"]);

    // 1. service::call accepts 64 bytes and rejects 65 bytes.
    let svc_wasm_ok =
        common::build_service_calling_plugin_wasm_with_payload("echo", "echo", &[b'a'; 64], None);
    let svc_compiled_ok = loader
        .compile_bytes("svc-payload-ok", &svc_wasm_ok)
        .unwrap();

    let ok_svc = ctx
        .components()
        .use_component_with(
            loader.into_component(svc_compiled_ok, Inject::from(["echo"])),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_svc.settle().await, FiberSnapshot::Active);
    ok_svc.dispose().await.unwrap();

    let svc_wasm_bad =
        common::build_service_calling_plugin_wasm_with_payload("echo", "echo", &[b'a'; 65], None);
    let svc_compiled_bad = loader
        .compile_bytes("svc-payload-bad", &svc_wasm_bad)
        .unwrap();

    let bad_svc = ctx
        .components()
        .use_component_with(
            loader.into_component(svc_compiled_bad, Inject::from(["echo"])),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match bad_svc.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("payload size 65 exceeds maximum allowed 64 bytes"),
            "unexpected service::call error: {reason}"
        ),
        other => panic!("expected Failed snapshot for oversized service::call, got {other:?}"),
    }

    // 2. events::emit accepts 64 bytes and rejects 65 bytes.
    let emit_wasm_ok =
        common::build_event_emit_plugin_wasm_with_payload("topic:payload", &[b'b'; 64]);
    let emit_compiled_ok = loader
        .compile_bytes("emit-payload-ok", &emit_wasm_ok)
        .unwrap();

    let ok_emit = ctx
        .components()
        .use_component_with(
            loader.into_component(emit_compiled_ok, Inject::empty()),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_emit.settle().await, FiberSnapshot::Active);
    ok_emit.dispose().await.unwrap();

    let emit_wasm_bad =
        common::build_event_emit_plugin_wasm_with_payload("topic:payload", &[b'b'; 65]);
    let emit_compiled_bad = loader
        .compile_bytes("emit-payload-bad", &emit_wasm_bad)
        .unwrap();

    let bad_emit = ctx
        .components()
        .use_component_with(
            loader.into_component(emit_compiled_bad, Inject::empty()),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match bad_emit.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("payload size 65 exceeds maximum allowed 64 bytes"),
            "unexpected events::emit error: {reason}"
        ),
        other => panic!("expected Failed snapshot for oversized events::emit, got {other:?}"),
    }

    // 3. fs::write_file accepts 64 bytes and rejects 65 bytes.
    let ok_fs_wasm = common::build_fs_writer_plugin_wasm("small.bin", &[b'c'; 64]);
    let ok_fs = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("fs-ok", &ok_fs_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_fs.settle().await, FiberSnapshot::Active);
    ok_fs.dispose().await.unwrap();

    let bad_fs_wasm = common::build_fs_writer_plugin_wasm("too_big.bin", &[b'c'; 65]);
    let bad_fs = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("fs-too-big", &bad_fs_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match bad_fs.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("payload size 65 exceeds maximum allowed 64 bytes"),
            "unexpected fs::write_file error: {reason}"
        ),
        other => panic!("expected Failed snapshot for oversized fs::write_file, got {other:?}"),
    }
}

#[tokio::test]
async fn enforces_subscription_cap_and_deny_by_default_event_gating() {
    let ctx = Context::new();

    // 1. Default loader denies both events::subscribe and events::emit.
    let default_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:secret", 1);
    let denied_sub = ctx
        .components()
        .use_component_with(
            default_loader.into_component(
                default_loader
                    .compile_bytes("denied-sub", &sub_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match denied_sub.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("capability denied") && reason.contains("topic:secret"),
            "expected event subscribe capability denial, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for denied subscribe, got {other:?}"),
    }

    let emit_wasm = common::build_event_emit_plugin_wasm("topic:secret");
    let denied_emit = ctx
        .components()
        .use_component_with(
            default_loader.into_component(
                default_loader
                    .compile_bytes("denied-emit", &emit_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match denied_emit.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("capability denied") && reason.contains("topic:secret"),
            "expected event emit capability denial, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for denied emit, got {other:?}"),
    }

    // 2. Subscription cap allows up to `max_subscriptions` and rejects the next one.
    let limits = WasmResourceLimits {
        max_subscriptions: 3,
        ..WasmResourceLimits::default()
    };
    let capped_loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:capped"]);

    let ok_sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:capped", 3);
    let ok_sub = ctx
        .components()
        .use_component_with(
            capped_loader.into_component(
                capped_loader.compile_bytes("sub-3", &ok_sub_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_sub.settle().await, FiberSnapshot::Active);
    ok_sub.dispose().await.unwrap();

    let over_sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:capped", 4);
    let over_sub = ctx
        .components()
        .use_component_with(
            capped_loader.into_component(
                capped_loader
                    .compile_bytes("sub-4", &over_sub_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match over_sub.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("subscription limit exceeded") && reason.contains("max 3"),
            "expected subscription cap error, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for subscription cap, got {other:?}"),
    }
}

#[tokio::test]
async fn preserves_wasmtime_error_source_and_structured_event_trap_context() {
    use cordis_package_wasm::{WasmLifecycleStage, WasmTrapKind};
    use std::error::Error as StdError;

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Compilation error carries plugin name, Compile stage, and `Error::source() == Some`.
    let compile_err = loader
        .compile_bytes("bad-compile", b"\0asm\x0d\x00\x01\x00invalid")
        .err()
        .expect("expected compilation failure");
    assert_eq!(compile_err.plugin_name(), Some("bad-compile"));
    assert_eq!(compile_err.stage(), Some(WasmLifecycleStage::Compile));
    assert!(compile_err.is_wasmtime());
    let inner = StdError::source(&compile_err).expect("outer Plugin error must expose source");
    assert!(
        inner.source().is_some(),
        "WasmHostError::Wasmtime must return Some from Error::source"
    );

    // 2. Event trap carries plugin name, Event stage, event name, Unreachable trap kind,
    // and preserves the underlying Wasmtime error chain.
    let ctx = Context::new();
    let trap_wasm = common::build_trapping_event_plugin_wasm();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("event-trapper", &trap_wasm).unwrap(),
        Inject::empty(),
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
    let err = handle
        .call_event("orders:process", Vec::new())
        .await
        .expect_err("expected unreachable trap in on-event");
    assert_eq!(err.plugin_name(), Some("event-trapper"));
    assert_eq!(err.stage(), Some(WasmLifecycleStage::Event));
    assert_eq!(
        err.context().and_then(|c| c.event_name.as_deref()),
        Some("orders:process")
    );
    assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
    assert!(err.is_wasmtime());

    let rendered = err.to_string();
    assert!(
        rendered.contains("event-trapper")
            && rendered.contains("on-event")
            && rendered.contains("orders:process")
            && rendered.contains("unreachable"),
        "unexpected rendered event trap error: {rendered}"
    );
    let inner_wasmtime = StdError::source(&err).expect("Plugin error must expose inner Wasmtime");
    assert!(
        inner_wasmtime.source().is_some(),
        "Wasmtime variant must expose underlying wasmtime::Error via Error::source"
    );

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn tracks_event_queue_overflow_drops_via_observer_counter_and_callback() {
    use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService};
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::Notify;

    let ctx = Context::new();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);
    ctx.provide_named(
        "blocker",
        Arc::new(WasmRpcService::new("blocker", move |_method, _payload| {
            let entered = Arc::clone(&entered_clone);
            let release = Arc::clone(&release_clone);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Ok(Vec::new())
            })
        })),
    )
    .unwrap();

    let limits = WasmResourceLimits {
        event_queue_capacity: 2,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:burst"]);

    let dropped_topics: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let dropped_topics_clone = Arc::clone(&dropped_topics);
    let observer = WasmPluginObserver::new().with_on_event_dropped(move |topic| {
        dropped_topics_clone.lock().unwrap().push(topic.to_owned());
    });

    let wasm = common::build_event_pubsub_plugin_wasm("topic:burst", "blocker");
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("burst-sub", &wasm).unwrap(),
        Inject::from(["blocker"]),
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

    // Emit 1st event and wait until delivery_task is blocked inside `blocker`.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:burst".to_owned(),
            payload: vec![0],
            hops: 0,
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("delivery task must enter blocker service");

    // Emit 8 more events while capacity is 2 -> at least 6 must be dropped without blocking emitter.
    for i in 1..=8u8 {
        ctx.events()
            .emit::<WasmEvent>(&WasmEventEnvelope {
                event_name: "topic:burst".to_owned(),
                payload: vec![i],
                hops: 0,
            })
            .unwrap();
    }

    assert!(
        observer.dropped_event_count() >= 6,
        "expected at least 6 dropped events, got {}",
        observer.dropped_event_count()
    );
    let recorded = dropped_topics.lock().unwrap().clone();
    assert_eq!(recorded.len() as u64, observer.dropped_event_count());
    assert!(recorded.iter().all(|t| t == "topic:burst"));

    release.notify_waiters();
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn surfaces_async_delivery_traps_and_guest_errors_while_keeping_plugin_responsive() {
    use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService, WasmTrapKind};
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    let ok_deliveries = Arc::new(AtomicUsize::new(0));
    let ok_deliveries_clone = Arc::clone(&ok_deliveries);

    let delivery_notify = Arc::new(tokio::sync::Notify::new());
    let delivery_notify_rec = Arc::clone(&delivery_notify);
    ctx.provide_named(
        "delivery_rec",
        Arc::new(WasmRpcService::new_sync(
            "delivery_rec",
            move |_method, payload| {
                if payload.first() == Some(&3) {
                    return Err("guest-app-error".to_owned());
                }
                ok_deliveries_clone.fetch_add(1, Ordering::SeqCst);
                delivery_notify_rec.notify_waiters();
                Ok(payload)
            },
        )),
    )
    .unwrap();

    let host_error_reports: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let host_error_reports_clone = Arc::clone(&host_error_reports);
    let _err_sub = ctx
        .components()
        .on_error(move |report| {
            host_error_reports_clone
                .lock()
                .unwrap()
                .push(report.error.to_string());
            Ok(())
        })
        .unwrap();

    type ObservedErrors = Arc<Mutex<Vec<(String, Option<WasmTrapKind>)>>>;
    let observer_errors: ObservedErrors = Arc::new(Mutex::new(Vec::new()));
    let observer_errors_clone = Arc::clone(&observer_errors);
    let delivery_notify_obs = Arc::clone(&delivery_notify);
    let observer = WasmPluginObserver::new().with_on_error(move |err| {
        observer_errors_clone
            .lock()
            .unwrap()
            .push((err.to_string(), err.trap_kind().cloned()));
        delivery_notify_obs.notify_waiters();
    });

    let limits = WasmResourceLimits {
        initial_fuel: Some(50_000),
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:test"]);

    let wasm = common::build_subscribed_conditional_trap_plugin_wasm("topic:test", "delivery_rec");
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("faulty-delivery", &wasm).unwrap(),
        Inject::from(["delivery_rec"]),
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

    // 1. GuestError (`payload[0] == 3`)
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![3],
            hops: 0,
        })
        .unwrap();
    // 2. Unreachable trap (`payload[0] == 1`)
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![1],
            hops: 0,
        })
        .unwrap();
    // 3. OutOfFuel trap (`payload[0] == 2`)
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![2],
            hops: 0,
        })
        .unwrap();
    // 4. Subsequent valid event (`payload[0] == 0`) must still be delivered cleanly!
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![0],
            hops: 0,
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let notified = delivery_notify.notified();
            if observer.error_count() >= 3 && ok_deliveries.load(Ordering::SeqCst) >= 1 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("timed out waiting for 3 error deliveries and 1 ok delivery");

    assert_eq!(observer.error_count(), 3);
    assert_eq!(
        ok_deliveries.load(Ordering::SeqCst),
        1,
        "plugin must remain responsive for valid events after GuestError, Unreachable, and OutOfFuel"
    );

    let obs_errs = observer_errors.lock().unwrap().clone();
    assert!(
        obs_errs
            .iter()
            .any(|(msg, _)| msg.contains("guest-app-error"))
    );
    assert!(
        obs_errs
            .iter()
            .any(|(_, trap)| matches!(trap, Some(WasmTrapKind::Unreachable)))
    );
    assert!(
        obs_errs
            .iter()
            .any(|(_, trap)| matches!(trap, Some(WasmTrapKind::OutOfFuel { .. })))
    );

    let host_errs = host_error_reports.lock().unwrap().clone();
    assert!(
        host_errs.len() >= 3,
        "expected ErrorEvent to receive all 3 delivery failures, got: {host_errs:?}"
    );

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn pooled_plugin_subscriptions_survive_single_slot_trap_and_deduplicate_across_slots() {
    use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService};
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    let recorded: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let recorded_notify = Arc::new(tokio::sync::Notify::new());
    let recorded_notify_clone = Arc::clone(&recorded_notify);
    let pool_barrier = Arc::new(tokio::sync::Barrier::new(2));
    let pool_barrier_clone = Arc::clone(&pool_barrier);
    let recorder = Arc::new(WasmRpcService::new("recorder", move |_method, payload| {
        let recorded = Arc::clone(&recorded_clone);
        let recorded_notify = Arc::clone(&recorded_notify_clone);
        let pool_barrier = Arc::clone(&pool_barrier_clone);
        Box::pin(async move {
            // Deterministically synchronize the two concurrent step-3 calls so pool slot #2
            // must instantiate rather than reusing slot #1.
            if payload.as_slice() == [9, 1] || payload.as_slice() == [9, 2] {
                pool_barrier.wait().await;
            }
            recorded.lock().unwrap().push(payload);
            recorded_notify.notify_waiters();
            Ok(Vec::new())
        })
    }));
    ctx.provide_named("recorder", recorder).unwrap();

    // `max_subscriptions: 1` proves cross-slot re-init deduplicates instead of inflating the cap.
    let limits = WasmResourceLimits {
        max_concurrent_instances: 2,
        max_subscriptions: 1,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:resilient"]);

    let wasm = common::build_subscribed_conditional_trap_plugin_wasm("topic:resilient", "recorder");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("resilient-pool", &wasm).unwrap(),
        Inject::from_names(["recorder"]),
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

    // 1. Trigger a single-slot trap via `on-event` (payload[0] == 1 -> unreachable).
    //    The trapped slot drops, but the fiber-scoped subscription MUST survive.
    let trap_err = handle
        .call_event("topic:resilient", vec![1])
        .await
        .unwrap_err();
    assert!(trap_err.is_wasmtime(), "expected trap, got: {trap_err}");

    // 2. Emit on the host bus after the trap: a fresh replacement slot instantiates,
    //    calls `subscribe("topic:resilient")` in `init` (deduped in O(1) without hitting
    //    `max_subscriptions: 1`), and delivers the event cleanly.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:resilient".to_owned(),
            payload: vec![9, 42],
            hops: 1,
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = recorded_notify.notified();
            if !recorded.lock().unwrap().is_empty() {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("subscription did not survive single-slot trap");
    assert_eq!(*recorded.lock().unwrap(), vec![vec![9, 42]]);

    // 3. Force a second pool slot to instantiate concurrently so both slots run `init`
    //    and subscribe to `"topic:resilient"`.
    let (r1, r2) = tokio::join!(
        handle.call_event("topic:resilient", vec![9, 1]),
        handle.call_event("topic:resilient", vec![9, 2]),
    );
    r1.unwrap();
    r2.unwrap();
    recorded.lock().unwrap().clear();

    // 4. Emit once on `"topic:resilient"` with 2 warm pool slots: MUST deliver exactly ONCE.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:resilient".to_owned(),
            payload: vec![9, 99],
            hops: 1,
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = recorded_notify.notified();
            if !recorded.lock().unwrap().is_empty() {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("timed out waiting for deduplicated event delivery");
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *recorded.lock().unwrap(),
        vec![vec![9, 99]],
        "multi-slot pool must deduplicate subscriptions and deliver each event once"
    );

    // 5. Dispose fiber and verify all stores and subscriptions are cleanly drained.
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    assert_eq!(
        ctx.events()
            .listener_count(<WasmEvent as cordis_core::EventKey>::NAME),
        0
    );
}
